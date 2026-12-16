package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/rfc9967"
	"github.com/davfer/gorfc/scim"
	"github.com/davfer/gorfc/scim/patch"
)

type stubUserStore struct {
	users map[string]rfc7643.User
}

func newStubUserStore() *stubUserStore {
	return &stubUserStore{users: map[string]rfc7643.User{}}
}

func (s *stubUserStore) Create(_ context.Context, u rfc7643.User) (rfc7643.User, error) {
	if u.ID == "" {
		u.ID = "u-1"
	}
	u.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeUser,
		Location:     "https://scim.example.com/Users/" + u.ID,
		Version:      `W/"1"`,
	}
	s.users[u.ID] = u
	return u, nil
}

func (s *stubUserStore) Get(_ context.Context, id string) (rfc7643.User, error) {
	u, ok := s.users[id]
	if !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	return u, nil
}

func (s *stubUserStore) List(_ context.Context, q rfc9865.CursorQuery) (scim.Page[rfc7643.User], error) {
	list := make([]rfc7643.User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	return scim.Page[rfc7643.User]{
		Resources:    list,
		TotalResults: len(list),
		StartIndex:   1,
	}, nil
}

func (s *stubUserStore) Replace(_ context.Context, id string, u rfc7643.User) (rfc7643.User, error) {
	if _, ok := s.users[id]; !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	u.ID = id
	u.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeUser,
		Location:     "https://scim.example.com/Users/" + id,
		Version:      `W/"2"`,
	}
	s.users[id] = u
	return u, nil
}

func (s *stubUserStore) Patch(_ context.Context, id string, pp *patch.ParsedPatch) (rfc7643.User, error) {
	u, ok := s.users[id]
	if !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	if err := pp.Apply(&u); err != nil {
		return rfc7643.User{}, err
	}
	u.Meta.Version = `W/"3"`
	s.users[id] = u
	return u, nil
}

func (s *stubUserStore) Delete(_ context.Context, id string) error {
	if _, ok := s.users[id]; !ok {
		return rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	delete(s.users, id)
	return nil
}

func TestSCIMDiscoveryEndpoints(t *testing.T) {
	baseURL := "https://scim.example.com"
	userStore := newStubUserStore()
	userHandler := scim.NewResourceHandler(rfc7644.EndpointUsers, userStore, func(u rfc7643.User) (string, string) {
		return scim.MetaExtractorFromMeta(u.Meta)
	})

	provider, err := scim.NewBuilder().
		SetBaseURL(baseURL).
		SetConfigModifier(func(cfg *scim.ServiceProviderConfig) {
			cfg.Pagination = &rfc9865.PaginationConfig{
				Cursor:          true,
				Index:           true,
				DefaultPageSize: 25,
				MaxPageSize:     100,
			}
			cfg.SecurityEvents = &rfc9967.SecurityEventsConfig{
				AsyncRequest: rfc9967.AsyncRequestNone,
				EventURIs:    []string{rfc9967.EventProvCreateNotice, rfc9967.EventProvPatchNotice},
			}
		}).
		RegisterResource(
			scim.DefaultUserResourceType(baseURL, rfc7643.SchemaExtension{Schema: rfc7643.SchemaEnterpriseUser}),
			userHandler,
		).
		RegisterSchema(
			scim.CoreUserSchema(baseURL),
			scim.EnterpriseUserSchema(baseURL),
			scim.CoreGroupSchema(baseURL),
			scim.CoreDeviceSchema(baseURL),
			scim.BLEExtensionSchema(baseURL),
		).
		Build()
	if err != nil {
		t.Fatalf("Build() failed: %v", err)
	}

	srv := scim.NewServer(provider)

	// 1. GET /ServiceProviderConfig
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ServiceProviderConfig", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ServiceProviderConfig, got %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get(rfc9110.HeaderContentType); !strings.HasPrefix(ct, rfc7644.MediaTypeSCIMJSON) {
		t.Fatalf("expected SCIM content type, got %q", ct)
	}
	var spc scim.ServiceProviderConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &spc); err != nil {
		t.Fatalf("unmarshal ServiceProviderConfig: %v", err)
	}
	if !spc.Patch.Supported || spc.Pagination == nil || !spc.Pagination.Cursor {
		t.Fatalf("expected Patch and RFC 9865 Cursor pagination advertised, got %+v", spc)
	}
	if spc.SecurityEvents == nil || spc.SecurityEvents.AsyncRequest != rfc9967.AsyncRequestNone || len(spc.SecurityEvents.EventURIs) != 2 {
		t.Fatalf("expected RFC 9967 SecurityEvents advertised, got %+v", spc.SecurityEvents)
	}
	if spc.Meta == nil || spc.Meta.Location != baseURL+"/ServiceProviderConfig" {
		t.Fatalf("unexpected ServiceProviderConfig meta: %+v", spc.Meta)
	}

	// POST /ServiceProviderConfig -> 405
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ServiceProviderConfig", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /ServiceProviderConfig, got %d", rec.Code)
	}

	// 2. GET /ResourceTypes & GET /ResourceTypes/User & 404
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ResourceTypes", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ResourceTypes, got %d", rec.Code)
	}
	var rtList rfc7644.ListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rtList); err != nil {
		t.Fatalf("unmarshal ResourceTypes: %v", err)
	}
	if rtList.TotalResults != 1 {
		t.Fatalf("expected 1 resource type, got %d", rtList.TotalResults)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ResourceTypes/User", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ResourceTypes/User, got %d", rec.Code)
	}
	var userRT rfc7643.ResourceType
	if err := json.Unmarshal(rec.Body.Bytes(), &userRT); err != nil {
		t.Fatalf("unmarshal User ResourceType: %v", err)
	}
	if userRT.Endpoint != rfc7644.EndpointUsers || len(userRT.SchemaExtensions) != 1 {
		t.Fatalf("unexpected User ResourceType: %+v", userRT)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ResourceTypes/DoesNotExist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown ResourceType, got %d", rec.Code)
	}

	// 3. GET /Schemas & GET /Schemas/{urn} & 404
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/Schemas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /Schemas, got %d", rec.Code)
	}
	var schemaList rfc7644.ListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &schemaList); err != nil {
		t.Fatalf("unmarshal Schemas: %v", err)
	}
	if schemaList.TotalResults != 5 {
		t.Fatalf("expected 5 schemas, got %d", schemaList.TotalResults)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/Schemas/"+rfc7643.SchemaUser, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /Schemas/User, got %d", rec.Code)
	}
	var coreUser rfc7643.Schema
	if err := json.Unmarshal(rec.Body.Bytes(), &coreUser); err != nil {
		t.Fatalf("unmarshal User schema: %v", err)
	}
	if coreUser.ID != rfc7643.SchemaUser {
		t.Fatalf("expected schema ID %q, got %q", rfc7643.SchemaUser, coreUser.ID)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/Schemas/urn:unknown:schema", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown Schema, got %d", rec.Code)
	}
}

func TestSCIMResourceCRUDPatchSearchAndAuth(t *testing.T) {
	store := newStubUserStore()
	handler := scim.NewResourceHandler(rfc7644.EndpointUsers, store, func(u rfc7643.User) (string, string) {
		return scim.MetaExtractorFromMeta(u.Meta)
	})

	provider, err := scim.NewBuilder().
		SetBaseURL("https://scim.example.com").
		RegisterResource(scim.DefaultUserResourceType("https://scim.example.com"), handler).
		RegisterSchema(scim.CoreUserSchema("https://scim.example.com")).
		SetAuthenticator(func(r *http.Request) error {
			if r.Header.Get(rfc9110.HeaderAuthorization) != "Bearer secret-token" {
				return errors.New("missing token")
			}
			return nil
		}).
		Build()
	if err != nil {
		t.Fatalf("Build() failed: %v", err)
	}
	srv := scim.NewServer(provider)

	// Discovery remains publicly accessible without auth per RFC 7644 Section 4.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ServiceProviderConfig", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected public discovery 200, got %d", rec.Code)
	}

	// Resource endpoint requires auth.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/Users", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", rec.Code)
	}

	authReq := func(method, target string, body string) *http.Request {
		req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
		req.Header.Set(rfc9110.HeaderAuthorization, "Bearer secret-token")
		if body != "" {
			req.Header.Set(rfc9110.HeaderContentType, rfc7644.MediaTypeSCIMJSON)
		}
		return req
	}

	// POST /Users
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodPost, "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice","displayName":"Alice"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(rfc9110.HeaderLocation) != "https://scim.example.com/Users/u-1" {
		t.Fatalf("unexpected Location header: %q", rec.Header().Get(rfc9110.HeaderLocation))
	}
	if rec.Header().Get("ETag") != `W/"1"` {
		t.Fatalf("unexpected ETag header: %q", rec.Header().Get("ETag"))
	}

	// PATCH /Users/u-1
	patchBody := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Alice Updated"}]}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodPatch, "/Users/u-1", patchBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on patch, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("ETag") != `W/"3"` {
		t.Fatalf("expected bumped ETag, got %q", rec.Header().Get("ETag"))
	}
	var patched rfc7643.User
	if err := json.Unmarshal(rec.Body.Bytes(), &patched); err != nil {
		t.Fatalf("unmarshal patched user: %v", err)
	}
	if patched.DisplayName != "Alice Updated" {
		t.Fatalf("expected displayName updated, got %q", patched.DisplayName)
	}

	// POST /Users/.search
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodPost, "/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":10}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /.search, got %d: %s", rec.Code, rec.Body.String())
	}

	// PUT /Users/u-1
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodPut, "/Users/u-1", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice","displayName":"Alice Replaced"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT, got %d: %s", rec.Code, rec.Body.String())
	}

	// Nested bogus path -> 404
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodGet, "/Users/u-1/extra", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on nested path, got %d", rec.Code)
	}

	// DELETE /Users/u-1
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodDelete, "/Users/u-1", ""))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE, got %d", rec.Code)
	}

	// GET /Users/u-1 after delete -> 404
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, authReq(http.MethodGet, "/Users/u-1", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rec.Code)
	}
}

func TestBuilderRejectsInvalidEndpoint(t *testing.T) {
	_, err := scim.NewBuilder().
		RegisterResource(rfc7643.ResourceType{Name: "Bad", Endpoint: "no-slash"}, nil).
		Build()
	if err == nil {
		t.Fatal("expected error for endpoint without leading slash")
	}
}

func TestResourceHandlerMaxBodyBytesReturns413(t *testing.T) {
	store := newStubUserStore()
	handler := scim.NewResourceHandler(rfc7644.EndpointUsers, store, nil).SetMaxBodyBytes(32)

	bigJSON := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"oversized-user-name-exceeding-limit"}`
	req := httptest.NewRequest(http.MethodPost, "/Users", strings.NewReader(bigJSON))
	req.Header.Set(rfc9110.HeaderContentType, rfc7644.MediaTypeSCIMJSON)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized POST, got %d: %s", rec.Code, rec.Body.String())
	}

	bigPatch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"too-big"}]}`
	req = httptest.NewRequest(http.MethodPatch, "/Users/u-1", strings.NewReader(bigPatch))
	req.Header.Set(rfc9110.HeaderContentType, rfc7644.MediaTypeSCIMJSON)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized PATCH, got %d: %s", rec.Code, rec.Body.String())
	}

	bigSearch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName eq \"something-very-long\""}`
	req = httptest.NewRequest(http.MethodPost, "/Users/.search", strings.NewReader(bigSearch))
	req.Header.Set(rfc9110.HeaderContentType, rfc7644.MediaTypeSCIMJSON)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /.search, got %d: %s", rec.Code, rec.Body.String())
	}
}

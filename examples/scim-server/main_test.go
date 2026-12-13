package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"example.com/scim-server/extensions"
	"example.com/scim-server/store"
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/rfc9944"
	"github.com/davfer/gorfc/scim"
	"github.com/davfer/gorfc/scim/patch"
)

func doRequest(t *testing.T, h http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case string:
			buf.WriteString(v)
		default:
			if err := json.NewEncoder(&buf).Encode(v); err != nil {
				t.Fatalf("encode request body: %v", err)
			}
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if body != nil {
		req.Header.Set(rfc9110.HeaderContentType, rfc7644.MediaTypeSCIMJSON)
	}
	if token != "" {
		req.Header.Set(rfc9110.HeaderAuthorization, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMinimalSCIMServer_CoreCompliance(t *testing.T) {
	baseURL := "http://localhost:8082/scim/v2"
	srv, uStore, gStore, err := NewMinimalSCIMServer(baseURL)
	if err != nil {
		t.Fatalf("NewMinimalSCIMServer: %v", err)
	}
	if err := store.SeedDemoData(context.Background(), uStore, gStore, nil); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// Discovery: /ServiceProviderConfig
	rec := doRequest(t, srv, http.MethodGet, "/ServiceProviderConfig", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ServiceProviderConfig, got %d", rec.Code)
	}
	var spc scim.ServiceProviderConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &spc); err != nil {
		t.Fatalf("unmarshal spc: %v", err)
	}
	if spc.Pagination != nil {
		t.Fatalf("minimal server should not advertise RFC 9865 pagination extension, got %+v", spc.Pagination)
	}

	// Discovery: /ResourceTypes (only User & Group)
	rec = doRequest(t, srv, http.MethodGet, "/ResourceTypes", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /ResourceTypes, got %d", rec.Code)
	}
	var rtList rfc7644.ListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rtList); err != nil {
		t.Fatalf("unmarshal ResourceTypes: %v", err)
	}
	if rtList.TotalResults != 2 {
		t.Fatalf("expected 2 core resource types, got %d", rtList.TotalResults)
	}

	// /Devices is NOT mounted in minimal mode
	rec = doRequest(t, srv, http.MethodGet, "/Devices", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /Devices in minimal mode, got %d", rec.Code)
	}

	// Create User
	rec = doRequest(t, srv, http.MethodPost, "/Users", "", map[string]any{
		"schemas":     []string{rfc7643.SchemaUser},
		"userName":    "minimal.user@example.com",
		"displayName": "Minimal User",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create user, got %d: %s", rec.Code, rec.Body.String())
	}
	var created rfc7643.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created user: %v", err)
	}

	// Custom Acme extension PATCH rejected in minimal mode (not registered)
	extPatch, err := patch.NewBuilder().
		Replace(extensions.SchemaAcmeUser+":clearanceLevel", "confidential").
		Build()
	if err != nil {
		t.Fatalf("build extPatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Users/"+created.ID, "", extPatch)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unregistered extension in minimal mode, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestExtendedSCIMServer_EndToEnd(t *testing.T) {
	baseURL := "http://localhost:8082/scim/v2"
	token := "demo-scim-bearer-token"

	srv, uStore, gStore, dStore, err := NewExtendedSCIMServer(baseURL, token)
	if err != nil {
		t.Fatalf("NewExtendedSCIMServer: %v", err)
	}
	if err := store.SeedDemoData(context.Background(), uStore, gStore, dStore); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// 1. Discovery endpoints are public even when Bearer auth is enabled (RFC 7644 §4)
	rec := doRequest(t, srv, http.MethodGet, "/ServiceProviderConfig", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on public /ServiceProviderConfig, got %d", rec.Code)
	}
	var spc scim.ServiceProviderConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &spc); err != nil {
		t.Fatalf("unmarshal spc: %v", err)
	}
	if spc.Pagination == nil || !spc.Pagination.Cursor || spc.SecurityEvents == nil {
		t.Fatalf("expected RFC 9865 cursor pagination and RFC 9967 securityEvents in discovery, got %+v", spc)
	}

	// Custom AcmeUserExtension schema discoverable via GET /Schemas/{urn}
	rec = doRequest(t, srv, http.MethodGet, "/Schemas/"+extensions.SchemaAcmeUser, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for custom AcmeUser schema, got %d: %s", rec.Code, rec.Body.String())
	}
	var acmeSchema rfc7643.Schema
	if err := json.Unmarshal(rec.Body.Bytes(), &acmeSchema); err != nil {
		t.Fatalf("unmarshal acme schema: %v", err)
	}
	if acmeSchema.ID != extensions.SchemaAcmeUser {
		t.Fatalf("unexpected schema ID: %q", acmeSchema.ID)
	}

	// Resource endpoint without Bearer token -> 401
	rec = doRequest(t, srv, http.MethodGet, "/Users", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /Users without token, got %d", rec.Code)
	}

	// 2. Create User with password, EnterpriseUser, and AcmeUserExtension
	createPayload := map[string]any{
		"schemas":     []string{rfc7643.SchemaUser, rfc7643.SchemaEnterpriseUser, extensions.SchemaAcmeUser},
		"userName":    "alice@acme.example",
		"displayName": "Alice Smith",
		"password":    "InitialSecret123!",
		"emails": []map[string]any{
			{"value": "ALICE@ACME.EXAMPLE", "type": "work", "primary": true},
		},
		rfc7643.SchemaEnterpriseUser: map[string]any{
			"employeeNumber": "EMP-007",
			"department":     "Engineering",
		},
		extensions.SchemaAcmeUser: map[string]any{
			"badgeId":        "BADGE-9001",
			"clearanceLevel": "internal",
			"tags":           []string{"platform", "oncall"},
		},
	}
	rec = doRequest(t, srv, http.MethodPost, "/Users", token, createPayload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating Alice, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "InitialSecret123!") {
		t.Fatal("password leaked in POST /Users response")
	}
	var alice rfc7643.User
	if err := json.Unmarshal(rec.Body.Bytes(), &alice); err != nil {
		t.Fatalf("unmarshal Alice: %v", err)
	}
	if alice.Emails[0].Value != "alice@acme.example" {
		t.Fatalf("expected lowercased email on create, got %q", alice.Emails[0].Value)
	}
	if !uStore.VerifyPassword(alice.ID, "InitialSecret123!") {
		t.Fatal("expected initial password hash stored and verifiable")
	}

	// Duplicate userName -> 409 Conflict with scimType "uniqueness"
	rec = doRequest(t, srv, http.MethodPost, "/Users", token, map[string]any{
		"schemas":  []string{rfc7643.SchemaUser},
		"userName": "ALICE@ACME.EXAMPLE",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 uniqueness conflict, got %d: %s", rec.Code, rec.Body.String())
	}
	var dupErr rfc7644.ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &dupErr)
	if dupErr.SCIMType != rfc7644.ErrUniqueness {
		t.Fatalf("expected scimType %q, got %q", rfc7644.ErrUniqueness, dupErr.SCIMType)
	}

	// 3. Filtering (GET /Users?filter=...) and POST /Users/.search
	filterQuery := url.QueryEscape(`userName eq "alice@acme.example"`)
	rec = doRequest(t, srv, http.MethodGet, "/Users?filter="+filterQuery, token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on filtered GET /Users, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp rfc9865.ListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal filtered list: %v", err)
	}
	if listResp.TotalResults != 1 {
		t.Fatalf("expected 1 filtered user, got %d", listResp.TotalResults)
	}

	rec = doRequest(t, srv, http.MethodPost, "/Users/.search", token, map[string]any{
		"schemas": []string{rfc7644.SchemaSearchRequest},
		"filter":  `emails[type eq "work" and value eq "bjensen@example.com"]`,
		"count":   5,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /Users/.search, got %d: %s", rec.Code, rec.Body.String())
	}
	var searchResp rfc9865.ListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &searchResp)
	if searchResp.TotalResults != 1 {
		t.Fatalf("expected 1 search result for bjensen, got %d", searchResp.TotalResults)
	}

	// 4. RFC 9865 Cursor-Based Pagination across the 3 users (count=1)
	rec = doRequest(t, srv, http.MethodGet, "/Users?cursor=&count=1", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on cursor page 1, got %d: %s", rec.Code, rec.Body.String())
	}
	var page1 rfc9865.ListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &page1)
	if page1.TotalResults != 3 || page1.ItemsPerPage != 1 || page1.NextCursor == "" || page1.PreviousCursor != "" {
		t.Fatalf("unexpected cursor page 1: %+v", page1)
	}

	rec = doRequest(t, srv, http.MethodGet, "/Users?cursor="+page1.NextCursor+"&count=1", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on cursor page 2, got %d: %s", rec.Code, rec.Body.String())
	}
	var page2 rfc9865.ListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &page2)
	if page2.ItemsPerPage != 1 || page2.NextCursor == "" || page2.PreviousCursor == "" {
		t.Fatalf("unexpected cursor page 2: %+v", page2)
	}

	// Invalid cursor -> 400 invalidCursor
	rec = doRequest(t, srv, http.MethodGet, "/Users?cursor=not_valid_cursor&count=1", token, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cursor, got %d: %s", rec.Code, rec.Body.String())
	}
	var curErr rfc7644.ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &curErr)
	if curErr.SCIMType != rfc9865.ErrInvalidCursor {
		t.Fatalf("expected scimType %q, got %q", rfc9865.ErrInvalidCursor, curErr.SCIMType)
	}

	// 5. SCIM PATCH on User: email normalization modifier, password path handler,
	// EnterpriseUser + AcmeUserExtension mutations (add/remove on tags array)
	userPatch, err := patch.NewBuilder().
		Replace(`emails[type eq "work"].value`, "  Alice.New@Acme.Example ").
		Replace("password", "RotatedSecret456!").
		Replace(rfc7643.SchemaEnterpriseUser+":department", "Security").
		Replace(extensions.SchemaAcmeUser+":clearanceLevel", "confidential").
		Add(extensions.SchemaAcmeUser+":tags", []string{"scim-admin"}).
		Remove(extensions.SchemaAcmeUser + `:tags[value eq "oncall"]`).
		Build()
	if err != nil {
		t.Fatalf("build userPatch: %v", err)
	}

	rec = doRequest(t, srv, http.MethodPatch, "/Users/"+alice.ID, token, userPatch)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on User PATCH, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "RotatedSecret456!") {
		t.Fatal("rotated password leaked in PATCH /Users response")
	}
	if rec.Header().Get("ETag") != `W/"2"` {
		t.Fatalf("expected ETag W/\"2\" after patch, got %q", rec.Header().Get("ETag"))
	}
	var patchedAlice rfc7643.User
	if err := json.Unmarshal(rec.Body.Bytes(), &patchedAlice); err != nil {
		t.Fatalf("unmarshal patched Alice: %v", err)
	}
	if patchedAlice.Emails[0].Value != "alice.new@acme.example" {
		t.Fatalf("expected normalized work email, got %q", patchedAlice.Emails[0].Value)
	}
	if !uStore.VerifyPassword(alice.ID, "RotatedSecret456!") {
		t.Fatal("expected rotated password to verify")
	}
	if patchedAlice.Enterprise == nil || patchedAlice.Enterprise.Department != "Security" {
		t.Fatalf("expected Enterprise.Department updated, got %+v", patchedAlice.Enterprise)
	}
	var acmeExt extensions.AcmeUserExtension
	if err := json.Unmarshal(patchedAlice.Extensions[extensions.SchemaAcmeUser], &acmeExt); err != nil {
		t.Fatalf("unmarshal AcmeUserExtension: %v", err)
	}
	if acmeExt.ClearanceLevel != "confidential" || len(acmeExt.Tags) != 2 || acmeExt.Tags[0] != "platform" || acmeExt.Tags[1] != "scim-admin" {
		t.Fatalf("unexpected AcmeUserExtension after patch: %+v", acmeExt)
	}

	// Immutable badgeId violation -> 400 mutability
	immutablePatch, err := patch.NewBuilder().
		Replace(extensions.SchemaAcmeUser+":badgeId", "BADGE-HACKED").
		Build()
	if err != nil {
		t.Fatalf("build immutablePatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Users/"+alice.ID, token, immutablePatch)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on immutable badgeId mutation, got %d: %s", rec.Code, rec.Body.String())
	}

	// Atomic rollback: op 1 changes displayName, op 2 violates readOnly "id" -> displayName must stay unchanged
	atomicPatch, err := patch.NewBuilder().
		Replace("displayName", "Should Be Rolled Back").
		Replace("id", "evil-id").
		Build()
	if err != nil {
		t.Fatalf("build atomicPatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Users/"+alice.ID, token, atomicPatch)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on readOnly id mutation, got %d", rec.Code)
	}
	afterRollback, _ := uStore.Get(context.Background(), alice.ID)
	if afterRollback.DisplayName != "Alice Smith" {
		t.Fatalf("expected atomic rollback keeping displayName 'Alice Smith', got %q", afterRollback.DisplayName)
	}

	// 6. Group PATCH: add Alice, then remove Alice using value filter
	groupsPage, _ := gStore.List(context.Background(), rfc9865.CursorQuery{})
	tourGuides := groupsPage.Resources[0]

	addMemberPatch, err := patch.NewBuilder().
		Add("members", []map[string]any{
			{"value": alice.ID, "display": alice.DisplayName, "type": rfc7643.MemberTypeUser},
		}).
		Build()
	if err != nil {
		t.Fatalf("build addMemberPatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Groups/"+tourGuides.ID, token, addMemberPatch)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 adding group member, got %d: %s", rec.Code, rec.Body.String())
	}
	var updatedGroup rfc7643.Group
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedGroup)
	if len(updatedGroup.Members) != 3 {
		t.Fatalf("expected 3 group members after add, got %d", len(updatedGroup.Members))
	}

	removeMemberPatch, err := patch.NewBuilder().
		Remove(`members[value eq "` + alice.ID + `"]`).
		Build()
	if err != nil {
		t.Fatalf("build removeMemberPatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Groups/"+tourGuides.ID, token, removeMemberPatch)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 removing group member, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &updatedGroup)
	if len(updatedGroup.Members) != 2 {
		t.Fatalf("expected 2 group members after remove, got %d", len(updatedGroup.Members))
	}

	// 7. RFC 9944 Device create + BLE PATCH + verify write-only IRK is NEVER exposed
	devCreate := map[string]any{
		"schemas":     []string{rfc9944.SchemaDevice, rfc9944.SchemaBLE},
		"displayName": "Warehouse BLE Beacon",
		"active":      true,
		rfc9944.SchemaBLE: map[string]any{
			"deviceMacAddress": "11:22:33:44:55:66",
			"irk":              "SUPER-SECRET-IRK-HEX",
			"versionSupport":   []string{"5.2"},
			"pairingMethods":   []string{rfc9944.SchemaPairingJustWorks},
		},
	}
	rec = doRequest(t, srv, http.MethodPost, "/Devices", token, devCreate)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating BLE Device, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SUPER-SECRET-IRK-HEX") {
		t.Fatal("write-only BLE irk leaked in POST /Devices response")
	}
	var dev rfc9944.Device
	_ = json.Unmarshal(rec.Body.Bytes(), &dev)

	devPatch, err := patch.NewBuilder().
		Add(rfc9944.SchemaBLE+":versionSupport", []string{"5.3"}).
		Build()
	if err != nil {
		t.Fatalf("build devPatch: %v", err)
	}
	rec = doRequest(t, srv, http.MethodPatch, "/Devices/"+dev.ID, token, devPatch)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 patching BLE Device, got %d: %s", rec.Code, rec.Body.String())
	}
	var patchedDev rfc9944.Device
	_ = json.Unmarshal(rec.Body.Bytes(), &patchedDev)
	if patchedDev.BLE == nil || len(patchedDev.BLE.VersionSupport) != 2 {
		t.Fatalf("expected BLE versionSupport [5.2, 5.3], got %+v", patchedDev.BLE)
	}
	if patchedDev.BLE.IRK != "" {
		t.Fatalf("expected BLE irk sanitized, got %q", patchedDev.BLE.IRK)
	}
}

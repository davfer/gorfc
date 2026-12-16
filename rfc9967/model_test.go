package rfc9967

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
)

func TestSCIMEventToken_ProvisioningFullAndNotice(t *testing.T) {
	fullToken := SCIMEventToken{
		JTI:      "4d3559ec67504aaba65d40b0363faad8",
		Issuer:   "https://scim.example.com",
		IssuedAt: 1458496404,
		Audience: rfc7519.Audience{"https://scim.example.com/Feeds/98d52461fa5bbc879593b7754"},
		Txn:      "b7b953f11cc6489bbfb87834747cc4c1",
		SubID: &SubjectID{
			Format:     SubjectFormatSCIM,
			URI:        "/Users/44f6142df96bd6ab61e7521d9",
			ExternalID: "jdoe",
			Extra:      map[string]any{"userName": "jdoe"},
		},
	}
	if err := fullToken.SetEvent(EventProvCreateFull, EventPayload{
		Data: json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"jdoe"}`),
	}); err != nil {
		t.Fatalf("SetEvent failed: %v", err)
	}
	if err := fullToken.Validate(); err != nil {
		t.Fatalf("expected valid full create token, got %v", err)
	}

	raw, err := json.Marshal(fullToken)
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	var decoded SCIMEventToken
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	if decoded.SubID.Extra["userName"] != "jdoe" {
		t.Fatalf("expected sub_id extra userName=jdoe, got %+v", decoded.SubID.Extra)
	}

	// Rejects top-level JWT "sub" claim per RFC 9967 Section 2.1
	withSub := `{"jti":"1","iss":"https://scim.example.com","sub":"user-1","sub_id":{"format":"scim","uri":"/Users/1"},"events":{"urn:ietf:params:scim:event:feed:add":{}}}`
	var badSub SCIMEventToken
	if err := json.Unmarshal([]byte(withSub), &badSub); !errors.Is(err, ErrSubClaimForbidden) {
		t.Fatalf("expected ErrSubClaimForbidden, got %v", err)
	}

	// Rejects simultaneous "data" and "attributes"
	both := EventPayload{
		Data:       json.RawMessage(`{"userName":"jdoe"}`),
		Attributes: []string{"userName"},
	}
	if err := both.ValidateForEvent(EventProvPatchFull); !errors.Is(err, ErrDataAndAttributesMutEx) {
		t.Fatalf("expected ErrDataAndAttributesMutEx, got %v", err)
	}

	// Rejects prov:delete with non-empty payload
	delToken := SCIMEventToken{
		JTI:   "2",
		SubID: &SubjectID{Format: SubjectFormatSCIM, URI: "/Users/1"},
	}
	_ = delToken.SetEvent(EventProvDelete, map[string]any{"unexpected": true})
	if err := delToken.Validate(); !errors.Is(err, ErrUnexpectedDeletePayload) {
		t.Fatalf("expected ErrUnexpectedDeletePayload, got %v", err)
	}
}

func TestAsyncResponseEventAndHTTPHelpers(t *testing.T) {
	// Prefer: respond-async detection (case-insensitive, with parameters)
	req := httptest.NewRequest(http.MethodPut, "/Users/1", nil)
	req.Header.Set(HeaderPrefer, "Respond-Async; wait=10")
	if !IsRespondAsyncRequested(req) {
		t.Fatal("expected IsRespondAsyncRequested to be true")
	}

	// 202 Accepted response with Set-Txn, Preference-Applied, Location, empty body
	w := httptest.NewRecorder()
	WriteAcceptedAsync(w, "734f0614e3274f288f93ac74119dcf78", "/Users/1")
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", w.Code)
	}
	if w.Header().Get(HeaderSetTxn) != "734f0614e3274f288f93ac74119dcf78" {
		t.Fatalf("unexpected Set-Txn: %q", w.Header().Get(HeaderSetTxn))
	}
	if w.Header().Get(HeaderPreferenceApplied) != PreferRespondAsync {
		t.Fatalf("unexpected Preference-Applied: %q", w.Header().Get(HeaderPreferenceApplied))
	}
	if w.Header().Get(rfc9110.HeaderLocation) != "/Users/1" {
		t.Fatalf("unexpected Location: %q", w.Header().Get(rfc9110.HeaderLocation))
	}
	if w.Body.Len() != 0 {
		t.Fatalf("expected empty body for 202 Accepted, got %q", w.Body.String())
	}

	// Bulk txn formatting & parsing
	bulkTxn, err := FormatBulkTxn("2d80e537a3f64622b0347b641ebc8f44", 3)
	if err != nil {
		t.Fatalf("FormatBulkTxn failed: %v", err)
	}
	if bulkTxn != "2d80e537a3f64622b0347b641ebc8f44:3" {
		t.Fatalf("unexpected bulkTxn: %q", bulkTxn)
	}
	base, idx, ok := ParseBulkTxn(bulkTxn)
	if !ok || base != "2d80e537a3f64622b0347b641ebc8f44" || idx != 3 {
		t.Fatalf("unexpected ParseBulkTxn result: base=%q idx=%d ok=%v", base, idx, ok)
	}

	// Async error response requires "response" sub-object
	errResp := rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "Request is unparsable")
	asyncToken := SCIMEventToken{
		JTI:   "async-1",
		Txn:   bulkTxn,
		SubID: &SubjectID{Format: SubjectFormatSCIM, URI: "/Users/1"},
	}
	_ = asyncToken.SetEvent(EventMiscAsyncResp, AsyncResponseEvent{
		Method:   rfc7644.BulkMethodPut,
		Status:   "400",
		Response: &errResp,
	})
	if err := asyncToken.Validate(); err != nil {
		t.Fatalf("expected valid async error event, got %v", err)
	}

	// Missing txn on misc:asyncresp fails validation
	asyncToken.Txn = ""
	if err := asyncToken.Validate(); !errors.Is(err, ErrMissingTxnForAsyncResp) {
		t.Fatalf("expected ErrMissingTxnForAsyncResp, got %v", err)
	}
}

func TestEventURIsAndDiscoveryConfig(t *testing.T) {
	allRegistered := []string{
		EventFeedAdd, EventFeedRemove,
		EventProvCreateNotice, EventProvCreateFull,
		EventProvPatchNotice, EventProvPatchFull,
		EventProvPutNotice, EventProvPutFull,
		EventProvDelete, EventProvActivate, EventProvDeactivate,
		EventMiscAsyncResp,
	}
	for _, u := range allRegistered {
		if !IsValidEventURI(u) {
			t.Errorf("expected valid event URI: %q", u)
		}
	}
	if IsValidEventURI("urn:ietf:params:scim:event:unknown:create") || IsValidEventURI("urn:other:event") {
		t.Fatal("expected invalid event URIs to be rejected")
	}

	spc := ServiceProviderConfig{
		ServiceProviderConfig: rfc7643.ServiceProviderConfig{
			Schemas: []string{rfc7643.SchemaServiceProviderConfig},
		},
		SecurityEvents: &SecurityEventsConfig{
			AsyncRequest: AsyncRequestRequest,
			EventURIs:    allRegistered,
		},
	}
	if err := spc.SecurityEvents.Validate(); err != nil {
		t.Fatalf("expected valid SecurityEventsConfig, got %v", err)
	}
}

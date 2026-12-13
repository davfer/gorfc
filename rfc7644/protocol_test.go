package rfc7644

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestErrorResponse_StatusCodeFlexibleJSON(t *testing.T) {
	errResp := NewErrorResponse(http.StatusBadRequest, ErrInvalidFilter, "bad filter")
	b, err := json.Marshal(errResp)
	if err != nil {
		t.Fatalf("marshal error response: %v", err)
	}
	// RFC 7644 Section 3.12 requires status to serialize as a string ("400")
	if !strings.Contains(string(b), `"status":"400"`) {
		t.Fatalf("expected string status in JSON, got %s", string(b))
	}

	// Unmarshal numeric status for interoperability
	var parsed ErrorResponse
	if err := json.Unmarshal([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":404,"detail":"not found"}`), &parsed); err != nil {
		t.Fatalf("unmarshal numeric status: %v", err)
	}
	if code, err := parsed.Status.Int(); err != nil || code != 404 {
		t.Fatalf("expected status 404, got %d (%v)", code, err)
	}
	if !strings.Contains(parsed.Error(), "404") {
		t.Fatalf("unexpected Error() string: %q", parsed.Error())
	}
}

func TestParseQueryParams(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/Users?filter=userName+eq+%22bjensen%22&sortBy=userName&sortOrder=DESCENDING&startIndex=-5&count=-10&attributes=userName,+emails&excludedAttributes=groups", nil)
	qp, err := ParseQueryParams(req)
	if err != nil {
		t.Fatalf("ParseQueryParams failed: %v", err)
	}
	if qp.Filter != `userName eq "bjensen"` {
		t.Fatalf("unexpected filter: %q", qp.Filter)
	}
	if qp.SortOrder != SortOrderDescending {
		t.Fatalf("expected sortOrder=descending, got %q", qp.SortOrder)
	}
	if qp.StartIndex == nil || *qp.StartIndex != 1 {
		t.Fatalf("expected startIndex normalized to 1, got %v", qp.StartIndex)
	}
	if qp.Count == nil || *qp.Count != 0 {
		t.Fatalf("expected negative count normalized to 0, got %v", qp.Count)
	}
	if len(qp.Attributes) != 2 || qp.Attributes[0] != "userName" || qp.Attributes[1] != "emails" {
		t.Fatalf("unexpected attributes: %v", qp.Attributes)
	}

	// Reject duplicate query params
	if _, err := ParseQueryParamsFromValues(url.Values{ParamFilter: {"a eq 1", "b eq 2"}}); err == nil {
		t.Fatal("expected error for duplicate filter param")
	}
	// Reject invalid sortOrder
	if _, err := ParseQueryParamsFromValues(url.Values{ParamSortOrder: {"random"}}); err == nil {
		t.Fatal("expected error for invalid sortOrder")
	}
}

func TestParsePatchOpAndBulkRequest(t *testing.T) {
	patchBody := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [
			{"op": "replace", "path": "emails[type eq \"work\"].value", "value": "new@example.com"},
			{"op": "remove", "path": "nickName"}
		]
	}`
	req := httptest.NewRequest(http.MethodPatch, "/Users/123", strings.NewReader(patchBody))
	req.Header.Set("Content-Type", "Application/SCIM+JSON; charset=utf-8")
	op, err := ParsePatchOp(req)
	if err != nil {
		t.Fatalf("ParsePatchOp failed: %v", err)
	}
	if len(op.Operations) != 2 {
		t.Fatalf("expected 2 operations, got %d", len(op.Operations))
	}

	// Remove without path must fail with noTarget
	badPatch := PatchOp{
		Schemas:    []string{SchemaPatchOp},
		Operations: []PatchOperation{{Op: PatchOpRemove}},
	}
	if err := badPatch.Validate(); err == nil {
		t.Fatal("expected noTarget error for remove without path")
	} else if scimErr, ok := err.(ErrorResponse); !ok || scimErr.SCIMType != ErrNoTarget {
		t.Fatalf("expected ErrNoTarget, got %v", err)
	}

	// BulkRequest validation
	bulk := BulkRequest{
		Schemas: []string{SchemaBulkRequest},
		Operations: []BulkOperation{
			{Method: BulkMethodPost, BulkID: "qwerty", Path: "/Users", Data: json.RawMessage(`{"userName":"alice"}`)},
			{Method: BulkMethodDelete, Path: "/Users/123"},
		},
	}
	if err := bulk.Validate(10); err != nil {
		t.Fatalf("expected valid bulk request, got %v", err)
	}
	if err := bulk.Validate(1); err == nil {
		t.Fatal("expected 413 error when exceeding maxOperations")
	} else if scimErr, ok := err.(ErrorResponse); !ok || scimErr.Status != "413" {
		t.Fatalf("expected 413 ErrorResponse, got %v", err)
	}
}

func TestParseFilter(t *testing.T) {
	validFilters := []string{
		`userName eq "bjensen"`,
		`name.familyName co "O'Malley"`,
		`title pr`,
		`meta.lastModified gt "2011-05-13T04:42:34Z"`,
		`title pr and userType eq "Employee"`,
		`title pr or userType eq "Intern"`,
		`userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")`,
		`userType ne "Employee" and not (emails co "example.com" or emails.value co "example.org")`,
		`emails[type eq "work" and value co "@example.com"]`,
		`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "Sales"`,
		`active eq true and age ge 21 and score lt 99.5 and manager eq null`,
	}

	for _, f := range validFilters {
		expr, err := ParseFilter(f)
		if err != nil {
			t.Errorf("ParseFilter(%q) failed: %v", f, err)
			continue
		}
		if expr.String() == "" {
			t.Errorf("ParseFilter(%q) returned empty String()", f)
		}
	}

	// Verify operator precedence: `a eq 1 or b eq 2 and c eq 3` => `or(a, and(b, c))`
	expr, err := ParseFilter(`a eq 1 or b eq 2 and c eq 3`)
	if err != nil {
		t.Fatalf("ParseFilter precedence test failed: %v", err)
	}
	logExpr, ok := expr.(LogicalExpr)
	if !ok || logExpr.Operator != LogicalOr {
		t.Fatalf("expected top-level OR, got %#v", expr)
	}
	if right, ok := logExpr.Right.(LogicalExpr); !ok || right.Operator != LogicalAnd {
		t.Fatalf("expected right child AND, got %#v", logExpr.Right)
	}

	invalidFilters := []string{
		``,
		`userName eq`,
		`userName invalidOp "foo"`,
		`userName eq "unterminated`,
		`not userName eq "foo"`,
		`(userName eq "foo"`,
		`emails[type eq "work"`,
		strings.Repeat("(", 70) + `a eq 1` + strings.Repeat(")", 70),
	}
	for _, f := range invalidFilters {
		if _, err := ParseFilter(f); err == nil {
			t.Errorf("expected ParseFilter(%q) to fail", f)
		}
	}
}

func TestWriteError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, NewErrorResponse(http.StatusConflict, ErrUniqueness, "userName already exists"))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d", w.Code)
	}
	if w.Header().Get("Content-Type") != MediaTypeSCIMJSON {
		t.Fatalf("expected %s, got %q", MediaTypeSCIMJSON, w.Header().Get("Content-Type"))
	}
}

func TestParsersNilRequestMaxBytesAndOmittedPathValidation(t *testing.T) {
	if _, err := ParseSearchRequest(nil); err == nil {
		t.Fatal("expected error for nil SearchRequest")
	}
	if _, err := ParsePatchOp(nil); err == nil {
		t.Fatal("expected error for nil PatchOp request")
	}
	if _, err := ParseBulkRequest(nil, 10); err == nil {
		t.Fatal("expected error for nil BulkRequest")
	}

	// Oversized request wrapped by http.MaxBytesReader should return 413
	bigBody := strings.Repeat(" ", 64) + `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/Users/1", strings.NewReader(bigBody))
	req.Header.Set("Content-Type", MediaTypeSCIMJSON)
	req.Body = http.MaxBytesReader(rec, req.Body, 16)
	_, err := ParsePatchOp(req)
	scimErr, ok := err.(ErrorResponse)
	if !ok || scimErr.Status != "413" {
		t.Fatalf("expected 413 ErrorResponse on MaxBytesError, got %#v", err)
	}

	// Omitted-path add/replace with primitive value must fail PatchOp.Validate()
	badPatch := PatchOp{
		Schemas: []string{SchemaPatchOp},
		Operations: []PatchOperation{
			{Op: PatchOpAdd, Value: "not-an-object"},
		},
	}
	if err := badPatch.Validate(); err == nil {
		t.Fatal("expected omitted-path add with non-object value to fail validation")
	}
}

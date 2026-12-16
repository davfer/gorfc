package rfc9865

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

func TestIsValidCursor(t *testing.T) {
	for _, valid := range []string{"", "VZUTiyhEQJ94IR", "ze7L30kMiiLX6x", "abc-123._~XYZ"} {
		if !IsValidCursor(valid) {
			t.Errorf("expected valid cursor %q", valid)
		}
	}
	for _, invalid := range []string{"bad/slash", "bad+plus", "bad=pad", "bad space", "bad?query", "bad#frag"} {
		if IsValidCursor(invalid) {
			t.Errorf("expected invalid cursor %q", invalid)
		}
	}
}

func TestParseCursorQuery(t *testing.T) {
	// First-page request with empty cursor (?cursor&count=10)
	req1 := httptest.NewRequest(http.MethodGet, "/Users?filter=userName%20sw%20%22J%22&cursor&count=10", nil)
	cq1, err := ParseCursorQuery(req1)
	if err != nil {
		t.Fatalf("ParseCursorQuery failed: %v", err)
	}
	if !cq1.HasCursor || cq1.Cursor != "" {
		t.Fatalf("expected HasCursor=true with empty Cursor, got HasCursor=%v Cursor=%q", cq1.HasCursor, cq1.Cursor)
	}
	if cq1.Count == nil || *cq1.Count != 10 {
		t.Fatalf("expected count=10, got %v", cq1.Count)
	}

	// Subsequent page with opaque cursor
	req2 := httptest.NewRequest(http.MethodGet, "/Users?cursor=VZUTiyhEQJ94IR&count=10", nil)
	cq2, err := ParseCursorQuery(req2)
	if err != nil {
		t.Fatalf("ParseCursorQuery page 2 failed: %v", err)
	}
	if !cq2.HasCursor || cq2.Cursor != "VZUTiyhEQJ94IR" {
		t.Fatalf("unexpected cursor: %+v", cq2)
	}

	// Invalid cursor characters return 400 invalidCursor
	reqBad := httptest.NewRequest(http.MethodGet, "/Users?cursor=invalid/cursor", nil)
	if _, err := ParseCursorQuery(reqBad); err == nil {
		t.Fatal("expected error for invalid cursor characters")
	} else if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != ErrInvalidCursor {
		t.Fatalf("expected ErrInvalidCursor, got %v", err)
	}

	// Duplicate cursor parameter returns invalidCursor
	reqDup := httptest.NewRequest(http.MethodGet, "/Users?cursor=a&cursor=b", nil)
	if _, err := ParseCursorQuery(reqDup); err == nil {
		t.Fatal("expected error for duplicate cursor")
	}
}

func TestParseSearchRequestAndJSONModels(t *testing.T) {
	body := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
		"attributes": ["displayName", "userName"],
		"filter": "displayName sw \"smith\"",
		"cursor": "",
		"count": 10
	}`
	req := httptest.NewRequest(http.MethodPost, "/Users/.search", strings.NewReader(body))
	req.Header.Set("Content-Type", rfc7644.MediaTypeSCIMJSON)

	parsed, err := ParseSearchRequest(req)
	if err != nil {
		t.Fatalf("ParseSearchRequest failed: %v", err)
	}
	if parsed.Cursor == nil || *parsed.Cursor != "" {
		t.Fatalf("expected non-nil empty cursor, got %v", parsed.Cursor)
	}
	if parsed.Count == nil || *parsed.Count != 10 {
		t.Fatalf("expected count=10, got %v", parsed.Count)
	}

	// ListResponse JSON round-trip with nextCursor and previousCursor
	lr := ListResponse{
		ListResponse: rfc7644.ListResponse{
			Schemas:      []string{rfc7644.SchemaListResponse},
			TotalResults: 100,
			ItemsPerPage: 10,
		},
		PreviousCursor: "ze7L30kMiiLX6x",
		NextCursor:     "YkU3OF86Pz0rGv",
	}
	b, err := json.Marshal(lr)
	if err != nil {
		t.Fatalf("marshal ListResponse: %v", err)
	}
	var decoded ListResponse
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal ListResponse: %v", err)
	}
	if decoded.NextCursor != "YkU3OF86Pz0rGv" || decoded.PreviousCursor != "ze7L30kMiiLX6x" {
		t.Fatalf("unexpected decoded cursors: %+v", decoded)
	}
}

func TestValidateCountAndPaginationConfig(t *testing.T) {
	initial := 25
	if err := ValidateCount(25, 100, &initial); err != nil {
		t.Fatalf("expected valid count, got %v", err)
	}
	if err := ValidateCount(150, 100, nil); err == nil {
		t.Fatal("expected error for count > maxPageSize")
	}
	if err := ValidateCount(10, 100, &initial); err == nil {
		t.Fatal("expected error when count differs from initialCount")
	}

	cfg := ServiceProviderConfig{
		ServiceProviderConfig: rfc7643.ServiceProviderConfig{
			Schemas: []string{rfc7643.SchemaServiceProviderConfig},
		},
		Pagination: &PaginationConfig{
			Cursor:                  true,
			Index:                   true,
			DefaultPaginationMethod: PaginationMethodCursor,
			DefaultPageSize:         100,
			MaxPageSize:             250,
			CursorTimeout:           3600,
		},
	}
	if err := cfg.Pagination.Validate(); err != nil {
		t.Fatalf("expected valid pagination config, got %v", err)
	}

	badCfg := PaginationConfig{
		Cursor:                  false,
		Index:                   true,
		DefaultPaginationMethod: PaginationMethodCursor,
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected error when defaultPaginationMethod='cursor' with cursor=false")
	}
}

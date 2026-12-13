package rfc9865

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
)

// IsValidCursor reports whether cursor conforms to RFC 9865 Section 2:
// cursor values MUST only contain characters from the RFC 3986 Section 2.3 unreserved set:
//
//	unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
//
// An empty string ("") is valid and indicates a first-page cursor query.
// Reference: RFC 9865, Section 2 & RFC 3986, Section 2.3
func IsValidCursor(cursor string) bool {
	for i := 0; i < len(cursor); i++ {
		if !isUnreservedChar(cursor[i]) {
			return false
		}
	}
	return true
}

func isUnreservedChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// ParseCursorQuery extracts RFC 9865 and RFC 7644 query parameters from an HTTP GET request.
// Reference: RFC 9865, Section 2 & Section 2.1
func ParseCursorQuery(r *http.Request) (CursorQuery, error) {
	if r == nil || r.URL == nil {
		return CursorQuery{}, nil
	}
	return ParseCursorQueryFromValues(r.URL.Query())
}

// ParseCursorQueryFromValues extracts and validates RFC 9865 cursor pagination query parameters
// from url.Values, returning an rfc7644.ErrorResponse (400 invalidCursor/invalidCount/etc.) on failure.
// Reference: RFC 9865, Section 2 & Section 2.1
func ParseCursorQueryFromValues(values url.Values) (CursorQuery, error) {
	base, err := rfc7644.ParseQueryParamsFromValues(values)
	if err != nil {
		return CursorQuery{}, err
	}
	cq := CursorQuery{QueryParams: base}
	if values == nil {
		return cq, nil
	}

	cursors, ok := values[ParamCursor]
	if !ok || len(cursors) == 0 {
		return cq, nil
	}
	if len(cursors) > 1 {
		return CursorQuery{}, rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCursor, "duplicate cursor parameter")
	}
	if !IsValidCursor(cursors[0]) {
		return CursorQuery{}, rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCursor, "cursor contains characters outside RFC 3986 unreserved set")
	}
	cq.HasCursor = true
	cq.Cursor = cursors[0]
	return cq, nil
}

// ParseSearchRequest parses and validates an RFC 9865 POST /.search HTTP request body.
// Reference: RFC 9865, Section 3 & RFC 7644, Section 3.4.3
func ParseSearchRequest(r *http.Request) (SearchRequest, error) {
	if r == nil || r.Body == nil {
		return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "request body is required")
	}
	if !rfc7644.IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "Content-Type must be "+rfc7644.MediaTypeSCIMJSON)
	}
	var req SearchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large")
		}
		return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "invalid SearchRequest JSON body")
	}

	hasSearchSchema := false
	for _, s := range req.Schemas {
		if strings.EqualFold(s, rfc7644.SchemaSearchRequest) {
			hasSearchSchema = true
			break
		}
	}
	if !hasSearchSchema {
		return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "schemas must include "+rfc7644.SchemaSearchRequest)
	}

	if req.Cursor != nil && !IsValidCursor(*req.Cursor) {
		return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCursor, "cursor contains characters outside RFC 3986 unreserved set")
	}
	if req.SortOrder != "" {
		lower := strings.ToLower(req.SortOrder)
		if lower != rfc7644.SortOrderAscending && lower != rfc7644.SortOrderDescending {
			return SearchRequest{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "sortOrder must be 'ascending' or 'descending'")
		}
		req.SortOrder = lower
	}
	if req.StartIndex != nil && *req.StartIndex < 1 {
		one := 1
		req.StartIndex = &one
	}
	if req.Count != nil && *req.Count < 0 {
		zero := 0
		req.Count = &zero
	}
	return req, nil
}

// ValidateCount checks whether count satisfies RFC 9865 Section 2.1 rules:
//   - count must be >= 0
//   - if maxPageSize > 0, count must be <= maxPageSize
//   - if initialCount != nil (subsequent page request), count must equal *initialCount
//
// Returns an rfc7644.ErrorResponse with scimType "invalidCount" on violation.
// Reference: RFC 9865, Section 2.1, Table 3
func ValidateCount(count int, maxPageSize int, initialCount *int) error {
	if count < 0 {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCount, "count must not be negative")
	}
	if maxPageSize > 0 && count > maxPageSize {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCount, fmt.Sprintf("count %d exceeds maxPageSize %d", count, maxPageSize))
	}
	if initialCount != nil && count != *initialCount {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, ErrInvalidCount, "count must match the count value of the initial query")
	}
	return nil
}

// Validate checks internal consistency of a ServiceProviderConfig PaginationConfig.
// Reference: RFC 9865, Section 4
func (p PaginationConfig) Validate() error {
	switch p.DefaultPaginationMethod {
	case "":
	case PaginationMethodCursor:
		if !p.Cursor {
			return errors.New("rfc9865: defaultPaginationMethod 'cursor' requires cursor support to be true")
		}
	case PaginationMethodIndex:
		if !p.Index {
			return errors.New("rfc9865: defaultPaginationMethod 'index' requires index support to be true")
		}
	default:
		return fmt.Errorf("rfc9865: invalid defaultPaginationMethod %q", p.DefaultPaginationMethod)
	}
	if p.DefaultPageSize < 0 || p.MaxPageSize < 0 || p.CursorTimeout < 0 {
		return errors.New("rfc9865: defaultPageSize, maxPageSize, and cursorTimeout must be non-negative")
	}
	if p.DefaultPageSize > 0 && p.MaxPageSize > 0 && p.DefaultPageSize > p.MaxPageSize {
		return errors.New("rfc9865: defaultPageSize must not exceed maxPageSize")
	}
	return nil
}

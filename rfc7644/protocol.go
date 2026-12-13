package rfc7644

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/davfer/gorfc/rfc8259"
	"github.com/davfer/gorfc/rfc9110"
)

// IsSCIMMediaType checks case-insensitively whether contentType has a base media type of
// "application/scim+json" (or "application/json", which RFC 7644 Section 3.1 allows servers to accept).
// Reference: RFC 7644, Section 3.1 & Section 8.1
func IsSCIMMediaType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mediaType == MediaTypeSCIMJSON || mediaType == rfc8259.MediaTypeJSON
}

// ParseQueryParams extracts and validates SCIM 2.0 query parameters from an HTTP request URL.
// Reference: RFC 7644, Sections 3.4.2 & 3.9
func ParseQueryParams(r *http.Request) (QueryParams, error) {
	if r == nil || r.URL == nil {
		return QueryParams{}, nil
	}
	return ParseQueryParamsFromValues(r.URL.Query())
}

// ParseQueryParamsFromValues extracts and validates SCIM 2.0 query parameters from url.Values.
// Per RFC 7644 Section 3.4.2.4:
//   - startIndex values less than 1 are interpreted as 1.
//   - negative count values are interpreted as 0.
//
// Reference: RFC 7644, Sections 3.4.2, 3.4.2.3, 3.4.2.4 & 3.9
func ParseQueryParamsFromValues(values url.Values) (QueryParams, error) {
	var qp QueryParams
	if values == nil {
		return qp, nil
	}

	singleParam := func(name string) (string, bool, error) {
		vals, ok := values[name]
		if !ok || len(vals) == 0 {
			return "", false, nil
		}
		if len(vals) > 1 {
			return "", false, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, fmt.Sprintf("duplicate %s query parameter", name))
		}
		return vals[0], true, nil
	}

	if v, ok, err := singleParam(ParamFilter); err != nil {
		return QueryParams{}, err
	} else if ok {
		qp.Filter = v
	}

	if v, ok, err := singleParam(ParamSortBy); err != nil {
		return QueryParams{}, err
	} else if ok {
		qp.SortBy = v
	}

	if v, ok, err := singleParam(ParamSortOrder); err != nil {
		return QueryParams{}, err
	} else if ok && v != "" {
		lower := strings.ToLower(v)
		if lower != SortOrderAscending && lower != SortOrderDescending {
			return QueryParams{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, "sortOrder must be 'ascending' or 'descending'")
		}
		qp.SortOrder = lower
	}

	if v, ok, err := singleParam(ParamStartIndex); err != nil {
		return QueryParams{}, err
	} else if ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return QueryParams{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, "startIndex must be an integer")
		}
		if n < 1 {
			n = 1
		}
		qp.StartIndex = &n
	}

	if v, ok, err := singleParam(ParamCount); err != nil {
		return QueryParams{}, err
	} else if ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return QueryParams{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, "count must be an integer")
		}
		if n < 0 {
			n = 0
		}
		qp.Count = &n
	}

	if v, ok, err := singleParam(ParamAttributes); err != nil {
		return QueryParams{}, err
	} else if ok && v != "" {
		qp.Attributes = splitCSVParams(v)
	}

	if v, ok, err := singleParam(ParamExcludedAttributes); err != nil {
		return QueryParams{}, err
	} else if ok && v != "" {
		qp.ExcludedAttributes = splitCSVParams(v)
	}

	return qp, nil
}

func splitCSVParams(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ParseSearchRequest parses and validates a SCIM 2.0 POST /.search HTTP request.
// Reference: RFC 7644, Section 3.4.3
func ParseSearchRequest(r *http.Request) (SearchRequest, error) {
	if r == nil || r.Body == nil {
		return SearchRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "request body is required")
	}
	if !IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		return SearchRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "Content-Type must be "+MediaTypeSCIMJSON)
	}
	var req SearchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return SearchRequest{}, NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large")
		}
		return SearchRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "invalid SearchRequest JSON body")
	}
	if !hasSchema(req.Schemas, SchemaSearchRequest) {
		return SearchRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "schemas must include "+SchemaSearchRequest)
	}
	if req.SortOrder != "" {
		lower := strings.ToLower(req.SortOrder)
		if lower != SortOrderAscending && lower != SortOrderDescending {
			return SearchRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, "sortOrder must be 'ascending' or 'descending'")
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

// Validate validates a PatchOp message per RFC 7644 Section 3.5.2.
// Reference: RFC 7644, Section 3.5.2
func (p PatchOp) Validate() error {
	if !hasSchema(p.Schemas, SchemaPatchOp) {
		return NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "schemas must include "+SchemaPatchOp)
	}
	if len(p.Operations) == 0 {
		return NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "Operations must contain at least one operation")
	}
	for i, op := range p.Operations {
		switch strings.ToLower(op.Op) {
		case PatchOpAdd:
			if op.Value == nil {
				return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: add requires a value", i))
			}
			if strings.TrimSpace(op.Path) == "" && !isJSONObjectValue(op.Value) {
				return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: add with omitted path requires a JSON object value", i))
			}
		case PatchOpRemove:
			if strings.TrimSpace(op.Path) == "" {
				return NewErrorResponse(http.StatusBadRequest, ErrNoTarget, fmt.Sprintf("Operations[%d]: remove requires a path", i))
			}
		case PatchOpReplace:
			if op.Value == nil {
				return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: replace requires a value", i))
			}
			if strings.TrimSpace(op.Path) == "" && !isJSONObjectValue(op.Value) {
				return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: replace with omitted path requires a JSON object value", i))
			}
		default:
			return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: unsupported op %q", i, op.Op))
		}
		if op.Path != "" {
			if _, err := ParseAttributePath(op.Path); err != nil {
				return NewErrorResponse(http.StatusBadRequest, ErrInvalidPath, fmt.Sprintf("Operations[%d]: %v", i, err))
			}
		}
	}
	return nil
}

// ParsePatchOp parses and validates a SCIM 2.0 PATCH HTTP request.
// Reference: RFC 7644, Section 3.5.2
func ParsePatchOp(r *http.Request) (PatchOp, error) {
	if r == nil || r.Body == nil {
		return PatchOp{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "request body is required")
	}
	if !IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		return PatchOp{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "Content-Type must be "+MediaTypeSCIMJSON)
	}
	var op PatchOp
	if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return PatchOp{}, NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large")
		}
		return PatchOp{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "invalid PatchOp JSON body")
	}
	if err := op.Validate(); err != nil {
		return PatchOp{}, err
	}
	return op, nil
}

// Validate validates a BulkRequest message per RFC 7644 Section 3.7.
// If maxOperations > 0 and len(Operations) exceeds maxOperations, returns HTTP 413 Payload Too Large.
// Reference: RFC 7644, Section 3.7
func (b BulkRequest) Validate(maxOperations int) error {
	if !hasSchema(b.Schemas, SchemaBulkRequest) {
		return NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "schemas must include "+SchemaBulkRequest)
	}
	if len(b.Operations) == 0 {
		return NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "Operations must contain at least one operation")
	}
	if maxOperations > 0 && len(b.Operations) > maxOperations {
		return NewErrorResponse(http.StatusRequestEntityTooLarge, ErrTooMany, fmt.Sprintf("bulk request exceeds maxOperations limit of %d", maxOperations))
	}
	for i, op := range b.Operations {
		method := strings.ToUpper(op.Method)
		switch method {
		case BulkMethodPost, BulkMethodPut, BulkMethodPatch, BulkMethodDelete:
		default:
			return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: invalid bulk method %q", i, op.Method))
		}
		if strings.TrimSpace(op.Path) == "" || !strings.HasPrefix(op.Path, "/") {
			return NewErrorResponse(http.StatusBadRequest, ErrInvalidPath, fmt.Sprintf("Operations[%d]: path must be a relative URI starting with '/'", i))
		}
		if method == BulkMethodPost && strings.TrimSpace(op.BulkID) == "" {
			return NewErrorResponse(http.StatusBadRequest, ErrInvalidValue, fmt.Sprintf("Operations[%d]: POST operation requires bulkId", i))
		}
	}
	return nil
}

// ParseBulkRequest parses and validates a SCIM 2.0 Bulk HTTP request.
// Reference: RFC 7644, Section 3.7
func ParseBulkRequest(r *http.Request, maxOperations int) (BulkRequest, error) {
	if r == nil || r.Body == nil {
		return BulkRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "request body is required")
	}
	if !IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		return BulkRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "Content-Type must be "+MediaTypeSCIMJSON)
	}
	var req BulkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return BulkRequest{}, NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large")
		}
		return BulkRequest{}, NewErrorResponse(http.StatusBadRequest, ErrInvalidSyntax, "invalid BulkRequest JSON body")
	}
	if err := req.Validate(maxOperations); err != nil {
		return BulkRequest{}, err
	}
	return req, nil
}

// WriteJSON writes a JSON response with Content-Type set to "application/scim+json".
// Reference: RFC 7644, Section 3.1
func WriteJSON(w http.ResponseWriter, statusCode int, v any) error {
	w.Header().Set(rfc9110.HeaderContentType, MediaTypeSCIMJSON)
	w.WriteHeader(statusCode)
	return json.NewEncoder(w).Encode(v)
}

// WriteError writes a SCIM ErrorResponse with Content-Type "application/scim+json"
// and the HTTP status code parsed from errResp.Status (defaulting to 400).
// Reference: RFC 7644, Section 3.12
func WriteError(w http.ResponseWriter, errResp ErrorResponse) {
	if len(errResp.Schemas) == 0 {
		errResp.Schemas = []string{SchemaError}
	}
	status := http.StatusBadRequest
	if errResp.Status != "" {
		if parsed, err := errResp.Status.Int(); err == nil && parsed >= 100 && parsed <= 599 {
			status = parsed
		}
	} else {
		errResp.Status = StatusCode(strconv.Itoa(status))
	}
	_ = WriteJSON(w, status, errResp)
}

func hasSchema(schemas []string, target string) bool {
	for _, s := range schemas {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func isJSONObjectValue(v any) bool {
	if v == nil {
		return false
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	return rv.Kind() == reflect.Map || rv.Kind() == reflect.Struct
}

// Package rfc7644 implements the SCIM 2.0 Protocol message models (ListResponse,
// SearchRequest, PatchOp, BulkRequest, BulkResponse, ErrorResponse), HTTP parsers/writers,
// and RFC 7644 filter and attribute path AST parsers.
package rfc7644

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SCIM 2.0 Media Type registered in the IANA Media Types Registry.
// Reference: RFC 7644, Section 8.1
const (
	// MediaTypeSCIMJSON is the MIME media type for SCIM 2.0 JSON payloads.
	// Reference: RFC 7644, Section 3.1 & Section 8.1
	MediaTypeSCIMJSON = "application/scim+json"
)

// SCIM 2.0 API Message Schema URIs.
// Reference: RFC 7644, Sections 3.4.2, 3.4.3, 3.5.2, 3.7 & 3.12
const (
	SchemaListResponse  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaSearchRequest = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	SchemaPatchOp       = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaBulkRequest   = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	SchemaBulkResponse  = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
	SchemaError         = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// Standard SCIM 2.0 Endpoint Paths.
// Reference: RFC 7644, Section 3.2 & Section 4
const (
	EndpointUsers                 = "/Users"
	EndpointGroups                = "/Groups"
	EndpointMe                    = "/Me"
	EndpointServiceProviderConfig = "/ServiceProviderConfig"
	EndpointResourceTypes         = "/ResourceTypes"
	EndpointSchemas               = "/Schemas"
	EndpointBulk                  = "/Bulk"
	EndpointSearch                = "/.search"
)

// Standard SCIM 2.0 URL Query Parameter Names.
// Reference: RFC 7644, Section 3.4.2 & Section 3.9
const (
	ParamFilter             = "filter"
	ParamSortBy             = "sortBy"
	ParamSortOrder          = "sortOrder"
	ParamStartIndex         = "startIndex"
	ParamCount              = "count"
	ParamAttributes         = "attributes"
	ParamExcludedAttributes = "excludedAttributes"
)

// Standard SCIM 2.0 Sort Order Values.
// Reference: RFC 7644, Section 3.4.2.3
const (
	SortOrderAscending  = "ascending"
	SortOrderDescending = "descending"
)

// Standard SCIM 2.0 PATCH Operation Types.
// Reference: RFC 7644, Section 3.5.2
const (
	PatchOpAdd     = "add"
	PatchOpRemove  = "remove"
	PatchOpReplace = "replace"
)

// Standard SCIM 2.0 Bulk Operation HTTP Methods.
// Reference: RFC 7644, Section 3.7
const (
	BulkMethodPost   = "POST"
	BulkMethodPut    = "PUT"
	BulkMethodPatch  = "PATCH"
	BulkMethodDelete = "DELETE"
)

// Standard SCIM 2.0 Detail Error Keyword Values ("scimType") for HTTP 400 Bad Request responses.
// Reference: RFC 7644, Section 3.12, Table 9
const (
	ErrInvalidFilter = "invalidFilter"
	ErrTooMany       = "tooMany"
	ErrUniqueness    = "uniqueness"
	ErrMutability    = "mutability"
	ErrInvalidSyntax = "invalidSyntax"
	ErrInvalidPath   = "invalidPath"
	ErrNoTarget      = "noTarget"
	ErrInvalidValue  = "invalidValue"
	ErrInvalidVers   = "invalidVers"
	ErrSensitive     = "sensitive"
)

// StatusCode represents an HTTP status code serialized as a JSON string per RFC 7644
// (e.g., "400"), while also accepting numeric JSON values when unmarshaling for interoperability.
// Reference: RFC 7644, Section 3.7.3 & Section 3.12
type StatusCode string

// Int parses the StatusCode as an integer HTTP status code.
func (s StatusCode) Int() (int, error) {
	return strconv.Atoi(string(s))
}

// MarshalJSON serializes StatusCode as a JSON string per RFC 7644 Section 3.12.
func (s StatusCode) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(s))
}

// UnmarshalJSON parses either a JSON string ("400") or JSON integer (400) into StatusCode.
func (s *StatusCode) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = StatusCode(str)
		return nil
	}
	var num int
	if err := json.Unmarshal(data, &num); err == nil {
		*s = StatusCode(strconv.Itoa(num))
		return nil
	}
	return fmt.Errorf("rfc7644: status must be a string or integer")
}

// ErrorResponse represents a SCIM 2.0 Error Response message
// ("urn:ietf:params:scim:api:messages:2.0:Error").
// Reference: RFC 7644, Section 3.12
type ErrorResponse struct {
	Schemas  []string   `json:"schemas"`
	SCIMType string     `json:"scimType,omitempty"`
	Detail   string     `json:"detail,omitempty"`
	Status   StatusCode `json:"status"`
}

// NewErrorResponse creates a spec-compliant ErrorResponse with the Error schema URN populated.
// Reference: RFC 7644, Section 3.12
func NewErrorResponse(httpStatus int, scimType string, detail string) ErrorResponse {
	return ErrorResponse{
		Schemas:  []string{SchemaError},
		SCIMType: scimType,
		Detail:   detail,
		Status:   StatusCode(strconv.Itoa(httpStatus)),
	}
}

// Error implements Go's standard error interface.
func (e ErrorResponse) Error() string {
	var parts []string
	if e.Status != "" {
		parts = append(parts, string(e.Status))
	}
	if e.SCIMType != "" {
		parts = append(parts, e.SCIMType)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	if len(parts) == 0 {
		return "scim error"
	}
	return strings.Join(parts, ": ")
}

// ListResponse represents a SCIM 2.0 query/search response
// ("urn:ietf:params:scim:api:messages:2.0:ListResponse").
// Reference: RFC 7644, Section 3.4.2
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex,omitempty"`
	ItemsPerPage int      `json:"itemsPerPage,omitempty"`
	Resources    []any    `json:"Resources,omitempty"`
}

// SearchRequest represents a SCIM 2.0 POST /.search request payload
// ("urn:ietf:params:scim:api:messages:2.0:SearchRequest").
// Reference: RFC 7644, Section 3.4.3
type SearchRequest struct {
	Schemas            []string `json:"schemas"`
	Attributes         []string `json:"attributes,omitempty"`
	ExcludedAttributes []string `json:"excludedAttributes,omitempty"`
	Filter             string   `json:"filter,omitempty"`
	SortBy             string   `json:"sortBy,omitempty"`
	SortOrder          string   `json:"sortOrder,omitempty"`
	StartIndex         *int     `json:"startIndex,omitempty"`
	Count              *int     `json:"count,omitempty"`
}

// PatchOperation represents a single modification operation inside a PatchOp request.
// Reference: RFC 7644, Section 3.5.2
type PatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	Value any    `json:"value,omitempty"`
}

// PatchOp represents a SCIM 2.0 PATCH request payload
// ("urn:ietf:params:scim:api:messages:2.0:PatchOp").
// Reference: RFC 7644, Section 3.5.2
type PatchOp struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}

// BulkOperation represents a single operation inside a SCIM BulkRequest.
// Reference: RFC 7644, Section 3.7
type BulkOperation struct {
	Method  string          `json:"method"`
	BulkID  string          `json:"bulkId,omitempty"`
	Version string          `json:"version,omitempty"`
	Path    string          `json:"path"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// BulkRequest represents a SCIM 2.0 Bulk Request payload
// ("urn:ietf:params:scim:api:messages:2.0:BulkRequest").
// Reference: RFC 7644, Section 3.7
type BulkRequest struct {
	Schemas      []string        `json:"schemas"`
	FailOnErrors int             `json:"failOnErrors,omitempty"`
	Operations   []BulkOperation `json:"Operations"`
}

// BulkResponseOperation represents a single operation outcome inside a SCIM BulkResponse.
// Reference: RFC 7644, Section 3.7.3
type BulkResponseOperation struct {
	Method   string         `json:"method"`
	BulkID   string         `json:"bulkId,omitempty"`
	Version  string         `json:"version,omitempty"`
	Location string         `json:"location,omitempty"`
	Status   StatusCode     `json:"status"`
	Response *ErrorResponse `json:"response,omitempty"`
}

// BulkResponse represents a SCIM 2.0 Bulk Response payload
// ("urn:ietf:params:scim:api:messages:2.0:BulkResponse").
// Reference: RFC 7644, Section 3.7.3
type BulkResponse struct {
	Schemas    []string                `json:"schemas"`
	Operations []BulkResponseOperation `json:"Operations"`
}

// QueryParams holds parsed URL query parameters for SCIM 2.0 GET queries.
// Reference: RFC 7644, Section 3.4.2 & Section 3.9
type QueryParams struct {
	Filter             string
	SortBy             string
	SortOrder          string
	StartIndex         *int
	Count              *int
	Attributes         []string
	ExcludedAttributes []string
}

package rfc9865

import (
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

// RFC 9865 URL Query Parameter Names.
// Reference: RFC 9865, Section 2, Table 1
const (
	// ParamCursor carries the opaque cursor value from a previous page's nextCursor or previousCursor.
	// It MUST be empty or omitted on the first request of a cursor-paginated query.
	// Reference: RFC 9865, Section 2
	ParamCursor = "cursor"

	// ParamCount specifies the desired maximum number of query results per page.
	// Reference: RFC 9865, Section 2 & RFC 7644, Section 3.4.2.4
	ParamCount = rfc7644.ParamCount
)

// RFC 9865 Pagination Method Identifiers for ServiceProviderConfig.
// Reference: RFC 9865, Section 4
const (
	PaginationMethodCursor = "cursor"
	PaginationMethodIndex  = "index"
)

// RFC 9865 SCIM Detail Error Keyword Values ("scimType") for HTTP 400 Bad Request responses.
// Extends RFC 7644 Section 3.12 Table 9.
// Reference: RFC 9865, Section 2.1, Table 3
const (
	// ErrInvalidCursor indicates the cursor value is malformed, unrecognized, or invalid for the query.
	// Reference: RFC 9865, Section 2.1
	ErrInvalidCursor = "invalidCursor"

	// ErrExpiredCursor indicates the cursor exceeded the service provider's cursorTimeout.
	// Reference: RFC 9865, Section 2.1
	ErrExpiredCursor = "expiredCursor"

	// ErrInvalidCount indicates the count value is outside [0, maxPageSize] or differs from the initial query.
	// Reference: RFC 9865, Section 2.1
	ErrInvalidCount = "invalidCount"
)

// PaginationConfig represents the optional "pagination" complex attribute added to
// /ServiceProviderConfig by RFC 9865.
// Reference: RFC 9865, Section 4
type PaginationConfig struct {
	Cursor                  bool   `json:"cursor"`                            // REQUIRED
	Index                   bool   `json:"index"`                             // REQUIRED
	DefaultPaginationMethod string `json:"defaultPaginationMethod,omitempty"` // OPTIONAL ("cursor" or "index")
	DefaultPageSize         int    `json:"defaultPageSize,omitempty"`         // OPTIONAL (> 0)
	MaxPageSize             int    `json:"maxPageSize,omitempty"`             // OPTIONAL (> 0)
	CursorTimeout           int    `json:"cursorTimeout,omitempty"`           // OPTIONAL (minimum validity in seconds)
}

// ServiceProviderConfig extends rfc7643.ServiceProviderConfig with the RFC 9865 "pagination" attribute.
// Reference: RFC 9865, Section 4 & RFC 7643, Section 5
type ServiceProviderConfig struct {
	rfc7643.ServiceProviderConfig
	Pagination *PaginationConfig `json:"pagination,omitempty"`
}

// ListResponse extends rfc7644.ListResponse with cursor-based pagination response attributes.
// Note: Service providers unable to estimate totalResults MAY omit totalResults when using
// cursor pagination; use TotalResultsPtr if omitting zero is desired, or TotalResults on the embedded struct.
// Reference: RFC 9865, Section 2, Table 2
type ListResponse struct {
	rfc7644.ListResponse
	NextCursor     string `json:"nextCursor,omitempty"`
	PreviousCursor string `json:"previousCursor,omitempty"`
}

// SearchRequest extends rfc7644.SearchRequest with the optional cursor attribute for POST /.search queries.
// A non-nil pointer pointing to "" represents an explicit first-page cursor request ("cursor": "").
// Reference: RFC 9865, Section 3
type SearchRequest struct {
	rfc7644.SearchRequest
	Cursor *string `json:"cursor,omitempty"`
}

// CursorQuery represents parsed GET query parameters including RFC 9865 cursor pagination fields.
// Reference: RFC 9865, Section 2
type CursorQuery struct {
	rfc7644.QueryParams
	HasCursor bool   // True if the "cursor" parameter was present (even if empty, e.g. ?cursor or ?cursor=)
	Cursor    string // Opaque cursor string; empty for the first page
}

// CursorValidator defines an extendable contract for validating opaque cursor tokens
// (e.g., verifying HMAC signatures, decrypting cursors, or checking expiry/query binding).
// Reference: RFC 9865, Section 2.1 & Section 5.2
type CursorValidator interface {
	ValidateCursor(cursor string) error
}

// CursorValidatorFunc is a function adapter implementing CursorValidator.
type CursorValidatorFunc func(cursor string) error

// ValidateCursor invokes the underlying function.
func (f CursorValidatorFunc) ValidateCursor(cursor string) error {
	return f(cursor)
}

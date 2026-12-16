package scim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/scim/patch"
)

const defaultMaxBodyBytes int64 = 1 << 20 // 1 MiB

// Page represents a single page of resources returned by ResourceStore.List.
// Supports both index-based (RFC 7644) and cursor-based (RFC 9865) pagination.
type Page[T any] struct {
	Resources      []T
	TotalResults   int
	StartIndex     int
	NextCursor     string
	PreviousCursor string
}

// ResourceStore abstracts persistence and lifecycle operations for a SCIM resource type T
// (e.g., rfc7643.User, rfc7643.Group, rfc9944.Device, or any custom resource struct).
// Implementations should return rfc7644.ErrorResponse for protocol errors (404, 409 uniqueness,
// 400 invalidFilter / invalidCursor / mutability, etc.).
type ResourceStore[T any] interface {
	Create(ctx context.Context, resource T) (T, error)
	Get(ctx context.Context, id string) (T, error)
	List(ctx context.Context, query rfc9865.CursorQuery) (Page[T], error)
	Replace(ctx context.Context, id string, resource T) (T, error)
	Patch(ctx context.Context, id string, pp *patch.ParsedPatch) (T, error)
	Delete(ctx context.Context, id string) error
}

// ResourceMetaExtractor extracts Location and Version (ETag) from a resource for HTTP headers.
type ResourceMetaExtractor[T any] func(resource T) (location string, version string)

// ResourceHandler implements a spec-compliant SCIM 2.0 HTTP handler for a resource endpoint
// (GET list, POST create, POST /.search, GET /{id}, PUT /{id}, PATCH /{id}, DELETE /{id}).
// Reference: RFC 7644, Sections 3.2, 3.3, 3.4, 3.5 & 3.6; RFC 9865, Sections 2 & 3
type ResourceHandler[T any] struct {
	endpoint      string
	store         ResourceStore[T]
	metaExtractor ResourceMetaExtractor[T]
	maxBodyBytes  int64
}

// NewResourceHandler constructs a ResourceHandler for endpoint (e.g., "/Users") backed by store.
func NewResourceHandler[T any](endpoint string, store ResourceStore[T], metaExtractor ResourceMetaExtractor[T]) *ResourceHandler[T] {
	return &ResourceHandler[T]{
		endpoint:      strings.TrimSuffix(endpoint, "/"),
		store:         store,
		metaExtractor: metaExtractor,
		maxBodyBytes:  defaultMaxBodyBytes,
	}
}

// SetMaxBodyBytes sets the maximum allowed request body size in bytes for POST/PUT/PATCH requests.
// Values <= 0 disable the default 1 MiB limit.
func (h *ResourceHandler[T]) SetMaxBodyBytes(limit int64) *ResourceHandler[T] {
	h.maxBodyBytes = limit
	return h
}

// ServeHTTP dispatches SCIM CRUD, PATCH, list, and /.search operations for this resource endpoint.
func (h *ResourceHandler[T]) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusInternalServerError, "", "resource store not configured"))
		return
	}

	tail := extractTrailingSegment(r.URL.Path, h.endpoint)

	// POST /{Endpoint}/.search (RFC 7644 Section 3.4.3 & RFC 9865 Section 3)
	if tail == ".search" {
		if r.Method != http.MethodPost {
			rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "only POST is allowed on /.search"))
			return
		}
		h.handleSearch(w, r)
		return
	}

	// Collection endpoint: /{Endpoint}
	if tail == "" {
		switch r.Method {
		case http.MethodGet:
			h.handleList(w, r)
		case http.MethodPost:
			h.handleCreate(w, r)
		default:
			rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "method not allowed on collection endpoint"))
		}
		return
	}

	// Single resource endpoint: /{Endpoint}/{id}
	if strings.Contains(tail, "/") {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusNotFound, "", "resource not found"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.handleGet(w, r, tail)
	case http.MethodPut:
		h.handleReplace(w, r, tail)
	case http.MethodPatch:
		h.handlePatch(w, r, tail)
	case http.MethodDelete:
		h.handleDelete(w, r, tail)
	default:
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "method not allowed on resource endpoint"))
	}
}

func (h *ResourceHandler[T]) handleList(w http.ResponseWriter, r *http.Request) {
	query, err := rfc9865.ParseCursorQuery(r)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	page, err := h.store.List(r.Context(), query)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.writeListResponse(w, page)
}

func (h *ResourceHandler[T]) handleSearch(w http.ResponseWriter, r *http.Request) {
	if h.maxBodyBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	}
	req, err := rfc9865.ParseSearchRequest(r)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	query := rfc9865.CursorQuery{
		QueryParams: rfc7644.QueryParams{
			Filter:             req.Filter,
			SortBy:             req.SortBy,
			SortOrder:          req.SortOrder,
			StartIndex:         req.StartIndex,
			Count:              req.Count,
			Attributes:         req.Attributes,
			ExcludedAttributes: req.ExcludedAttributes,
		},
	}
	if req.Cursor != nil {
		query.HasCursor = true
		query.Cursor = *req.Cursor
	}
	page, err := h.store.List(r.Context(), query)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.writeListResponse(w, page)
}

func (h *ResourceHandler[T]) writeListResponse(w http.ResponseWriter, page Page[T]) {
	resources := make([]any, len(page.Resources))
	for i, res := range page.Resources {
		resources[i] = res
	}
	resp := rfc9865.ListResponse{
		ListResponse: rfc7644.ListResponse{
			Schemas:      []string{rfc7644.SchemaListResponse},
			TotalResults: page.TotalResults,
			StartIndex:   page.StartIndex,
			ItemsPerPage: len(resources),
			Resources:    resources,
		},
		NextCursor:     page.NextCursor,
		PreviousCursor: page.PreviousCursor,
	}
	_ = rfc7644.WriteJSON(w, http.StatusOK, resp)
}

func (h *ResourceHandler[T]) handleCreate(w http.ResponseWriter, r *http.Request) {
	if !rfc7644.IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "Content-Type must be "+rfc7644.MediaTypeSCIMJSON))
		return
	}
	if h.maxBodyBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	}
	var payload T
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large"))
			return
		}
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "invalid JSON payload"))
		return
	}
	created, err := h.store.Create(r.Context(), payload)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.setResourceHeaders(w, created)
	_ = rfc7644.WriteJSON(w, http.StatusCreated, created)
}

func (h *ResourceHandler[T]) handleGet(w http.ResponseWriter, r *http.Request, id string) {
	res, err := h.store.Get(r.Context(), id)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.setResourceHeaders(w, res)
	_ = rfc7644.WriteJSON(w, http.StatusOK, res)
}

func (h *ResourceHandler[T]) handleReplace(w http.ResponseWriter, r *http.Request, id string) {
	if !rfc7644.IsSCIMMediaType(r.Header.Get(rfc9110.HeaderContentType)) {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "Content-Type must be "+rfc7644.MediaTypeSCIMJSON))
		return
	}
	if h.maxBodyBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	}
	var payload T
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large"))
			return
		}
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "invalid JSON payload"))
		return
	}
	updated, err := h.store.Replace(r.Context(), id, payload)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.setResourceHeaders(w, updated)
	_ = rfc7644.WriteJSON(w, http.StatusOK, updated)
}

func (h *ResourceHandler[T]) handlePatch(w http.ResponseWriter, r *http.Request, id string) {
	if h.maxBodyBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	}
	pp, err := patch.ParseRequest(r)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	updated, err := h.store.Patch(r.Context(), id, pp)
	if err != nil {
		writeSCIMError(w, err)
		return
	}
	h.setResourceHeaders(w, updated)
	_ = rfc7644.WriteJSON(w, http.StatusOK, updated)
}

func (h *ResourceHandler[T]) handleDelete(w http.ResponseWriter, r *http.Request, id string) {
	if err := h.store.Delete(r.Context(), id); err != nil {
		writeSCIMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ResourceHandler[T]) setResourceHeaders(w http.ResponseWriter, res T) {
	if h.metaExtractor == nil {
		return
	}
	loc, ver := h.metaExtractor(res)
	if loc != "" {
		w.Header().Set(rfc9110.HeaderLocation, loc)
	}
	if ver != "" {
		w.Header().Set("ETag", ver)
	}
}

func writeSCIMError(w http.ResponseWriter, err error) {
	var scimErr rfc7644.ErrorResponse
	if errors.As(err, &scimErr) {
		rfc7644.WriteError(w, scimErr)
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large"))
		return
	}
	rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusInternalServerError, "", "internal server error"))
}

// MetaExtractorFromMeta is a convenience helper extracting location and version from *rfc7643.Meta.
func MetaExtractorFromMeta(m *rfc7643.Meta) (string, string) {
	if m == nil {
		return "", ""
	}
	return m.Location, m.Version
}

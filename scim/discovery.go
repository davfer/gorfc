// Package scim provides high-level SCIM 2.0 Service Provider primitives (Discovery
// endpoints, fluent Provider Builder, HTTP Server, and generic ResourceStore/ResourceHandler)
// built on RFC 7643, RFC 7644, RFC 9865, RFC 9944, and RFC 9967.
package scim

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/rfc9944"
	"github.com/davfer/gorfc/rfc9967"
)

// ServiceProviderConfig combines RFC 7643 ServiceProviderConfig with optional
// RFC 9865 cursor-pagination and RFC 9967 security-events discovery blocks.
// Reference: RFC 7643 Section 5, RFC 9865 Section 4 & RFC 9967 Section 4
type ServiceProviderConfig struct {
	rfc7643.ServiceProviderConfig
	Pagination     *rfc9865.PaginationConfig     `json:"pagination,omitempty"`
	SecurityEvents *rfc9967.SecurityEventsConfig `json:"securityEvents,omitempty"`
}

// ServiceProviderConfigProvider dynamically supplies the /ServiceProviderConfig document.
type ServiceProviderConfigProvider func(ctx context.Context) (ServiceProviderConfig, error)

// ResourceTypesProvider dynamically supplies the list of supported /ResourceTypes.
type ResourceTypesProvider func(ctx context.Context) ([]rfc7643.ResourceType, error)

// SchemasProvider dynamically supplies the list of supported /Schemas.
type SchemasProvider func(ctx context.Context) ([]rfc7643.Schema, error)

// ErrorHandler handles internal provider errors in discovery endpoints.
type ErrorHandler func(w http.ResponseWriter, err error)

func defaultErrorHandler(w http.ResponseWriter, err error) {
	var scimErr rfc7644.ErrorResponse
	if errors.As(err, &scimErr) {
		rfc7644.WriteError(w, scimErr)
		return
	}
	rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusInternalServerError, "", "internal server error"))
}

// ServiceProviderConfigHandler serves GET /ServiceProviderConfig per RFC 7644 Section 4.
// Reference: RFC 7644, Section 4 & RFC 7643, Section 5
type ServiceProviderConfigHandler struct {
	provider     ServiceProviderConfigProvider
	errorHandler ErrorHandler
}

// NewServiceProviderConfigHandler constructs a new ServiceProviderConfigHandler.
func NewServiceProviderConfigHandler(provider ServiceProviderConfigProvider, errorHandler ErrorHandler) *ServiceProviderConfigHandler {
	if errorHandler == nil {
		errorHandler = defaultErrorHandler
	}
	return &ServiceProviderConfigHandler{
		provider:     provider,
		errorHandler: errorHandler,
	}
}

// ServeHTTP implements http.Handler for /ServiceProviderConfig.
func (h *ServiceProviderConfigHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "only GET is allowed on /ServiceProviderConfig"))
		return
	}
	cfg, err := h.provider(r.Context())
	if err != nil {
		h.errorHandler(w, err)
		return
	}
	if len(cfg.Schemas) == 0 {
		cfg.Schemas = []string{rfc7643.SchemaServiceProviderConfig}
	}
	_ = rfc7644.WriteJSON(w, http.StatusOK, cfg)
}

// ResourceTypesHandler serves GET /ResourceTypes and GET /ResourceTypes/{id} per RFC 7644 Section 4.
// Reference: RFC 7644, Section 4 & RFC 7643, Section 6
type ResourceTypesHandler struct {
	provider     ResourceTypesProvider
	errorHandler ErrorHandler
}

// NewResourceTypesHandler constructs a new ResourceTypesHandler.
func NewResourceTypesHandler(provider ResourceTypesProvider, errorHandler ErrorHandler) *ResourceTypesHandler {
	if errorHandler == nil {
		errorHandler = defaultErrorHandler
	}
	return &ResourceTypesHandler{
		provider:     provider,
		errorHandler: errorHandler,
	}
}

// ServeHTTP implements http.Handler for /ResourceTypes and /ResourceTypes/{id}.
func (h *ResourceTypesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "only GET is allowed on /ResourceTypes"))
		return
	}
	types, err := h.provider(r.Context())
	if err != nil {
		h.errorHandler(w, err)
		return
	}

	id := extractTrailingSegment(r.URL.Path, rfc7644.EndpointResourceTypes)
	if id != "" {
		for _, rt := range types {
			if strings.EqualFold(rt.ID, id) || strings.EqualFold(rt.Name, id) {
				if len(rt.Schemas) == 0 {
					rt.Schemas = []string{rfc7643.SchemaResourceType}
				}
				_ = rfc7644.WriteJSON(w, http.StatusOK, rt)
				return
			}
		}
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusNotFound, "", "ResourceType not found"))
		return
	}

	resources := make([]any, 0, len(types))
	for _, rt := range types {
		if len(rt.Schemas) == 0 {
			rt.Schemas = []string{rfc7643.SchemaResourceType}
		}
		resources = append(resources, rt)
	}
	_ = rfc7644.WriteJSON(w, http.StatusOK, rfc7644.ListResponse{
		Schemas:      []string{rfc7644.SchemaListResponse},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

// SchemasHandler serves GET /Schemas and GET /Schemas/{urn} per RFC 7644 Section 4.
// Reference: RFC 7644, Section 4 & RFC 7643, Section 7
type SchemasHandler struct {
	provider     SchemasProvider
	errorHandler ErrorHandler
}

// NewSchemasHandler constructs a new SchemasHandler.
func NewSchemasHandler(provider SchemasProvider, errorHandler ErrorHandler) *SchemasHandler {
	if errorHandler == nil {
		errorHandler = defaultErrorHandler
	}
	return &SchemasHandler{
		provider:     provider,
		errorHandler: errorHandler,
	}
}

// ServeHTTP implements http.Handler for /Schemas and /Schemas/{urn}.
func (h *SchemasHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusMethodNotAllowed, "", "only GET is allowed on /Schemas"))
		return
	}
	schemas, err := h.provider(r.Context())
	if err != nil {
		h.errorHandler(w, err)
		return
	}

	id := extractTrailingSegment(r.URL.Path, rfc7644.EndpointSchemas)
	if id != "" {
		for _, s := range schemas {
			if strings.EqualFold(s.ID, id) {
				if len(s.Schemas) == 0 {
					s.Schemas = []string{rfc7643.SchemaSchema}
				}
				_ = rfc7644.WriteJSON(w, http.StatusOK, s)
				return
			}
		}
		rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusNotFound, "", "Schema not found"))
		return
	}

	resources := make([]any, 0, len(schemas))
	for _, s := range schemas {
		if len(s.Schemas) == 0 {
			s.Schemas = []string{rfc7643.SchemaSchema}
		}
		resources = append(resources, s)
	}
	_ = rfc7644.WriteJSON(w, http.StatusOK, rfc7644.ListResponse{
		Schemas:      []string{rfc7644.SchemaListResponse},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

func extractTrailingSegment(reqPath, endpointPrefix string) string {
	trimmedPrefix := strings.TrimSuffix(endpointPrefix, "/")
	idx := strings.Index(reqPath, trimmedPrefix)
	if idx < 0 {
		return ""
	}
	rest := reqPath[idx+len(trimmedPrefix):]
	if rest == "" || !strings.HasPrefix(rest, "/") {
		return ""
	}
	rest = strings.TrimPrefix(rest, "/")
	return strings.TrimSuffix(rest, "/")
}

// CoreUserSchema returns the RFC 7643 Section 8.7.1 Core User Schema discovery descriptor.
// Reference: RFC 7643, Section 4.1 & Section 8.7.1
func CoreUserSchema(baseURL string) rfc7643.Schema {
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          rfc7643.SchemaUser,
		Name:        "User",
		Description: "User Account",
		Attributes: []rfc7643.Attribute{
			{Name: "userName", Type: rfc7643.TypeString, Required: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault, Uniqueness: rfc7643.UniquenessServer},
			{
				Name: "name", Type: rfc7643.TypeComplex, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault, Uniqueness: rfc7643.UniquenessNone,
				SubAttributes: []rfc7643.Attribute{
					{Name: "formatted", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "familyName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "givenName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "middleName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
				},
			},
			{Name: "displayName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "nickName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "title", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "userType", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "active", Type: rfc7643.TypeBoolean, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "password", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityWriteOnly, Returned: rfc7643.ReturnedNever},
			{
				Name: "emails", Type: rfc7643.TypeComplex, MultiValued: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault,
				SubAttributes: []rfc7643.Attribute{
					{Name: "value", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "display", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "type", Type: rfc7643.TypeString, CanonicalValues: []string{rfc7643.AttrTypeWork, rfc7643.AttrTypeHome, rfc7643.AttrTypeOther}, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "primary", Type: rfc7643.TypeBoolean, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
				},
			},
			{
				Name: "groups", Type: rfc7643.TypeComplex, MultiValued: true, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault,
				SubAttributes: []rfc7643.Attribute{
					{Name: "value", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
					{Name: "$ref", Type: rfc7643.TypeReference, ReferenceTypes: []string{rfc7643.ResourceTypeUser, rfc7643.ResourceTypeGroup}, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
					{Name: "display", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
					{Name: "type", Type: rfc7643.TypeString, CanonicalValues: []string{rfc7643.AttrTypeDirect, rfc7643.AttrTypeIndirect}, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
				},
			},
		},
		Meta: schemaMeta(baseURL, rfc7643.SchemaUser),
	}
}

// EnterpriseUserSchema returns the RFC 7643 Section 8.7.1 Enterprise User Extension Schema descriptor.
// Reference: RFC 7643, Section 4.3 & Section 8.7.1
func EnterpriseUserSchema(baseURL string) rfc7643.Schema {
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          rfc7643.SchemaEnterpriseUser,
		Name:        "EnterpriseUser",
		Description: "Enterprise User",
		Attributes: []rfc7643.Attribute{
			{Name: "employeeNumber", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "costCenter", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "organization", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "division", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "department", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{
				Name: "manager", Type: rfc7643.TypeComplex, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault,
				SubAttributes: []rfc7643.Attribute{
					{Name: "value", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "$ref", Type: rfc7643.TypeReference, ReferenceTypes: []string{rfc7643.ResourceTypeUser}, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
					{Name: "displayName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
				},
			},
		},
		Meta: schemaMeta(baseURL, rfc7643.SchemaEnterpriseUser),
	}
}

// CoreGroupSchema returns the RFC 7643 Section 8.7.1 Core Group Schema discovery descriptor.
// Reference: RFC 7643, Section 4.2 & Section 8.7.1
func CoreGroupSchema(baseURL string) rfc7643.Schema {
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          rfc7643.SchemaGroup,
		Name:        "Group",
		Description: "Group",
		Attributes: []rfc7643.Attribute{
			{Name: "displayName", Type: rfc7643.TypeString, Required: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{
				Name: "members", Type: rfc7643.TypeComplex, MultiValued: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault,
				SubAttributes: []rfc7643.Attribute{
					{Name: "value", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityImmutable, Returned: rfc7643.ReturnedDefault},
					{Name: "$ref", Type: rfc7643.TypeReference, ReferenceTypes: []string{rfc7643.ResourceTypeUser, rfc7643.ResourceTypeGroup}, Mutability: rfc7643.MutabilityImmutable, Returned: rfc7643.ReturnedDefault},
					{Name: "display", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
					{Name: "type", Type: rfc7643.TypeString, CanonicalValues: []string{rfc7643.MemberTypeUser, rfc7643.MemberTypeGroup}, Mutability: rfc7643.MutabilityImmutable, Returned: rfc7643.ReturnedDefault},
				},
			},
		},
		Meta: schemaMeta(baseURL, rfc7643.SchemaGroup),
	}
}

// CoreDeviceSchema returns the RFC 9944 Section 3 Core Device Schema discovery descriptor.
// Reference: RFC 9944, Section 3
func CoreDeviceSchema(baseURL string) rfc7643.Schema {
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          rfc9944.SchemaDevice,
		Name:        "Device",
		Description: "Core Device Schema",
		Attributes: []rfc7643.Attribute{
			{Name: "displayName", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "active", Type: rfc7643.TypeBoolean, Required: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "mudUrl", Type: rfc7643.TypeString, CaseExact: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "groups", Type: rfc7643.TypeComplex, MultiValued: true, Mutability: rfc7643.MutabilityReadOnly, Returned: rfc7643.ReturnedDefault},
		},
		Meta: schemaMeta(baseURL, rfc9944.SchemaDevice),
	}
}

// BLEExtensionSchema returns the RFC 9944 Section 7.1 BLE Device Extension Schema discovery descriptor.
// Reference: RFC 9944, Section 7.1
func BLEExtensionSchema(baseURL string) rfc7643.Schema {
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          rfc9944.SchemaBLE,
		Name:        "BLEExtension",
		Description: "Bluetooth Low Energy Device Extension",
		Attributes: []rfc7643.Attribute{
			{Name: "deviceMacAddress", Type: rfc7643.TypeString, Required: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "isRandom", Type: rfc7643.TypeBoolean, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "separateBroadcastAddress", Type: rfc7643.TypeString, MultiValued: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "irk", Type: rfc7643.TypeString, Mutability: rfc7643.MutabilityWriteOnly, Returned: rfc7643.ReturnedNever},
			{Name: "mobility", Type: rfc7643.TypeBoolean, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "versionSupport", Type: rfc7643.TypeString, MultiValued: true, Required: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
			{Name: "pairingMethods", Type: rfc7643.TypeString, MultiValued: true, Required: true, CaseExact: true, Mutability: rfc7643.MutabilityReadWrite, Returned: rfc7643.ReturnedDefault},
		},
		Meta: schemaMeta(baseURL, rfc9944.SchemaBLE),
	}
}

// DefaultUserResourceType builds a standard RFC 7643 Section 6 ResourceType for Users.
func DefaultUserResourceType(baseURL string, extensions ...rfc7643.SchemaExtension) rfc7643.ResourceType {
	return rfc7643.ResourceType{
		Schemas:          []string{rfc7643.SchemaResourceType},
		ID:               rfc7643.ResourceTypeUser,
		Name:             rfc7643.ResourceTypeUser,
		Endpoint:         rfc7644.EndpointUsers,
		Description:      "User Account",
		Schema:           rfc7643.SchemaUser,
		SchemaExtensions: extensions,
		Meta:             resourceTypeMeta(baseURL, rfc7643.ResourceTypeUser),
	}
}

// DefaultGroupResourceType builds a standard RFC 7643 Section 6 ResourceType for Groups.
func DefaultGroupResourceType(baseURL string, extensions ...rfc7643.SchemaExtension) rfc7643.ResourceType {
	return rfc7643.ResourceType{
		Schemas:          []string{rfc7643.SchemaResourceType},
		ID:               rfc7643.ResourceTypeGroup,
		Name:             rfc7643.ResourceTypeGroup,
		Endpoint:         rfc7644.EndpointGroups,
		Description:      "Group",
		Schema:           rfc7643.SchemaGroup,
		SchemaExtensions: extensions,
		Meta:             resourceTypeMeta(baseURL, rfc7643.ResourceTypeGroup),
	}
}

// DefaultDeviceResourceType builds a standard RFC 9944 Section 2 ResourceType for Devices.
func DefaultDeviceResourceType(baseURL string, extensions ...rfc7643.SchemaExtension) rfc7643.ResourceType {
	return rfc7643.ResourceType{
		Schemas:          []string{rfc7643.SchemaResourceType},
		ID:               rfc9944.ResourceTypeDevice,
		Name:             rfc9944.ResourceTypeDevice,
		Endpoint:         rfc9944.EndpointDevices,
		Description:      "IoT / Network Device",
		Schema:           rfc9944.SchemaDevice,
		SchemaExtensions: extensions,
		Meta:             resourceTypeMeta(baseURL, rfc9944.ResourceTypeDevice),
	}
}

func schemaMeta(baseURL, schemaID string) *rfc7643.Meta {
	m := &rfc7643.Meta{ResourceType: rfc7643.ResourceTypeSchema}
	if baseURL != "" {
		m.Location = strings.TrimRight(baseURL, "/") + rfc7644.EndpointSchemas + "/" + schemaID
	}
	return m
}

func resourceTypeMeta(baseURL, id string) *rfc7643.Meta {
	m := &rfc7643.Meta{ResourceType: rfc7643.ResourceTypeResourceType}
	if baseURL != "" {
		m.Location = strings.TrimRight(baseURL, "/") + rfc7644.EndpointResourceTypes + "/" + id
	}
	return m
}

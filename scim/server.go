package scim

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

// Authenticator optionally authenticates incoming SCIM HTTP requests (e.g., Bearer token check).
// Returning a non-nil error rejects the request with HTTP 401 Unauthorized (or an rfc7644.ErrorResponse).
type Authenticator func(r *http.Request) error

type mountedResource struct {
	resourceType rfc7643.ResourceType
	handler      http.Handler
}

// Provider represents a configured SCIM 2.0 Service Provider facade (mirroring oidc.Provider).
// Reference: RFC 7643 & RFC 7644
type Provider struct {
	baseURL             string
	config              ServiceProviderConfig
	resourceTypes       []rfc7643.ResourceType
	schemas             []rfc7643.Schema
	configHandler       *ServiceProviderConfigHandler
	resourceTypeHandler *ResourceTypesHandler
	schemasHandler      *SchemasHandler
	resourceHandlers    map[string]http.Handler
	authenticator       Authenticator
}

// ServiceProviderConfig returns the configured discovery ServiceProviderConfig.
func (p *Provider) ServiceProviderConfig() ServiceProviderConfig { return p.config }

// ServiceProviderConfigHandler returns the HTTP handler for /ServiceProviderConfig.
func (p *Provider) ServiceProviderConfigHandler() *ServiceProviderConfigHandler {
	return p.configHandler
}

// ResourceTypesHandler returns the HTTP handler for /ResourceTypes.
func (p *Provider) ResourceTypesHandler() *ResourceTypesHandler { return p.resourceTypeHandler }

// SchemasHandler returns the HTTP handler for /Schemas.
func (p *Provider) SchemasHandler() *SchemasHandler { return p.schemasHandler }

// ResourceHandler returns the mounted HTTP handler for a given endpoint (e.g., "/Users").
func (p *Provider) ResourceHandler(endpoint string) http.Handler {
	return p.resourceHandlers[strings.TrimSuffix(endpoint, "/")]
}

// Builder fluently constructs a SCIM 2.0 Provider with discovery endpoints and resource handlers
// (mirroring oidc.Builder).
// Reference: RFC 7643 & RFC 7644
type Builder struct {
	baseURL       string
	config        *ServiceProviderConfig
	configMod     func(*ServiceProviderConfig)
	resources     []mountedResource
	schemas       []rfc7643.Schema
	authenticator Authenticator
}

// NewBuilder creates a new SCIM 2.0 Provider Builder.
func NewBuilder() *Builder {
	return &Builder{}
}

// SetBaseURL sets the SCIM service provider base URL (e.g., "http://localhost:8082/scim/v2").
func (b *Builder) SetBaseURL(baseURL string) *Builder {
	b.baseURL = strings.TrimRight(baseURL, "/")
	return b
}

// SetConfig overrides the default ServiceProviderConfig.
func (b *Builder) SetConfig(cfg ServiceProviderConfig) *Builder {
	b.config = &cfg
	return b
}

// SetConfigModifier registers a hook invoked on the generated ServiceProviderConfig before building.
func (b *Builder) SetConfigModifier(fn func(*ServiceProviderConfig)) *Builder {
	b.configMod = fn
	return b
}

// RegisterResource mounts a resource type's HTTP handler at rt.Endpoint and advertises rt in /ResourceTypes.
func (b *Builder) RegisterResource(rt rfc7643.ResourceType, handler http.Handler) *Builder {
	b.resources = append(b.resources, mountedResource{
		resourceType: rt,
		handler:      handler,
	})
	return b
}

// RegisterSchema registers one or more SCIM Schema discovery definitions served by /Schemas and /Schemas/{urn}.
func (b *Builder) RegisterSchema(schemas ...rfc7643.Schema) *Builder {
	b.schemas = append(b.schemas, schemas...)
	return b
}

// SetAuthenticator configures optional request authentication middleware for resource endpoints.
// Discovery endpoints (/ServiceProviderConfig, /ResourceTypes, /Schemas) remain publicly readable per RFC 7644 Section 4.
func (b *Builder) SetAuthenticator(auth Authenticator) *Builder {
	b.authenticator = auth
	return b
}

// Build validates the configuration and returns an immutable SCIM Provider.
func (b *Builder) Build() (*Provider, error) {
	var cfg ServiceProviderConfig
	if b.config != nil {
		cfg = *b.config
	} else {
		cfg = ServiceProviderConfig{
			ServiceProviderConfig: rfc7643.ServiceProviderConfig{
				Schemas:        []string{rfc7643.SchemaServiceProviderConfig},
				Patch:          rfc7643.SupportedConfig{Supported: true},
				Bulk:           rfc7643.BulkConfig{Supported: false},
				Filter:         rfc7643.FilterConfig{Supported: true, MaxResults: 200},
				ChangePassword: rfc7643.SupportedConfig{Supported: false},
				Sort:           rfc7643.SupportedConfig{Supported: false},
				ETag:           rfc7643.SupportedConfig{Supported: true},
				AuthenticationSchemes: []rfc7643.AuthenticationScheme{
					{
						Type:        "oauthbearertoken",
						Name:        "OAuth Bearer Token",
						Description: "Authentication scheme using the OAuth Bearer Token Standard",
						SpecURI:     "https://www.rfc-editor.org/info/rfc6750",
						Primary:     true,
					},
				},
			},
		}
	}
	if len(cfg.Schemas) == 0 {
		cfg.Schemas = []string{rfc7643.SchemaServiceProviderConfig}
	}
	if cfg.Meta == nil {
		cfg.Meta = &rfc7643.Meta{
			ResourceType: rfc7643.ResourceTypeServiceProviderConfig,
		}
		if b.baseURL != "" {
			cfg.Meta.Location = b.baseURL + rfc7644.EndpointServiceProviderConfig
		}
	}
	if b.configMod != nil {
		b.configMod(&cfg)
	}

	resourceTypes := make([]rfc7643.ResourceType, 0, len(b.resources))
	handlers := make(map[string]http.Handler, len(b.resources))
	for _, r := range b.resources {
		ep := strings.TrimSuffix(r.resourceType.Endpoint, "/")
		if ep == "" || !strings.HasPrefix(ep, "/") {
			return nil, fmt.Errorf("scim: resourceType %q must define an endpoint starting with '/'", r.resourceType.Name)
		}
		resourceTypes = append(resourceTypes, r.resourceType)
		if r.handler != nil {
			handlers[ep] = r.handler
		}
	}

	schemas := make([]rfc7643.Schema, len(b.schemas))
	copy(schemas, b.schemas)

	configHandler := NewServiceProviderConfigHandler(func(context.Context) (ServiceProviderConfig, error) {
		return cfg, nil
	}, nil)
	rtHandler := NewResourceTypesHandler(func(context.Context) ([]rfc7643.ResourceType, error) {
		return resourceTypes, nil
	}, nil)
	schemaHandler := NewSchemasHandler(func(context.Context) ([]rfc7643.Schema, error) {
		return schemas, nil
	}, nil)

	return &Provider{
		baseURL:             b.baseURL,
		config:              cfg,
		resourceTypes:       resourceTypes,
		schemas:             schemas,
		configHandler:       configHandler,
		resourceTypeHandler: rtHandler,
		schemasHandler:      schemaHandler,
		resourceHandlers:    handlers,
		authenticator:       b.authenticator,
	}, nil
}

// Server binds a SCIM 2.0 Provider to an http.ServeMux (mirroring oidc.Server).
// Reference: RFC 7644, Section 3.2 & Section 4
type Server struct {
	provider *Provider
	mux      *http.ServeMux
}

// NewServer creates a new SCIM 2.0 HTTP Server for provider.
func NewServer(provider *Provider) *Server {
	s := &Server{
		provider: provider,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	if s.provider == nil {
		return
	}

	// RFC 7644 Section 4 Discovery Endpoints
	if s.provider.configHandler != nil {
		s.mux.Handle(rfc7644.EndpointServiceProviderConfig, s.provider.configHandler)
	}
	if s.provider.resourceTypeHandler != nil {
		s.mux.Handle(rfc7644.EndpointResourceTypes, s.provider.resourceTypeHandler)
		s.mux.Handle(rfc7644.EndpointResourceTypes+"/", s.provider.resourceTypeHandler)
	}
	if s.provider.schemasHandler != nil {
		s.mux.Handle(rfc7644.EndpointSchemas, s.provider.schemasHandler)
		s.mux.Handle(rfc7644.EndpointSchemas+"/", s.provider.schemasHandler)
	}

	// Mounted Resource Endpoints (e.g., /Users, /Groups, /Devices)
	for ep, h := range s.provider.resourceHandlers {
		wrapped := s.wrapAuth(h)
		s.mux.Handle(ep, wrapped)
		s.mux.Handle(ep+"/", wrapped)
	}
}

func (s *Server) wrapAuth(next http.Handler) http.Handler {
	if s.provider.authenticator == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.provider.authenticator(r); err != nil {
			var scimErr rfc7644.ErrorResponse
			if errors.As(err, &scimErr) {
				rfc7644.WriteError(w, scimErr)
				return
			}
			rfc7644.WriteError(w, rfc7644.NewErrorResponse(http.StatusUnauthorized, "", "unauthorized"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ServeHTTP implements http.Handler for the SCIM Server.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

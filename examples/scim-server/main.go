package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"example.com/scim-server/extensions"
	"example.com/scim-server/store"
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9110"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/rfc9944"
	"github.com/davfer/gorfc/rfc9967"
	"github.com/davfer/gorfc/scim"
)

// NewMinimalSCIMServer builds a barely compliant RFC 7643 / RFC 7644 SCIM 2.0 server:
//   - Discovery: /ServiceProviderConfig, /ResourceTypes, /Schemas (Core User + Core Group)
//   - Resources: /Users and /Groups backed by in-memory scim.ResourceStore implementations
func NewMinimalSCIMServer(baseURL string) (*scim.Server, *store.MemoryUserStore, *store.MemoryGroupStore, error) {
	userStore, err := store.NewMemoryUserStore(baseURL, false)
	if err != nil {
		return nil, nil, nil, err
	}
	groupStore, err := store.NewMemoryGroupStore(baseURL)
	if err != nil {
		return nil, nil, nil, err
	}

	userHandler := scim.NewResourceHandler(rfc7644.EndpointUsers, userStore, func(u rfc7643.User) (string, string) {
		return scim.MetaExtractorFromMeta(u.Meta)
	})
	groupHandler := scim.NewResourceHandler(rfc7644.EndpointGroups, groupStore, func(g rfc7643.Group) (string, string) {
		return scim.MetaExtractorFromMeta(g.Meta)
	})

	provider, err := scim.NewBuilder().
		SetBaseURL(baseURL).
		RegisterResource(scim.DefaultUserResourceType(baseURL), userHandler).
		RegisterResource(scim.DefaultGroupResourceType(baseURL), groupHandler).
		RegisterSchema(
			scim.CoreUserSchema(baseURL),
			scim.CoreGroupSchema(baseURL),
		).
		Build()
	if err != nil {
		return nil, nil, nil, err
	}

	return scim.NewServer(provider), userStore, groupStore, nil
}

// NewExtendedSCIMServer builds upon the minimal SCIM 2.0 core to demonstrate professional extensions:
//   - EnterpriseUser (RFC 7643 §4.3) + custom AcmeUserExtension (badgeId immutable, clearanceLevel, tags)
//   - IoT Device provisioning via RFC 9944 (/Devices + BLE extension + write-only secret sanitization)
//   - RFC 9865 cursor-based pagination & RFC 9967 security events advertised in /ServiceProviderConfig
//   - Atomic SCIM PATCH powered by scim/patch (email normalization, write-only password hashing, ETag bumping)
//   - Optional OAuth 2.0 Bearer token protection on resource endpoints (discovery remains public per RFC 7644 §4)
func NewExtendedSCIMServer(baseURL, bearerToken string) (*scim.Server, *store.MemoryUserStore, *store.MemoryGroupStore, *store.MemoryDeviceStore, error) {
	userStore, err := store.NewMemoryUserStore(baseURL, true)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	groupStore, err := store.NewMemoryGroupStore(baseURL)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	deviceStore, err := store.NewMemoryDeviceStore(baseURL)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	userHandler := scim.NewResourceHandler(rfc7644.EndpointUsers, userStore, func(u rfc7643.User) (string, string) {
		return scim.MetaExtractorFromMeta(u.Meta)
	})
	groupHandler := scim.NewResourceHandler(rfc7644.EndpointGroups, groupStore, func(g rfc7643.Group) (string, string) {
		return scim.MetaExtractorFromMeta(g.Meta)
	})
	deviceHandler := scim.NewResourceHandler(rfc9944.EndpointDevices, deviceStore, func(d rfc9944.Device) (string, string) {
		return scim.MetaExtractorFromMeta(d.Meta)
	})

	builder := scim.NewBuilder().
		SetBaseURL(baseURL).
		SetConfigModifier(func(cfg *scim.ServiceProviderConfig) {
			cfg.ChangePassword = rfc7643.SupportedConfig{Supported: true}
			cfg.Pagination = &rfc9865.PaginationConfig{
				Cursor:          true,
				Index:           true,
				DefaultPageSize: 25,
				MaxPageSize:     100,
			}
			cfg.SecurityEvents = &rfc9967.SecurityEventsConfig{
				AsyncRequest: rfc9967.AsyncRequestNone,
				EventURIs: []string{
					rfc9967.EventProvCreateNotice,
					rfc9967.EventProvPatchNotice,
					rfc9967.EventProvDelete,
				},
			}
		}).
		RegisterResource(
			scim.DefaultUserResourceType(baseURL,
				rfc7643.SchemaExtension{Schema: rfc7643.SchemaEnterpriseUser, Required: false},
				rfc7643.SchemaExtension{Schema: extensions.SchemaAcmeUser, Required: false},
			),
			userHandler,
		).
		RegisterResource(
			scim.DefaultGroupResourceType(baseURL),
			groupHandler,
		).
		RegisterResource(
			scim.DefaultDeviceResourceType(baseURL,
				rfc7643.SchemaExtension{Schema: rfc9944.SchemaBLE, Required: false},
			),
			deviceHandler,
		).
		RegisterSchema(
			scim.CoreUserSchema(baseURL),
			scim.EnterpriseUserSchema(baseURL),
			extensions.AcmeUserSchema(baseURL),
			scim.CoreGroupSchema(baseURL),
			scim.CoreDeviceSchema(baseURL),
			scim.BLEExtensionSchema(baseURL),
		)

	if bearerToken != "" {
		expected := []byte("Bearer " + bearerToken)
		builder.SetAuthenticator(func(r *http.Request) error {
			got := []byte(r.Header.Get(rfc9110.HeaderAuthorization))
			if subtle.ConstantTimeCompare(got, expected) != 1 {
				return rfc7644.NewErrorResponse(http.StatusUnauthorized, "", "valid Bearer token required")
			}
			return nil
		})
	}

	provider, err := builder.Build()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return scim.NewServer(provider), userStore, groupStore, deviceStore, nil
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8082"
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MODE")))
	if mode == "" {
		mode = "full"
	}
	token := os.Getenv("SCIM_TOKEN")
	baseURL := fmt.Sprintf("http://localhost:%s/scim/v2", port)

	var (
		scimServer *scim.Server
		err        error
	)

	switch mode {
	case "minimal":
		var uStore *store.MemoryUserStore
		var gStore *store.MemoryGroupStore
		scimServer, uStore, gStore, err = NewMinimalSCIMServer(baseURL)
		if err != nil {
			log.Fatalf("failed to build minimal SCIM server: %v", err)
		}
		if err := store.SeedDemoData(context.Background(), uStore, gStore, nil); err != nil {
			log.Fatalf("failed to seed demo data: %v", err)
		}
	default:
		var uStore *store.MemoryUserStore
		var gStore *store.MemoryGroupStore
		var dStore *store.MemoryDeviceStore
		scimServer, uStore, gStore, dStore, err = NewExtendedSCIMServer(baseURL, token)
		if err != nil {
			log.Fatalf("failed to build extended SCIM server: %v", err)
		}
		if err := store.SeedDemoData(context.Background(), uStore, gStore, dStore); err != nil {
			log.Fatalf("failed to seed demo data: %v", err)
		}
	}

	rootMux := http.NewServeMux()
	rootMux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", scimServer))

	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           rootMux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("SCIM 2.0 Server (%s mode) listening on %s", mode, baseURL)
		log.Printf("  Discovery: %s/ServiceProviderConfig | /ResourceTypes | /Schemas", baseURL)
		if mode == "minimal" {
			log.Printf("  Resources: %s/Users | /Groups", baseURL)
		} else {
			log.Printf("  Resources: %s/Users | /Groups | /Devices", baseURL)
		}
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}

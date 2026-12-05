package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/oauth/revoke"
	"github.com/davfer/gorfc/oidc"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7009"
)

func TestBuilderAndServer_DiscoveryEndpoint(t *testing.T) {
	builder := oidc.NewBuilder()
	builder.SetIssuer("https://auth.example.com")

	provider, err := builder.Build()
	if err != nil {
		t.Fatalf("failed to build provider: %v", err)
	}

	if provider.Metadata().Issuer != "https://auth.example.com" {
		t.Errorf("expected issuer https://auth.example.com, got %s", provider.Metadata().Issuer)
	}

	server := oidc.NewServer(provider)

	req := httptest.NewRequest("GET", "/.well-known/openid-configuration", nil)
	w := httptest.NewRecorder()

	server.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for discovery endpoint, got %d", w.Code)
	}

	var meta oidc.ProviderMetadata
	if err := json.NewDecoder(w.Body).Decode(&meta); err != nil {
		t.Fatalf("failed to decode discovery metadata: %v", err)
	}

	if meta.Issuer != "https://auth.example.com" {
		t.Errorf("expected issuer https://auth.example.com in JSON response, got %s", meta.Issuer)
	}
	if meta.AuthorizationEndpoint != "https://auth.example.com/authorize" {
		t.Errorf("expected authorization_endpoint https://auth.example.com/authorize, got %s", meta.AuthorizationEndpoint)
	}
}

func TestBuilderAndServer_RevocationAndMetadataModifier(t *testing.T) {
	var revokedToken string
	revoker := revoke.TokenRevokerFunc(func(_ context.Context, req rfc7009.RevocationRequest, _ client.Client) error {
		revokedToken = req.Token
		return nil
	})

	provider, err := oidc.NewBuilder().
		SetIssuer("https://auth.example.com").
		SetRevocationHandler(revoke.NewRevocationHandler(revoker, nil)).
		SetMetadataModifier(func(m *oidc.ProviderMetadata) {
			m.AuthorizationChallengeEndpoint = "https://auth.example.com/oauth2/challenge"
			m.GrantTypesSupported = append(m.GrantTypesSupported, rfc6749.GrantTypeRefreshToken)
		}).
		Build()
	if err != nil {
		t.Fatalf("failed to build provider: %v", err)
	}

	server := oidc.NewServer(provider)

	// Verify discovery metadata exposes revocation_endpoint and modifier fields
	discW := httptest.NewRecorder()
	server.ServeHTTP(discW, httptest.NewRequest(http.MethodGet, oidc.DiscoveryPath, nil))
	if discW.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for discovery, got %d", discW.Code)
	}
	var meta oidc.ProviderMetadata
	if err := json.NewDecoder(discW.Body).Decode(&meta); err != nil {
		t.Fatalf("decode discovery metadata: %v", err)
	}
	if meta.RevocationEndpoint != "https://auth.example.com/revoke" {
		t.Errorf("expected revocation_endpoint https://auth.example.com/revoke, got %q", meta.RevocationEndpoint)
	}
	if meta.AuthorizationChallengeEndpoint != "https://auth.example.com/oauth2/challenge" {
		t.Errorf("expected authorization_challenge_endpoint set, got %q", meta.AuthorizationChallengeEndpoint)
	}

	// Verify /revoke endpoint is mounted and delegates to handler
	form := url.Values{rfc7009.ParamToken: {"rt-secret"}}
	revReq := httptest.NewRequest(http.MethodPost, oidc.RevocationPath, strings.NewReader(form.Encode()))
	revReq.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)
	revW := httptest.NewRecorder()
	server.ServeHTTP(revW, revReq)
	if revW.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /revoke, got %d", revW.Code)
	}
	if revokedToken != "rt-secret" {
		t.Errorf("expected revoked token rt-secret, got %q", revokedToken)
	}
}

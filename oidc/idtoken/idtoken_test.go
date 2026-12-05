package idtoken_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/davfer/gorfc/oidc/identity"
	"github.com/davfer/gorfc/oidc/idtoken"
	"github.com/davfer/gorfc/rfc7518"
)

func TestComputeHash(t *testing.T) {
	token := "jZBo2_69TVfB8Vw9n0lIgg"
	h := sha256.Sum256([]byte(token))
	expected := base64.RawURLEncoding.EncodeToString(h[:16])

	got, err := idtoken.ComputeHash(token, rfc7518.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != expected {
		t.Errorf("expected %s, got %s", expected, got)
	}
}

func TestDefaultIDTokenIssuer_PopulatesTimestampsAndHashes(t *testing.T) {
	var captured idtoken.IDTokenClaims
	issuer := &idtoken.DefaultIDTokenIssuer{
		Issuer:         "https://auth.example.com",
		DefaultExpiryS: 900,
		SignerFunc: func(_ context.Context, claims idtoken.IDTokenClaims) (string, error) {
			captured = claims
			return "signed.jwt.token", nil
		},
	}

	session := &identity.DefaultSession{
		Sub:   "spiffe://example.com/ns/default/sa/workload-1",
		AuthT: 1700000000,
	}
	tok, err := issuer.IssueIDToken(context.Background(), session, "client-1", "nonce-1", "access-token-val", "auth-code-val")
	if err != nil {
		t.Fatalf("IssueIDToken error: %v", err)
	}
	if tok != "signed.jwt.token" {
		t.Fatalf("unexpected token: %q", tok)
	}
	if captured.Issuer != "https://auth.example.com" {
		t.Fatalf("unexpected issuer: %q", captured.Issuer)
	}
	if captured.Subject != session.Sub || captured.AuthTime != 1700000000 {
		t.Fatalf("unexpected subject/auth_time: %+v", captured)
	}
	if captured.IssuedAt == 0 || captured.Expiry != captured.IssuedAt+900 {
		t.Fatalf("expected valid iat/exp (+900), got iat=%d exp=%d", captured.IssuedAt, captured.Expiry)
	}
	expectedAtHash, _ := idtoken.ComputeHash("access-token-val", rfc7518.AlgRS256)
	expectedCHash, _ := idtoken.ComputeHash("auth-code-val", rfc7518.AlgRS256)
	if captured.AtHash != expectedAtHash {
		t.Fatalf("expected at_hash=%q, got %q", expectedAtHash, captured.AtHash)
	}
	if captured.CHash != expectedCHash {
		t.Fatalf("expected c_hash=%q, got %q", expectedCHash, captured.CHash)
	}
}

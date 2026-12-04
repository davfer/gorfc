package rfc7519

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/davfer/gorfc/rfc7518"
)

func TestJWS_SignAndVerify_RS256(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	now := time.Unix(1700000000, 0).UTC()
	token, err := Sign(priv, Header{Alg: rfc7518.AlgRS256, Kid: "rsa-1"}, map[string]any{
		ClaimIss: "https://auth.example.com",
		ClaimSub: "alice",
		ClaimExp: now.Add(time.Hour).Unix(),
		ClaimNbf: now.Add(-time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	hdr, claims, err := VerifyAt(token, now, func(h Header) (crypto.PublicKey, error) {
		if h.Kid != "rsa-1" {
			t.Fatalf("unexpected kid: %q", h.Kid)
		}
		return &priv.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("VerifyAt() failed: %v", err)
	}
	if hdr.Typ != HeaderTypJWT || hdr.Alg != rfc7518.AlgRS256 {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	if claims[ClaimSub] != "alice" {
		t.Fatalf("unexpected sub claim: %v", claims[ClaimSub])
	}
}

func TestJWS_SignAndVerify_ES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	now := time.Unix(1700000000, 0).UTC()
	token, err := Sign(priv, Header{Alg: rfc7518.AlgES256, Kid: "ec-1"}, map[string]any{
		ClaimSub: "bob",
		ClaimExp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	_, claims, err := VerifyAt(token, now, func(Header) (crypto.PublicKey, error) {
		return &priv.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("VerifyAt() failed: %v", err)
	}
	if claims[ClaimSub] != "bob" {
		t.Fatalf("unexpected sub claim: %v", claims[ClaimSub])
	}
}

func TestJWS_Verify_RejectsTamperedExpiredNotYetValidAndAlgNone(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()

	token, err := Sign(priv, Header{Alg: rfc7518.AlgRS256}, map[string]any{
		ClaimSub: "alice",
		ClaimExp: now.Add(10 * time.Minute).Unix(),
		ClaimNbf: now.Unix(),
	})
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	lookup := func(Header) (crypto.PublicKey, error) { return &priv.PublicKey, nil }

	// Tampered payload
	parts := strings.Split(token, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	tampered := parts[0] + "." + tamperedPayload + "." + parts[2]
	if _, _, err := VerifyAt(tampered, now, lookup); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered token, got %v", err)
	}

	// Expired token
	if _, _, err := VerifyAt(token, now.Add(10*time.Minute), lookup); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Not yet valid token
	if _, _, err := VerifyAt(token, now.Add(-time.Second), lookup); !errors.Is(err, ErrTokenNotYetValid) {
		t.Fatalf("expected ErrTokenNotYetValid, got %v", err)
	}

	// Rejects alg=none
	algNoneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	algNonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	if _, _, err := VerifyAt(algNoneHeader+"."+algNonePayload+".", now, lookup); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for alg=none, got %v", err)
	}

	// Rejects crit header extensions (RFC 7515 Section 4.1.11)
	critToken, err := Sign(priv, Header{Alg: rfc7518.AlgRS256, Crit: []string{"exp"}}, map[string]any{
		ClaimSub: "alice",
		ClaimExp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Sign crit token failed: %v", err)
	}
	if _, _, err := VerifyAt(critToken, now, lookup); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("expected ErrMalformedToken for unsupported crit extension, got %v", err)
	}

	// Rejects non-numeric exp claim instead of ignoring it
	badExpToken, err := Sign(priv, Header{Alg: rfc7518.AlgRS256}, map[string]any{
		ClaimSub: "alice",
		ClaimExp: "never",
	})
	if err != nil {
		t.Fatalf("Sign bad exp token failed: %v", err)
	}
	if _, _, err := VerifyAt(badExpToken, now, lookup); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("expected ErrMalformedToken for non-numeric exp, got %v", err)
	}

	// Rejects non-object payload (null)
	nullPayload := base64.RawURLEncoding.EncodeToString([]byte(`null`))
	if _, _, err := ParseUnverified(parts[0] + "." + nullPayload + "." + parts[2]); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("expected ErrMalformedToken for null payload, got %v", err)
	}
}

func TestJWS_EnforcesKeyTypeAndECCurveBinding(t *testing.T) {
	ecP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	ecP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}

	// Rejects ECDSA key used with RS256
	if _, err := Sign(ecP256, Header{Alg: rfc7518.AlgRS256}, map[string]any{ClaimSub: "alice"}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm when signing RS256 with EC key, got %v", err)
	}

	// Rejects P-384 key used with ES256
	if _, err := Sign(ecP384, Header{Alg: rfc7518.AlgES256}, map[string]any{ClaimSub: "alice"}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm when signing ES256 with P-384 key, got %v", err)
	}

	// Rejects verifying ES256 token with P-384 key or malformed nil-curve/nil-modulus keys
	tok, err := Sign(ecP256, Header{Alg: rfc7518.AlgES256}, map[string]any{ClaimSub: "alice"})
	if err != nil {
		t.Fatalf("Sign ES256 failed: %v", err)
	}
	if _, _, err := Verify(tok, func(Header) (crypto.PublicKey, error) { return &ecP384.PublicKey, nil }); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature when verifying ES256 with P-384 key, got %v", err)
	}
	if _, _, err := Verify(tok, func(Header) (crypto.PublicKey, error) { return &ecdsa.PublicKey{}, nil }); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for nil-curve EC key, got %v", err)
	}
}

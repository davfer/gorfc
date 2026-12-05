package rfc7517

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/davfer/gorfc/rfc7518"
)

func TestJWK_PublicKey_RSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	jwk := JWK{
		Kty: rfc7518.KeyTypeRSA,
		Use: UseSig,
		Alg: rfc7518.AlgRS256,
		N:   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
	}

	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey() error: %v", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", pub)
	}
	if rsaPub.N.Cmp(priv.N) != 0 || rsaPub.E != priv.E {
		t.Fatal("extracted RSA public key does not match original")
	}
}

func TestJWK_PublicKey_EC(t *testing.T) {
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		crv   string
	}{
		{"P-256", elliptic.P256(), rfc7518.CurveP256},
		{"P-384", elliptic.P384(), rfc7518.CurveP384},
		{"P-521", elliptic.P521(), rfc7518.CurveP521},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate ec key: %v", err)
			}
			coordLen := (tc.curve.Params().BitSize + 7) / 8
			xBuf := make([]byte, coordLen)
			yBuf := make([]byte, coordLen)
			priv.X.FillBytes(xBuf)
			priv.Y.FillBytes(yBuf)

			jwk := JWK{
				Kty: rfc7518.KeyTypeEC,
				Crv: tc.crv,
				X:   base64.RawURLEncoding.EncodeToString(xBuf),
				Y:   base64.RawURLEncoding.EncodeToString(yBuf),
			}

			pub, err := jwk.PublicKey()
			if err != nil {
				t.Fatalf("PublicKey() error: %v", err)
			}
			ecPub, ok := pub.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("expected *ecdsa.PublicKey, got %T", pub)
			}
			if ecPub.Curve != tc.curve || ecPub.X.Cmp(priv.X) != 0 || ecPub.Y.Cmp(priv.Y) != 0 {
				t.Fatal("extracted EC public key does not match original")
			}
		})
	}
}

func TestJWK_PublicKey_Errors(t *testing.T) {
	// Zero coordinate bytes (off-curve point at infinity)
	zeros32 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	// Non-curve point (x=1, y=1 on P-256 is not on curve)
	one32 := make([]byte, 32)
	one32[31] = 1
	oneB64 := base64.RawURLEncoding.EncodeToString(one32)

	// Valid P-256 point with short (non-padded) coordinate bytes must be rejected per RFC 7518
	privP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	yBuf := make([]byte, 32)
	privP256.Y.FillBytes(yBuf)
	shortX := make([]byte, 31)
	shortX[30] = 1

	cases := []JWK{
		{Kty: rfc7518.KeyTypeOct, K: "secret"},
		{Kty: rfc7518.KeyTypeRSA, N: "abc"},
		{Kty: rfc7518.KeyTypeRSA, N: base64.RawURLEncoding.EncodeToString([]byte{0}), E: base64.RawURLEncoding.EncodeToString([]byte{3})},
		{Kty: rfc7518.KeyTypeRSA, N: base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}), E: base64.RawURLEncoding.EncodeToString([]byte{1})},
		{Kty: rfc7518.KeyTypeRSA, N: base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}), E: base64.RawURLEncoding.EncodeToString([]byte{4})},
		{Kty: rfc7518.KeyTypeEC, Crv: "P-999", X: "aa", Y: "bb"},
		{Kty: rfc7518.KeyTypeEC, Crv: rfc7518.CurveP256, X: zeros32, Y: zeros32},
		{Kty: rfc7518.KeyTypeEC, Crv: rfc7518.CurveP256, X: oneB64, Y: oneB64},
		{Kty: rfc7518.KeyTypeEC, Crv: rfc7518.CurveP256, X: base64.RawURLEncoding.EncodeToString(shortX), Y: base64.RawURLEncoding.EncodeToString(yBuf)},
	}
	for _, j := range cases {
		if _, err := j.PublicKey(); err == nil {
			t.Errorf("expected error for JWK %+v", j)
		}
	}
}

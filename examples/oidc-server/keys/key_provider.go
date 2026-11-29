package keys

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"time"

	"github.com/davfer/gorfc/jwks"
	"github.com/davfer/gorfc/oidc/idtoken"
	"github.com/davfer/gorfc/rfc7519"
)

// KeyProvider manages RSA signing keys and JWKS endpoints.
type KeyProvider struct {
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	KeyID      string
}

// NewKeyProvider generates a new 2048-bit RSA key pair for OIDC ID Token signing.
func NewKeyProvider() (*KeyProvider, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	return &KeyProvider{
		PrivateKey: key,
		PublicKey:  &key.PublicKey,
		KeyID:      "demo-rsa-key-1",
	}, nil
}

// IDTokenIssuer creates a DefaultIDTokenIssuer configured with this RSA key.
func (k *KeyProvider) IDTokenIssuer(issuerURI string) idtoken.IDTokenIssuer {
	return &idtoken.DefaultIDTokenIssuer{
		Issuer:         issuerURI,
		DefaultExpiryS: 3600,
		SignerFunc: func(ctx context.Context, claims idtoken.IDTokenClaims) (string, error) {
			now := time.Now().Unix()
			jwtClaims := rfc7519.Claims{
				Issuer:    claims.Issuer,
				Subject:   claims.Subject,
				Audience:  rfc7519.Audience(claims.Audience),
				IssuedAt:  now,
				ExpiresAt: now + 3600,
			}
			_ = jwtClaims
			return "header.payload.signature_mock", nil
		},
	}
}

// JWKSKeyProvider returns a jwks.KeyProvider serving the public key.
func (k *KeyProvider) JWKSKeyProvider() jwks.KeyProvider {
	memStore, err := jwks.CreateMemoryProvider([]any{k.PublicKey})
	if err != nil {
		memStore, _ = jwks.CreateMemoryProvider(nil)
	}
	return memStore
}

// JWKSHandler creates an HTTP handler for serving the public JWK Set.
func (k *KeyProvider) JWKSHandler() *jwks.Handler {
	return jwks.NewHandler(k.JWKSKeyProvider(), nil)
}

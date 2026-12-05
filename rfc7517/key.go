package rfc7517

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"github.com/davfer/gorfc/rfc7518"
)

// PublicKey extracts a Go standard library crypto.PublicKey (*rsa.PublicKey or *ecdsa.PublicKey)
// from a JSON Web Key. Private key components are never required or exposed.
// Reference: RFC 7517, Section 4 & RFC 7518, Sections 6.2 and 6.3
func (j JWK) PublicKey() (crypto.PublicKey, error) {
	switch j.Kty {
	case rfc7518.KeyTypeRSA:
		return j.rsaPublicKey()
	case rfc7518.KeyTypeEC:
		return j.ecPublicKey()
	default:
		return nil, fmt.Errorf("rfc7517: unsupported key type %q for public key extraction", j.Kty)
	}
}

func (j JWK) rsaPublicKey() (*rsa.PublicKey, error) {
	if j.N == "" || j.E == "" {
		return nil, errors.New("rfc7517: RSA JWK missing required n or e parameter")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil, fmt.Errorf("rfc7517: invalid RSA modulus encoding: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	if len(nBytes) == 0 || n.Sign() <= 0 {
		return nil, errors.New("rfc7517: invalid RSA modulus value")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil {
		return nil, fmt.Errorf("rfc7517: invalid RSA exponent encoding: %w", err)
	}
	if len(eBytes) == 0 {
		return nil, errors.New("rfc7517: invalid RSA exponent length")
	}
	eBig := new(big.Int).SetBytes(eBytes)
	// Per crypto/rsa and RFC 8017, public exponent must be an odd integer >= 3 and fit in a 31-bit signed int.
	if eBig.BitLen() > 31 {
		return nil, errors.New("rfc7517: invalid RSA exponent length")
	}
	e := int(eBig.Int64())
	if e < 3 || e%2 == 0 {
		return nil, errors.New("rfc7517: invalid RSA exponent value")
	}
	return &rsa.PublicKey{
		N: n,
		E: e,
	}, nil
}

func (j JWK) ecPublicKey() (*ecdsa.PublicKey, error) {
	if j.Crv == "" || j.X == "" || j.Y == "" {
		return nil, errors.New("rfc7517: EC JWK missing required crv, x, or y parameter")
	}
	var curve elliptic.Curve
	switch j.Crv {
	case rfc7518.CurveP256:
		curve = elliptic.P256()
	case rfc7518.CurveP384:
		curve = elliptic.P384()
	case rfc7518.CurveP521:
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("rfc7517: unsupported EC curve %q", j.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil {
		return nil, fmt.Errorf("rfc7517: invalid EC x coordinate encoding: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil {
		return nil, fmt.Errorf("rfc7517: invalid EC y coordinate encoding: %w", err)
	}
	// Reference: RFC 7518, Sections 6.2.1.2 & 6.2.1.3 (fixed-length octet strings matching curve size)
	coordLen := (curve.Params().BitSize + 7) / 8
	if len(xBytes) != coordLen || len(yBytes) != coordLen {
		return nil, errors.New("rfc7517: invalid EC coordinate length")
	}
	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	// Validate that (X, Y) is a valid point on the curve (and not the point at infinity).
	if _, err := pub.ECDH(); err != nil {
		return nil, fmt.Errorf("rfc7517: invalid EC public key point: %w", err)
	}
	return pub, nil
}

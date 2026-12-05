package rfc7519

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"

	"github.com/davfer/gorfc/rfc7518"
)

var (
	// ErrMalformedToken indicates a JWT does not follow the 3-segment JWS Compact Serialization
	// or contains malformed JSON/claims/headers.
	// Reference: RFC 7515, Section 3.1 & RFC 7519, Section 7.2
	ErrMalformedToken = errors.New("rfc7519: malformed compact JWS token")

	// ErrUnsupportedAlgorithm indicates the JOSE "alg" value is unsupported or disallowed (e.g. "none").
	// Reference: RFC 7518, Section 3.1
	ErrUnsupportedAlgorithm = errors.New("rfc7519: unsupported or disallowed signing algorithm")

	// ErrInvalidSignature indicates cryptographic verification of the JWS signature failed.
	// Reference: RFC 7515, Section 5.2
	ErrInvalidSignature = errors.New("rfc7519: invalid JWS signature")

	// ErrTokenExpired indicates the current time is on or after the "exp" NumericDate claim.
	// Reference: RFC 7519, Section 4.1.4
	ErrTokenExpired = errors.New("rfc7519: token has expired")

	// ErrTokenNotYetValid indicates the current time is before the "nbf" NumericDate claim.
	// Reference: RFC 7519, Section 4.1.5
	ErrTokenNotYetValid = errors.New("rfc7519: token is not yet valid")

	// ErrPrivateJWKInHeader indicates Header.Jwk contains private or symmetric key material
	// that MUST NOT be serialized into a public JWT header.
	// Reference: RFC 7515, Section 4.1.3 & RFC 7517, Section 9.2
	ErrPrivateJWKInHeader = errors.New("rfc7519: header jwk must not contain private or symmetric key material")
)

var privateJWKParams = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// validatePublicHeaderJWK ensures that Header.Jwk serializes to a JSON object containing
// only public key parameters and no private or symmetric key material.
// Reference: RFC 7515, Section 4.1.3 & RFC 7517, Section 9.2
func validatePublicHeaderJWK(jwk any) error {
	if jwk == nil {
		return nil
	}
	raw, err := json.Marshal(jwk)
	if err != nil {
		return fmt.Errorf("rfc7519: marshal header jwk: %w", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return fmt.Errorf("%w: header jwk must be a JSON object", ErrMalformedToken)
	}
	if kty, ok := obj["kty"].(string); ok && strings.EqualFold(kty, rfc7518.KeyTypeOct) {
		return ErrPrivateJWKInHeader
	}
	for _, field := range privateJWKParams {
		if v, exists := obj[field]; exists && v != nil {
			switch val := v.(type) {
			case string:
				if val != "" {
					return ErrPrivateJWKInHeader
				}
			case []any:
				if len(val) > 0 {
					return ErrPrivateJWKInHeader
				}
			default:
				return ErrPrivateJWKInHeader
			}
		}
	}
	return nil
}

// Sign serializes header and claims into a signed JWS Compact Serialization JWT
// using Go's standard library crypto primitives (RS256/RS384/RS512, ES256/ES384/ES512).
// Reference: RFC 7519, Section 7.1 & RFC 7515, Section 5.1
func Sign(signer crypto.Signer, header Header, claims any) (string, error) {
	if signer == nil {
		return "", errors.New("rfc7519: signer is required")
	}
	if header.Typ == "" {
		header.Typ = HeaderTypJWT
	}
	if header.Alg == "" {
		return "", ErrUnsupportedAlgorithm
	}
	if err := validatePublicHeaderJWK(header.Jwk); err != nil {
		return "", err
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("rfc7519: marshal header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("rfc7519: marshal claims: %w", err)
	}
	trimmedClaims := bytes.TrimSpace(claimsJSON)
	if len(trimmedClaims) == 0 || trimmedClaims[0] != '{' {
		return "", fmt.Errorf("%w: claims must serialize to a JSON object", ErrMalformedToken)
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := encodedHeader + "." + encodedClaims

	sig, err := signBytes(signer, header.Alg, []byte(signingInput))
	if err != nil {
		return "", err
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseUnverified decodes the JOSE header and JSON claims of a compact JWS token
// WITHOUT verifying its cryptographic signature. Callers MUST NOT trust the returned claims
// for authorization without calling Verify.
// Reference: RFC 7519, Section 7.2
func ParseUnverified(token string) (Header, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Header{}, nil, ErrMalformedToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Header{}, nil, fmt.Errorf("%w: invalid header encoding", ErrMalformedToken)
	}
	var hdr Header
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return Header{}, nil, fmt.Errorf("%w: invalid header json", ErrMalformedToken)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Header{}, nil, fmt.Errorf("%w: invalid payload encoding", ErrMalformedToken)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil || claims == nil {
		return Header{}, nil, fmt.Errorf("%w: invalid payload json", ErrMalformedToken)
	}

	return hdr, claims, nil
}

// Verify parses a compact JWS token, resolves the public key via keyLookup, verifies the
// cryptographic signature (rejecting "alg": "none" and unsupported "crit" extensions),
// and checks "exp" and "nbf" timestamps against the current UTC time.
// Reference: RFC 7515, Sections 4.1.11 & 5.2; RFC 7519, Sections 4.1.4, 4.1.5, and 7.2
func Verify(token string, keyLookup func(header Header) (crypto.PublicKey, error)) (Header, map[string]any, error) {
	return VerifyAt(token, time.Now(), keyLookup)
}

// VerifyAt behaves like Verify but evaluates "exp" and "nbf" against the supplied reference time.
func VerifyAt(token string, now time.Time, keyLookup func(header Header) (crypto.PublicKey, error)) (Header, map[string]any, error) {
	if keyLookup == nil {
		return Header{}, nil, errors.New("rfc7519: keyLookup function is required")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Header{}, nil, ErrMalformedToken
	}

	hdr, claims, err := ParseUnverified(token)
	if err != nil {
		return Header{}, nil, err
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, rfc7518.AlgNone) {
		return Header{}, nil, ErrUnsupportedAlgorithm
	}
	// Per RFC 7515 Section 4.1.11, reject any JWS containing unsupported critical header extensions.
	if len(hdr.Crit) > 0 {
		return Header{}, nil, fmt.Errorf("%w: unsupported crit header extensions", ErrMalformedToken)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Header{}, nil, fmt.Errorf("%w: invalid signature encoding", ErrMalformedToken)
	}

	pubKey, err := keyLookup(hdr)
	if err != nil {
		return Header{}, nil, err
	}
	if pubKey == nil {
		return Header{}, nil, ErrInvalidSignature
	}

	signingInput := parts[0] + "." + parts[1]
	if err := verifyBytes(pubKey, hdr.Alg, []byte(signingInput), sigBytes); err != nil {
		return Header{}, nil, err
	}

	// Re-decode payload with json.UseNumber so NumericDate claims ("exp", "nbf") retain
	// exact decimal precision (including fractional seconds) without float64 rounding loss.
	// Reference: RFC 7519, Sections 2, 4.1.4 & 4.1.5
	exactClaims, err := decodeClaimsWithNumbers(parts[1])
	if err != nil {
		return Header{}, nil, err
	}
	nowRat := timeToRat(now)
	if expRat, present, valid := numericDateClaimRat(exactClaims, ClaimExp); !valid {
		return Header{}, nil, fmt.Errorf("%w: invalid exp claim", ErrMalformedToken)
	} else if present && nowRat.Cmp(expRat) >= 0 {
		return Header{}, nil, ErrTokenExpired
	}
	if nbfRat, present, valid := numericDateClaimRat(exactClaims, ClaimNbf); !valid {
		return Header{}, nil, fmt.Errorf("%w: invalid nbf claim", ErrMalformedToken)
	} else if present && nowRat.Cmp(nbfRat) < 0 {
		return Header{}, nil, ErrTokenNotYetValid
	}

	return hdr, claims, nil
}

func decodeClaimsWithNumbers(encodedPayload string) (map[string]any, error) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrMalformedToken)
	}
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: invalid payload json", ErrMalformedToken)
	}
	return claims, nil
}

// timeToRat converts a time.Time to an exact rational number of seconds since the Unix epoch.
func timeToRat(t time.Time) *big.Rat {
	const nanosPerSecond = 1_000_000_000
	sec := new(big.Int).SetInt64(t.Unix())
	nsec := new(big.Int).SetInt64(int64(t.Nanosecond()))
	totalNanos := new(big.Int).Mul(sec, big.NewInt(nanosPerSecond))
	totalNanos.Add(totalNanos, nsec)
	return new(big.Rat).SetFrac(totalNanos, big.NewInt(nanosPerSecond))
}

// numericDateClaimRat parses an RFC 7519 Section 2 NumericDate claim into an exact *big.Rat,
// preserving arbitrary fractional second precision. A missing key yields (nil, false, true),
// whereas a present null or non-numeric value yields (nil, true, false).
// Reference: RFC 7519, Section 2
func numericDateClaimRat(claims map[string]any, key string) (value *big.Rat, present bool, valid bool) {
	v, exists := claims[key]
	if !exists {
		return nil, false, true
	}
	if v == nil {
		return nil, true, false
	}
	num, ok := v.(json.Number)
	if !ok {
		return nil, true, false
	}
	rat, ok := new(big.Rat).SetString(num.String())
	if !ok {
		return nil, true, false
	}
	return rat, true, true
}

func algHash(alg string) (crypto.Hash, func() hash.Hash, error) {
	switch alg {
	case rfc7518.AlgRS256, rfc7518.AlgES256:
		return crypto.SHA256, sha256.New, nil
	case rfc7518.AlgRS384, rfc7518.AlgES384:
		return crypto.SHA384, sha512.New384, nil
	case rfc7518.AlgRS512, rfc7518.AlgES512:
		return crypto.SHA512, sha512.New, nil
	default:
		return 0, nil, ErrUnsupportedAlgorithm
	}
}

// expectedECCurve returns the elliptic curve mandated for the JWS ECDSA algorithm.
// Reference: RFC 7518, Section 3.1 & Section 3.4
func expectedECCurve(alg string) (elliptic.Curve, error) {
	switch alg {
	case rfc7518.AlgES256:
		return elliptic.P256(), nil
	case rfc7518.AlgES384:
		return elliptic.P384(), nil
	case rfc7518.AlgES512:
		return elliptic.P521(), nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func signBytes(signer crypto.Signer, alg string, signingInput []byte) ([]byte, error) {
	hType, newHash, err := algHash(alg)
	if err != nil {
		return nil, err
	}
	h := newHash()
	h.Write(signingInput)
	digest := h.Sum(nil)

	switch alg {
	case rfc7518.AlgRS256, rfc7518.AlgRS384, rfc7518.AlgRS512:
		if rsaKey, ok := signer.(*rsa.PrivateKey); ok {
			return rsa.SignPKCS1v15(rand.Reader, rsaKey, hType, digest)
		}
		if _, ok := signer.Public().(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("%w: RSA signer required for %s", ErrUnsupportedAlgorithm, alg)
		}
		return signer.Sign(rand.Reader, digest, hType)

	case rfc7518.AlgES256, rfc7518.AlgES384, rfc7518.AlgES512:
		ecKey, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: ECDSA signer required for %s", ErrUnsupportedAlgorithm, alg)
		}
		curve, err := expectedECCurve(alg)
		if err != nil {
			return nil, err
		}
		if ecKey.Curve == nil || ecKey.Curve != curve {
			return nil, fmt.Errorf("%w: ECDSA key curve does not match %s", ErrUnsupportedAlgorithm, alg)
		}
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, digest)
		if err != nil {
			return nil, err
		}
		keyBytes := (curve.Params().BitSize + 7) / 8
		sig := make([]byte, 2*keyBytes)
		r.FillBytes(sig[:keyBytes])
		s.FillBytes(sig[keyBytes:])
		return sig, nil

	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

func verifyBytes(pubKey crypto.PublicKey, alg string, signingInput, sigBytes []byte) error {
	hType, newHash, err := algHash(alg)
	if err != nil {
		return err
	}
	h := newHash()
	h.Write(signingInput)
	digest := h.Sum(nil)

	switch alg {
	case rfc7518.AlgRS256, rfc7518.AlgRS384, rfc7518.AlgRS512:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok || rsaPub == nil || rsaPub.N == nil || rsaPub.E < 2 {
			return ErrInvalidSignature
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, hType, digest, sigBytes); err != nil {
			return ErrInvalidSignature
		}
		return nil

	case rfc7518.AlgES256, rfc7518.AlgES384, rfc7518.AlgES512:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok || ecPub == nil || ecPub.Curve == nil || ecPub.X == nil || ecPub.Y == nil {
			return ErrInvalidSignature
		}
		curve, err := expectedECCurve(alg)
		if err != nil {
			return err
		}
		if ecPub.Curve != curve {
			return ErrInvalidSignature
		}
		keyBytes := (curve.Params().BitSize + 7) / 8
		if len(sigBytes) != 2*keyBytes {
			return ErrInvalidSignature
		}
		r := new(big.Int).SetBytes(sigBytes[:keyBytes])
		s := new(big.Int).SetBytes(sigBytes[keyBytes:])
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return ErrInvalidSignature
		}
		return nil

	default:
		return ErrUnsupportedAlgorithm
	}
}

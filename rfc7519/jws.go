package rfc7519

import (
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
	"math"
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
)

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

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("rfc7519: marshal header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("rfc7519: marshal claims: %w", err)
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

	nowUnix := now.Unix()
	if exp, present, valid := numericClaim(claims, ClaimExp); !valid {
		return Header{}, nil, fmt.Errorf("%w: invalid exp claim", ErrMalformedToken)
	} else if present && nowUnix >= exp {
		return Header{}, nil, ErrTokenExpired
	}
	if nbf, present, valid := numericClaim(claims, ClaimNbf); !valid {
		return Header{}, nil, fmt.Errorf("%w: invalid nbf claim", ErrMalformedToken)
	} else if present && nowUnix < nbf {
		return Header{}, nil, ErrTokenNotYetValid
	}

	return hdr, claims, nil
}

func numericClaim(claims map[string]any, key string) (value int64, present bool, valid bool) {
	v, exists := claims[key]
	if !exists || v == nil {
		return 0, false, true
	}
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, true, false
		}
		return int64(n), true, true
	case int64:
		return n, true, true
	case int:
		return int64(n), true, true
	case json.Number:
		if parsed, err := n.Int64(); err == nil {
			return parsed, true, true
		}
		if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return int64(f), true, true
		}
	}
	return 0, true, false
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

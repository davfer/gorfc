package rfc7518

// Cryptographic Algorithms for Digital Signatures and MACs ("alg" Header Parameter Values for JWS).
// Reference: RFC 7518, Section 3.1 & IANA JSON Web Signature and Encryption Algorithms Registry
const (
	// AlgHS256 represents HMAC using SHA-256.
	// Reference: RFC 7518, Section 3.1
	AlgHS256 = "HS256"

	// AlgHS384 represents HMAC using SHA-384.
	// Reference: RFC 7518, Section 3.1
	AlgHS384 = "HS384"

	// AlgHS512 represents HMAC using SHA-512.
	// Reference: RFC 7518, Section 3.1
	AlgHS512 = "HS512"

	// AlgRS256 represents RSASSA-PKCS1-v1_5 using SHA-256.
	// Reference: RFC 7518, Section 3.1
	AlgRS256 = "RS256"

	// AlgRS384 represents RSASSA-PKCS1-v1_5 using SHA-384.
	// Reference: RFC 7518, Section 3.1
	AlgRS384 = "RS384"

	// AlgRS512 represents RSASSA-PKCS1-v1_5 using SHA-512.
	// Reference: RFC 7518, Section 3.1
	AlgRS512 = "RS512"

	// AlgES256 represents ECDSA using P-256 and SHA-256.
	// Reference: RFC 7518, Section 3.1
	AlgES256 = "ES256"

	// AlgES384 represents ECDSA using P-384 and SHA-384.
	// Reference: RFC 7518, Section 3.1
	AlgES384 = "ES384"

	// AlgES512 represents ECDSA using P-521 and SHA-512.
	// Reference: RFC 7518, Section 3.1
	AlgES512 = "ES512"

	// AlgPS256 represents RSASSA-PSS using SHA-256 and MGF1 with SHA-256.
	// Reference: RFC 7518, Section 3.1
	AlgPS256 = "PS256"

	// AlgPS384 represents RSASSA-PSS using SHA-384 and MGF1 with SHA-384.
	// Reference: RFC 7518, Section 3.1
	AlgPS384 = "PS384"

	// AlgPS512 represents RSASSA-PSS using SHA-512 and MGF1 with SHA-512.
	// Reference: RFC 7518, Section 3.1
	AlgPS512 = "PS512"

	// AlgNone represents no digital signature or MAC performed (Unsecured JWS).
	// Reference: RFC 7518, Section 3.1 & Section 3.6
	AlgNone = "none"
)

// JSON Web Key Types ("kty" Parameter Values).
// Reference: RFC 7518, Section 6.1 & IANA JSON Web Key Types Registry
const (
	// KeyTypeEC represents Elliptic Curve keys.
	// Reference: RFC 7518, Section 6.1
	KeyTypeEC = "EC"

	// KeyTypeRSA represents RSA keys.
	// Reference: RFC 7518, Section 6.1
	KeyTypeRSA = "RSA"

	// KeyTypeOct represents Octet sequence (symmetric) keys.
	// Reference: RFC 7518, Section 6.1
	KeyTypeOct = "oct"
)

// JSON Web Key Elliptic Curves ("crv" Parameter Values).
// Reference: RFC 7518, Section 6.2.1.1 & IANA JSON Web Key Elliptic Curve Registry
const (
	// CurveP256 represents the NIST P-256 curve.
	// Reference: RFC 7518, Section 6.2.1.1
	CurveP256 = "P-256"

	// CurveP384 represents the NIST P-384 curve.
	// Reference: RFC 7518, Section 6.2.1.1
	CurveP384 = "P-384"

	// CurveP521 represents the NIST P-521 curve.
	// Reference: RFC 7518, Section 6.2.1.1
	CurveP521 = "P-521"
)

<div align="center">
  <img src="./logo.png" alt="gorfc logo" width="140" />

  <h3>Go RFC Standards Bookshelf</h3>

  <p>
    <a href="https://github.com/davfer/gorfc/actions/workflows/ci.yml"><img src="https://github.com/davfer/gorfc/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/davfer/gorfc/actions/workflows/release.yml"><img src="https://github.com/davfer/gorfc/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
    <a href="https://github.com/davfer/gorfc/releases"><img src="https://img.shields.io/github/v/release/davfer/gorfc" alt="GitHub Release" /></a>
    <a href="https://pkg.go.dev/github.com/davfer/gorfc"><img src="https://pkg.go.dev/badge/github.com/davfer/gorfc.svg" alt="Go Reference" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
    <a href="https://github.com/semantic-release/semantic-release"><img src="https://img.shields.io/badge/semantic--release-angular-e10079?logo=semantic-release" alt="semantic-release: angular" /></a>
  </p>
</div>

`gorfc` is a lightweight, spec-compliant, zero-dependency Go library that provides data models, validation functions, HTTP handlers, and cryptographic primitives for IETF RFCs and OpenID specifications.

Designed specifically to serve as the building blocks for modern **Identity Providers (IdP)**, **OAuth 2.0 / OpenID Connect Authorization Servers**, **Resource Servers**, and **secure enterprise applications**.

> [!NOTE]
> **AI-Assisted Development Disclaimer**: This repository was developed with the assistance of AI coding agents under human architectural direction, review, and strict specification rules (see [`AGENTS.md`](./AGENTS.md)). While all implementations are thoroughly tested against IETF RFC and OpenID specifications, please conduct appropriate security reviews before deploying in production environments.

---

## 🚀 Key Features

- **Standard Library Pure**: Built using 100% Go standard library (`net/http`, `crypto`, `encoding/json`, `math/big`). No external bloat.
- **Strict RFC Specification Fidelity**: Direct alignment with official IETF RFCs and OpenID Connect specifications, complete with ABNF grammar validation.
- **Identity Provider Ready**: Ready-to-use models for Authorization Requests, Token Requests, UserInfo, OIDC Discovery (`.well-known/openid-configuration`), and JWKS endpoints.
- **Key Safety Guardrails**: Built-in protection preventing accidental exposure of private key material when publishing JWK sets.
- **Flexible JSON Handling**: Seamless custom JSON marshaling for single-value vs array-value claims (e.g., JWT `aud` claim).
- **Exhaustive Claim Dictionary**: Over 70+ spec-registered JWT claim constants mapped across RFC 7519, OIDC, RFC 7800, RFC 8055, RFC 8225, RFC 8417, RFC 8693, RFC 9200, RFC 9449, RFC 9711, and 3GPP standards.

---

## 📋 Implemented Specifications Matrix

| Specification / Standard | Package | Key Components & Primitives | Status |
|---|---|---|---|
| **RFC 6749** <br> *(OAuth 2.0 Authorization Framework)* | [`rfc6749`](./rfc6749) | `AuthorizationRequest`, `TokenRequest`, `TokenResponse`, `ErrorResponse`, Form Parameter Constants, `ValidateScopeSubset`, Grant Types, ABNF Validators (`isVSCHAR`, `isNQCHAR`, `isNQSCHAR`) | ✅ Implemented |
| **RFC 7009** <br> *(OAuth 2.0 Token Revocation)* | [`rfc7009`](./rfc7009), [`oauth/revoke`](./oauth/revoke) | `RevocationRequest`, `ParseRevocationRequest`, `TokenTypeHint*`, `TokenRevoker`, `RevocationHandler` (200 OK idempotency, 503 persistence failures) | ✅ Implemented |
| **RFC 7517** <br> *(JSON Web Key)* | [`rfc7517`](./rfc7517) | `JWK`, `JWKS`, `UseSig`/`UseEnc`, `KeyOp*`, `JWK.PublicKey()` (RSA & EC), RSA/EC/OKP/Symmetric Parameters | ✅ Implemented |
| **RFC 7518** <br> *(JSON Web Algorithms)* | [`rfc7518`](./rfc7518) | JWS Algorithms (`RS256`–`RS512`, `ES256`–`ES512`, `HS256`–`HS512`, `PS256`–`PS512`, `none`), Key Types (`RSA`, `EC`, `oct`), EC Curves (`P-256`, `P-384`, `P-521`) | ✅ Implemented |
| **RFC 7519** <br> *(JSON Web Token)* | [`rfc7519`](./rfc7519) | Registered `Claims`, `Header`, `Audience` (dual string/slice JSON handler), pure-stdlib JWS `Sign`/`ParseUnverified`/`Verify`/`VerifyAt`, 70+ Standard Claim Constants (`claims.go`) | ✅ Implemented |
| **OpenID Connect Core 1.0** | [`oidc`](./oidc) | `IDTokenClaims`, `StandardClaims`, `AddressClaim`, Authentication Requests/Responses, Flow Determination | ✅ Implemented |
| **OpenID Connect Discovery 1.0** | [`oidc`](./oidc) | `ProviderMetadata` (`/.well-known/openid-configuration`), `WebFingerResponse` (`/.well-known/webfinger`), Discovery HTTP Handler | ✅ Implemented |
| **JWKS Publishing** | [`jwks`](./jwks) | `KeyProvider` interface, `MemoryProvider`, `KeyToJWK` safety converter (strips private keys), HTTP Handler (`application/jwk-set+json`) | ✅ Implemented |
| **RFC 7636** <br> *(PKCE)* | [`rfc7636`](./rfc7636) | Proof Key for Code Exchange (`AuthorizationRequest`, `TokenRequest`, extendable `PKCE` verifier registry, `S256`/`plain`, `GenerateCodeVerifier`) | ✅ Implemented |
| **RFC 8176** <br> *(Authentication Method Reference Values)* | [`rfc8176`](./rfc8176) | Registered AMR Constants (`pwd`, `mfa`, `otp`, `user`, `hwk`, etc.), IANA AMR Registry integration | ✅ Implemented |
| **RFC 8707** <br> *(Resource Indicators for OAuth 2.0)* | [`rfc8707`](./rfc8707) | `Resources` (dual string/slice JSON handler), `AuthorizationRequest`, `TokenRequest`, `ErrInvalidTarget`, absolute-URI validators, extendable `Validator` | ✅ Implemented |
| **RFC 7642** / **RFC 7643** / **RFC 7644** <br> *(SCIM 2.0 Concepts, Core Schema & Protocol)* | [`rfc7642`](./rfc7642), [`rfc7643`](./rfc7643), [`rfc7644`](./rfc7644), [`scim`](./scim), [`scim/patch`](./scim/patch) | `User`, `EnterpriseUser`, `Group`, `ServiceProviderConfig`, `ResourceType`, `Schema`, Discovery & Resource HTTP handlers, `ListResponse`, `SearchRequest`, `PatchOp`, `BulkRequest`/`BulkResponse`, `ErrorResponse`, `application/scim+json`, Filter & Path AST parser, struct-tag SCIM PATCH builder/validator/modifiers/applier | ✅ Implemented |
| **RFC 9865** <br> *(SCIM Cursor-Based Pagination)* | [`rfc9865`](./rfc9865) | `PaginationConfig`, `ListResponse` (`nextCursor`/`previousCursor`), `SearchRequest`, `CursorQuery`, RFC 3986 cursor validator, `invalidCursor`/`expiredCursor`/`invalidCount` | ✅ Implemented |
| **RFC 9944** <br> *(SCIM Device Schema Extensions)* | [`rfc9944`](./rfc9944) | `Device`, `EndpointApp`, BLE (+ `pairingNull`/`JustWorks`/`PassKey`/`OOB`), Wi-Fi Easy Connect (DPP), Ethernet MAB, FDO, Zigbee, `endpointAppsExt`, `Sanitize()` secret stripping, MAC/EUI-64 validators | ✅ Implemented |
| **RFC 9967** <br> *(SCIM Profile for Security Event Tokens)* | [`rfc9967`](./rfc9967) | `SCIMEventToken`, `SubjectID` (`sub_id`), all 12 IANA SCIM Event URIs (`feed`, `prov`, `misc:asyncresp`), `Set-Txn` header, `Prefer: respond-async` helpers, bulk `txn` correlation, `SecurityEventsConfig` | ✅ Implemented |
| **RFC 8259** / **RFC 9101** / **RFC 9110** / **IANA** | [`iana`](./iana), [`rfc8259`](./rfc8259), [`rfc9101`](./rfc9101), [`rfc9110`](./rfc9110) | Standard HTTP Field Names (`rfc9110`, `Set-Txn`), Media Types Registry (`iana`, `rfc8259`, `rfc9101`, `application/scim+json`) | ✅ Implemented |
| **draft-ietf-oauth-first-party-apps** <br> *(First-Party Applications)* | [`oauth/grant`](./oauth/grant) | `FirstPartyAppGrant`, `AuthorizationChallengeRequest`, `AuthorizationChallengeResponse`, `AuthorizationChallengeError`, `Challenger`, `ChallengeCodeCreator`, 256-bit `auth_session` generator | ✅ Implemented |
| **RFC 9449** *(DPoP)* | `rfc9449` | Demonstration of Proof-of-Possession at the Application Layer | 🛠️ Planned |
| **RFC 7662** *(Token Introspection)* | `rfc7662` | OAuth 2.0 Token Introspection Endpoint | 🛠️ Planned |
| **RFC 8414** *(AS Metadata)* | `rfc8414` | OAuth 2.0 Authorization Server Metadata | 🛠️ Planned |

---

## 📦 Package Architecture

```
gorfc/
├── iana/      # IANA Registries: HTTP Field Names, Media Types & AMR registries
├── rfc6749/   # RFC 6749: OAuth 2.0 Authorization Framework models, scope narrowing & ABNF validators
├── rfc7009/   # RFC 7009: OAuth 2.0 Token Revocation request models, constants & parsers
├── rfc7517/   # RFC 7517: JSON Web Key (JWK) & JWK Set (JWKS) structures & public key extraction
├── rfc7518/   # RFC 7518: JSON Web Algorithms (JWA) JWS algorithms, key types & EC curves
├── rfc7519/   # RFC 7519: JSON Web Token (JWT) claims, headers, JWS Sign/Verify & claim constants
├── rfc7636/   # RFC 7636: Proof Key for Code Exchange (PKCE) models & extendable verifier
├── rfc7642/   # RFC 7642: SCIM 2.0 Definitions, Overview, Concepts & Requirements constants
├── rfc7643/   # RFC 7643: SCIM 2.0 Core Schema (User, Group, Enterprise, Discovery) & validators
├── rfc7644/   # RFC 7644: SCIM 2.0 Protocol (List, Search, PatchOp, Bulk, Error) & Filter parser
├── rfc8176/   # RFC 8176: Authentication Method Reference (AMR) values
├── rfc8259/   # RFC 8259: JSON Media Type constants
├── rfc8707/   # RFC 8707: Resource Indicators for OAuth 2.0 models & extendable validator
├── rfc9101/   # RFC 9101: JWT-Secured Authorization Request (JAR) media types
├── rfc9110/   # RFC 9110: HTTP Semantics header constants
├── rfc9865/   # RFC 9865: SCIM Cursor-Based Pagination models, config & cursor validators
├── rfc9944/   # RFC 9944: SCIM Device & EndpointApp Schema Extensions (BLE, DPP, FDO, MAB, Zigbee)
├── rfc9967/   # RFC 9967: SCIM Profile for Security Event Tokens (SETs) & async Set-Txn helpers
├── oidc/      # OpenID Connect Core 1.0 & Discovery Metadata primitives
├── jwks/      # JWKS KeyProvider & HTTP Handler (application/jwk-set+json)
├── oauth/     # OAuth 2.0 server flow handlers (authorize, token, revoke, grant) & client abstractions
├── scim/      # SCIM 2.0 Service Provider facade (Discovery, Builder, Server, ResourceHandler) & scim/patch
└── examples/  # Runnable end-to-end OIDC, OAuth 2.0 & SCIM 2.0 server examples
```

---

## 💡 Code Examples

### 1. Validating OAuth 2.0 Scope & Requests (`rfc6749`)

```go
package main

import (
	"fmt"
	"github.com/davfer/gorfc/rfc6749"
)

func main() {
	req := rfc6749.AuthorizationRequest{
		ResponseType: rfc6749.ResponseTypeCode,
		ClientID:     "my-client-id",
		Scope:        "openid profile email",
		State:        "xyz123",
	}

	if req.IsAuthorizationCodeRequest() {
		fmt.Println("Valid Authorization Code flow requested")
	}

	// Spec ABNF Validation (RFC 6749 Appendix A)
	if rfc6749.IsValidScope(req.Scope) && rfc6749.IsValidClientID(req.ClientID) {
		fmt.Println("Request parameters satisfy RFC 6749 ABNF rules!")
	}
}
```

### 2. Serving an OpenID Provider Discovery Endpoint (`oidc`)

```go
package main

import (
	"context"
	"net/http"

	"github.com/davfer/gorfc/oidc"
)

func main() {
	// 1. Define metadata provider
	provider := func(ctx context.Context) (oidc.ProviderMetadata, error) {
		return oidc.ProviderMetadata{
			Issuer:                 "https://auth.example.com",
			AuthorizationEndpoint: "https://auth.example.com/oauth2/authorize",
			TokenEndpoint:         "https://auth.example.com/oauth2/token",
			JwksURI:                "https://auth.example.com/.well-known/jwks.json",
			ResponseTypesSupported: []string{oidc.ResponseTypeCode, oidc.ResponseTypeIDToken},
			SubjectTypesSupported:  []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
		}, nil
	}

	// 2. Mount Discovery HTTP Handler
	http.Handle(oidc.DiscoveryPath, oidc.NewDiscoveryHandler(provider, nil))
	http.ListenAndServe(":8080", nil)
}
```

### 3. Publishing a Spec-Compliant JWKS Endpoint (`jwks` + `rfc7517`)

```go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"

	"github.com/davfer/gorfc/jwks"
)

func main() {
	// Generate an RSA Key Pair for signing
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	// Create a MemoryProvider; KeyToJWK automatically strips private key components!
	provider, err := jwks.CreateMemoryProvider([]any{privateKey})
	if err != nil {
		panic(err)
	}

	// Serve the JWKS endpoint (Sets Content-Type: application/jwk-set+json)
	http.Handle("/.well-known/jwks.json", jwks.NewHandler(provider, nil))
	http.ListenAndServe(":8080", nil)
}
```

### 4. Using Comprehensive Standard JWT Claims (`rfc7519`)

```go
package main

import (
	"fmt"
	"time"

	"github.com/davfer/gorfc/rfc7519"
)

func main() {
	claims := rfc7519.Claims{
		Issuer:    "https://auth.example.com",
		Subject:   "user-12345",
		Audience:  rfc7519.Audience{"api.example.com", "service.example.com"},
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}

	// Access standard registered claim names from claims.go constant dictionary
	fmt.Printf("Claim Issuer Key: %s -> Value: %s\n", rfc7519.ClaimIss, claims.Issuer)
}
```

### 5. Runnable End-to-End Server Examples (`examples/`)

- **[`examples/oidc-server`](./examples/oidc-server)**: Full OpenID Connect 1.0 Provider with Discovery (`/.well-known/openid-configuration`), JWKS (`/jwks`), UserInfo (`/userinfo`), interactive HTML Login & Consent UI, and MongoDB persistence (with automatic in-memory fallback).
- **[`examples/first-party-oauth`](./examples/first-party-oauth)**: Self-contained, zero-dependency OAuth 2.0 Authorization Server & Resource Server demonstrating First-Party Applications (`draft-ietf-oauth-first-party-apps-04` multi-step Password + OTP `/oauth2/challenge`), extendable PKCE (`rfc7636` with custom `S512` transform), Resource Indicators (`rfc8707` validation & audience downscoping), and AMR claims (`rfc8176`).
- **[`examples/scim-server`](./examples/scim-server)**: Self-contained, zero-dependency SCIM 2.0 Service Provider (`scim.Builder` / `scim.Server` + in-memory `scim.ResourceStore[T]` adapters) progressing from minimal RFC 7643/7644 core (`MODE=minimal`) to full enterprise & IoT extensions (`MODE=full`: `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `EnterpriseUser`, custom `AcmeUserExtension`, RFC 9944 `/Devices` BLE provisioning, RFC 9865 cursor pagination, RFC 9967 security events discovery, and atomic `scim/patch` modifiers & path handlers).

---

## ⚙️ Development & Testing

Run all unit tests across the workspace:

```bash
go test ./...
```

Verify build compilation:

```bash
go build ./...
```

---

## 🤝 Contributing

Contributions are welcome! Feel free to contribute by opening an issue or a Pull Request. When adding new specifications or improvements, please follow the existing patterns across the repository:

- **Package Naming**:
  - Finalized IETF RFCs should use their RFC identifier as the package name (e.g., `rfc6749`, `rfc7636`, `rfc8707`).
  - IETF drafts, OpenID specifications, or standards from other bodies (such as OASIS or W3C) can use a concise, descriptive domain name (e.g., `oidc`, `oauth`, `saml`).
- **Unopinionated Building Blocks**: Avoid heavy architectural opinionation. Focus on providing spec-faithful models, constants, ABNF/syntax validations, extensible interfaces, and helper utilities—anything that helps developers build compliant software and is not already covered by the Go Standard Library.
- **Zero External Dependencies**: Stick to the Go Standard Library for core specification packages, include spec section references in doc comments, and add unit tests for new functionality.

---

## 📄 License

This project is licensed under the [MIT License](./LICENSE).

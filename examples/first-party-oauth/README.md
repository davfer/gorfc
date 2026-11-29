# First-Party OAuth 2.0 + Extendable PKCE (`rfc7636`) + Resource Indicators (`rfc8707`)

This example demonstrates how to combine several modern OAuth 2.0 specifications from `gorfc` into a self-contained, zero-dependency Authorization Server and Resource Server:

- **OAuth 2.0 for First-Party Applications** (`draft-ietf-oauth-first-party-apps-04` via `oauth/grant.FirstPartyAppGrant`): Native, redirect-free multi-factor authentication over `/oauth2/challenge` using a 256-bit `auth_session` (Password → TOTP OTP → Authorization Code).
- **Extendable PKCE** (`rfc7636`): Disables `"plain"` and injects a custom `"S512"` (`SHA-512`) code challenge transform alongside standard `"S256"`.
- **Resource Indicators for OAuth 2.0** (`rfc8707`): Validates target resource URIs (`https://api.example.com/v1`, `https://payments.example.com/v1`), rejects unknown or fragment-containing URIs with `invalid_target`, and supports resource downscoping at `/oauth2/token`.
- **Authentication Method Reference (AMR) Values** (`rfc8176`): Emits `["pwd", "otp", "mfa"]` into the issued JWT `amr` claim (`rfc7519`).
- **JWKS Endpoint** (`jwks` + `rfc7517`): Serves public keys at `/.well-known/jwks.json`.

---

## Running the Example

From inside `examples/first-party-oauth`:

```bash
go run main.go
```

Or run the automated end-to-end test suite:

```bash
go test -v ./...
```

---

## Testing the Multi-Step Flow with `curl`

### 1. Step 1 — Submit Password, PKCE Challenge, and Target Resource (`rfc8707`)

```bash
curl -s -X POST http://localhost:8081/oauth2/challenge \
  -d "client_id=native-mobile-app" \
  -d "response_type=code" \
  -d "scope=read write" \
  -d "username=alice" \
  -d "password=wonderland" \
  -d "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" \
  -d "code_challenge_method=S256" \
  -d "resource=https://api.example.com/v1 https://payments.example.com/v1" | jq .
```

Response (`401 Unauthorized` with `insufficient_authorization` and `auth_session`):

```json
{
  "error": "insufficient_authorization",
  "error_description": "second factor otp is required",
  "auth_session": "<AUTH_SESSION_FROM_STEP_1>",
  "required_factor": "otp"
}
```

### 2. Step 2 — Submit `auth_session` and OTP Code (`123456`)

```bash
curl -s -X POST http://localhost:8081/oauth2/challenge \
  -d "response_type=code" \
  -d "auth_session=<AUTH_SESSION_FROM_STEP_1>" \
  -d "otp=123456" | jq .
```

Response (`200 OK` with `authorization_code`):

```json
{
  "authorization_code": "<AUTHORIZATION_CODE>",
  "auth_session": "<AUTH_SESSION_FROM_STEP_1>"
}
```

### 3. Step 3 — Exchange Code at `/oauth2/token` with PKCE `code_verifier` & Downscoped `resource`

```bash
curl -s -X POST http://localhost:8081/oauth2/token \
  -d "grant_type=authorization_code" \
  -d "client_id=native-mobile-app" \
  -d "code=<AUTHORIZATION_CODE>" \
  -d "code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" \
  -d "resource=https://payments.example.com/v1" | jq .
```

### 4. Step 4 — Access the Protected Resource Endpoint

```bash
curl -s -H "Authorization: Bearer <ACCESS_TOKEN>" \
  http://localhost:8081/api/v1/resource | jq .
```

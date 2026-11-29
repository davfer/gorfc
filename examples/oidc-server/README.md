# MongoDB-backed OIDC Provider Example (`examples/oidc-server`)

This example demonstrates how to build and run a production-ready OpenID Connect 1.0 Authorization Server / Identity Provider using `gorfc` backed by a **MongoDB** database for client registration, identity sessions, and token persistence, complete with an interactive HTML Login & Consent UI.

---

## Architecture Overview

- **`gorfc` Framework**: Pure Go implementation of OpenID Connect Core 1.0 & Discovery 1.0.
- **MongoDB Persistence**:
  - `clients`: Stores registered OAuth 2.0 / OIDC clients (`ClientStore`).
  - `identities`: Stores user & workload identities (`IdentityProvider` & `UserInfoProvider`).
  - `tokens`: Stores active access tokens and authorization grants (`TokenValidator`).
- **Cryptographic Keys**: RSA 2048-bit signing keys exposed via the `/jwks` endpoint (`application/jwk-set+json`).
- **Interactive UI**: HTML Login & Consent interface for human authentication.

---

## Quickstart Guide

### 1. Start MongoDB (Optional)

If you have Docker, start MongoDB:

```bash
docker run -d --name oidc-mongo -p 27017:27017 mongo:latest
```

*Note: The example includes automatic fallback for `demo-client` so you can test authorization immediately even before MongoDB starts!*

### 2. Run the OIDC Provider

From inside the `examples/oidc-server` directory:

```bash
go run main.go
```

By default, the server listens on `http://localhost:8080`.

---

## Interactive Browser Authorization Flow

1. Open the Authorization URL in your browser:
   ```
   http://localhost:8080/authorize?client_id=demo-client&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile%20email&state=xyz123
   ```

2. Because no session exists, the server triggers the **HTML Login & Consent UI**.
3. Click **Approve & Sign In**.
4. The server sets a session cookie (`gorfc_session=user-1001`) and redirects to:
   ```
   http://localhost:8080/callback?code=oidc_auth_code_sample&state=xyz123
   ```

---

## Endpoints Served

- **Discovery Endpoint**: `GET /.well-known/openid-configuration`
- **Authorization Endpoint**: `GET /authorize?client_id=demo-client&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile`
- **Token Endpoint**: `POST /token`
- **UserInfo Endpoint**: `GET /userinfo` (requires `Authorization: Bearer <access_token>`)
- **JWKS Endpoint**: `GET /jwks`
- **Interactive Login UI**: `GET /login`

---

## Testing with Curl

### 1. Test Discovery Metadata
```bash
curl -s http://localhost:8080/.well-known/openid-configuration | jq .
```

### 2. Test JWKS Endpoint
```bash
curl -s http://localhost:8080/jwks | jq .
```

### 3. Test UserInfo Endpoint with Access Token
```bash
curl -s -H "Authorization: Bearer demo_access_token_123" http://localhost:8080/userinfo | jq .
```
Output:
```json
{
  "sub": "user-1001",
  "name": "Alice Smith",
  "given_name": "Alice",
  "family_name": "Smith",
  "preferred_username": "alice",
  "email": "alice@example.com",
  "email_verified": true
}
```

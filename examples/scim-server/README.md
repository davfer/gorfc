# SCIM 2.0 Server Example (`gorfc`)

A complete, zero-dependency SCIM 2.0 Service Provider demonstrating how to build a spec-compliant identity & device provisioning server with `gorfc`:

- **Step 1 — Minimal SCIM 2.0 Core (`MODE=minimal`)**:
  - Discovery endpoints (`/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`) via [`scim.Builder`](../../scim/server.go) & [`scim.Server`](../../scim/server.go)
  - Core `/Users` & `/Groups` endpoints backed by thread-safe in-memory [`scim.ResourceStore[T]`](../../scim/handler.go) implementations
- **Step 2 — Extended SCIM 2.0 (`MODE=full`, default)**:
  - **Schema Extensions**: Standard `EnterpriseUser` (RFC 7643 §4.3) + custom `AcmeUserExtension` (`badgeId` immutable, `clearanceLevel`, `tags`) discovered via `/Schemas`
  - **IoT Device Provisioning**: RFC 9944 `/Devices` endpoint with BLE extension and write-only secret sanitization (`irk`, `bootstrapKey`, `fdoVoucher` never returned)
  - **Atomic SCIM PATCH (`scim/patch`)**: Struct-tag schema validation, email normalization via `patch.WithPathModifier`, write-only `password` hashing via `patch.WithPathHandler`, and ETag/uniqueness enforcement via `patch.WithAfterApply`
  - **Filtering & RFC 9865 Cursor Pagination**: `GET /Users?filter=...`, `POST /Users/.search`, and opaque `cursor` / `nextCursor` / `previousCursor` pagination
  - **Optional Bearer Auth**: Set `SCIM_TOKEN` to require OAuth 2.0 Bearer auth on resource endpoints while keeping discovery public per RFC 7644 §4

## Running the Server

```bash
# Extended mode (default) on http://localhost:8082/scim/v2
go run .

# Minimal core-only mode (Users + Groups + Core Discovery)
MODE=minimal go run .

# Extended mode with Bearer authentication enabled
SCIM_TOKEN=my-secret-token go run .
```

## Example Requests

### 1. Discovery Endpoints (RFC 7644 §4)

```bash
curl -s http://localhost:8082/scim/v2/ServiceProviderConfig | jq .
curl -s http://localhost:8082/scim/v2/ResourceTypes | jq .
curl -s http://localhost:8082/scim/v2/Schemas | jq .
curl -s http://localhost:8082/scim/v2/Schemas/urn:example:params:scim:schemas:extension:acme:2.0:User | jq .
```

### 2. Create a User with Extensions

```bash
curl -s -X POST http://localhost:8082/scim/v2/Users \
  -H 'Content-Type: application/scim+json' \
  -d '{
    "schemas": [
      "urn:ietf:params:scim:schemas:core:2.0:User",
      "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
      "urn:example:params:scim:schemas:extension:acme:2.0:User"
    ],
    "userName": "alice@acme.example",
    "displayName": "Alice Smith",
    "password": "InitialPassword123!",
    "emails": [{"value": "ALICE@ACME.EXAMPLE", "type": "work", "primary": true}],
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
      "department": "Engineering"
    },
    "urn:example:params:scim:schemas:extension:acme:2.0:User": {
      "badgeId": "BADGE-9001",
      "clearanceLevel": "internal",
      "tags": ["platform", "oncall"]
    }
  }' | jq .
```

### 3. Atomic SCIM PATCH (Modifiers + Extension Arrays + Password Handler)

```bash
USER_ID="<id-from-create>"
curl -s -X PATCH "http://localhost:8082/scim/v2/Users/${USER_ID}" \
  -H 'Content-Type: application/scim+json' \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [
      {"op": "replace", "path": "emails[type eq \"work\"].value", "value": "Alice.New@Acme.Example"},
      {"op": "replace", "path": "password", "value": "RotatedPassword456!"},
      {"op": "replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "Security"},
      {"op": "add", "path": "urn:example:params:scim:schemas:extension:acme:2.0:User:tags", "value": ["scim-admin"]},
      {"op": "remove", "path": "urn:example:params:scim:schemas:extension:acme:2.0:User:tags[value eq \"oncall\"]"}
    ]
  }' | jq .
```

### 4. Filtering & RFC 9865 Cursor Pagination

```bash
# Filter via GET
curl -sG http://localhost:8082/scim/v2/Users \
  --data-urlencode 'filter=emails[type eq "work" and value eq "bjensen@example.com"]' | jq .

# Cursor-based pagination (RFC 9865)
curl -s 'http://localhost:8082/scim/v2/Users?cursor=&count=1' | jq .
```

### 5. Provision a BLE IoT Device (RFC 9944)

```bash
curl -s -X POST http://localhost:8082/scim/v2/Devices \
  -H 'Content-Type: application/scim+json' \
  -d '{
    "schemas": [
      "urn:ietf:params:scim:schemas:core:2.0:Device",
      "urn:ietf:params:scim:schemas:extension:ble:2.0:Device"
    ],
    "displayName": "Warehouse BLE Beacon",
    "active": true,
    "urn:ietf:params:scim:schemas:extension:ble:2.0:Device": {
      "deviceMacAddress": "11:22:33:44:55:66",
      "irk": "never-returned-secret",
      "versionSupport": ["5.2"],
      "pairingMethods": ["urn:ietf:params:scim:schemas:extension:pairingJustWorks:2.0:Device"]
    }
  }' | jq .
```

## Running Tests

```bash
go test -v -race ./...
```

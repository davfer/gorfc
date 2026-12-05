package revoke

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/davfer/gorfc/oauth/client"
	oauthToken "github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7009"
)

// TokenRevoker invalidates an access or refresh token.
// Per RFC 7009 Section 2.2, unknown or already-revoked tokens MUST return nil (idempotent).
// Returning a non-nil error (other than rfc6749.ProtocolError) signals a backend persistence
// failure and results in HTTP 503 Service Unavailable per RFC 7009 Section 2.2.1.
// Reference: RFC 7009, Section 2.2 & Section 2.2.1
type TokenRevoker interface {
	RevokeToken(ctx context.Context, req rfc7009.RevocationRequest, c client.Client) error
}

// TokenRevokerFunc is a function adapter implementing TokenRevoker.
type TokenRevokerFunc func(ctx context.Context, req rfc7009.RevocationRequest, c client.Client) error

// RevokeToken invokes the underlying function.
func (f TokenRevokerFunc) RevokeToken(ctx context.Context, req rfc7009.RevocationRequest, c client.Client) error {
	return f(ctx, req, c)
}

// RevocationHandler handles OAuth 2.0 Token Revocation HTTP requests.
// Reference: RFC 7009, Section 2
type RevocationHandler struct {
	revoker    TokenRevoker
	clientAuth oauthToken.ClientAuthenticator
}

// NewRevocationHandler constructs a new RFC 7009 RevocationHandler.
// clientAuth may be nil for deployments that allow public/unauthenticated revocation calls.
func NewRevocationHandler(revoker TokenRevoker, clientAuth oauthToken.ClientAuthenticator) *RevocationHandler {
	return &RevocationHandler{
		revoker:    revoker,
		clientAuth: clientAuth,
	}
}

// ServeHTTP implements http.Handler for the RFC 7009 Token Revocation Endpoint.
// Reference: RFC 7009, Sections 2.1, 2.2, and 2.2.1
func (h *RevocationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set(rfc6749.HeaderCacheControl, rfc6749.CacheControlNoStore)
	w.Header().Set(rfc6749.HeaderPragma, rfc6749.PragmaNoCache)

	var c client.Client
	if h.clientAuth != nil {
		var err error
		c, err = h.clientAuth.AuthenticateClient(r.Context(), r)
		if err != nil || c == nil {
			if hasBasicAuthScheme(r.Header.Get(rfc6749.HeaderAuthorization)) {
				w.Header().Set(rfc6749.HeaderWWWAuthenticate, `Basic realm="oauth"`)
			}
			writeErrorJSON(w, http.StatusUnauthorized, rfc6749.ErrorResponse{
				Error:            rfc6749.ErrInvalidClient,
				ErrorDescription: "client authentication failed",
			})
			return
		}
	}

	req, err := rfc7009.ParseRevocationRequest(r)
	if err != nil {
		var protoErr rfc6749.ProtocolError
		if errors.As(err, &protoErr) {
			writeErrorJSON(w, http.StatusBadRequest, protoErr.Response)
			return
		}
		writeErrorJSON(w, http.StatusBadRequest, rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "invalid revocation request",
		})
		return
	}

	if h.revoker == nil {
		writeErrorJSON(w, http.StatusServiceUnavailable, rfc6749.ErrorResponse{
			Error:            rfc6749.ErrTemporarilyUnavailable,
			ErrorDescription: "token revocation service unavailable",
		})
		return
	}

	if err := h.revoker.RevokeToken(r.Context(), req, c); err != nil {
		var protoErr rfc6749.ProtocolError
		if errors.As(err, &protoErr) {
			writeErrorJSON(w, http.StatusBadRequest, protoErr.Response)
			return
		}
		// Per RFC 7009 Section 2.2.1, temporary backend/persistence failures return 503.
		writeErrorJSON(w, http.StatusServiceUnavailable, rfc6749.ErrorResponse{
			Error:            rfc6749.ErrTemporarilyUnavailable,
			ErrorDescription: "unable to process token revocation",
		})
		return
	}

	// Per RFC 7009 Section 2.2, respond with HTTP 200 OK.
	w.WriteHeader(http.StatusOK)
}

// hasBasicAuthScheme checks whether an Authorization header uses the HTTP Basic
// authentication scheme case-insensitively per RFC 9110 Section 11.1.
func hasBasicAuthScheme(authHeader string) bool {
	authHeader = strings.TrimSpace(authHeader)
	if len(authHeader) < 5 || !strings.EqualFold(authHeader[:5], "Basic") {
		return false
	}
	return len(authHeader) == 5 || authHeader[5] == ' ' || authHeader[5] == '\t'
}

func writeErrorJSON(w http.ResponseWriter, status int, errResp rfc6749.ErrorResponse) {
	w.Header().Set(rfc6749.HeaderContentType, rfc6749.ContentTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errResp)
}

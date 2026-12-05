package revoke

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7009"
)

type stubClientAuth struct {
	c   client.Client
	err error
}

func (s stubClientAuth) AuthenticateClient(context.Context, *http.Request) (client.Client, error) {
	return s.c, s.err
}

func TestRevocationHandler(t *testing.T) {
	newPost := func(vals url.Values) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)
		return req
	}

	t.Run("Rejects non-POST", func(t *testing.T) {
		h := NewRevocationHandler(nil, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/revoke", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
	})

	t.Run("Rejects unauthenticated client with 401", func(t *testing.T) {
		for _, authHeader := range []string{"Basic dXNlcjpwYXNz", "basic dXNlcjpwYXNz", "BASIC dXNlcjpwYXNz"} {
			h := NewRevocationHandler(nil, stubClientAuth{err: errors.New("internal db timeout")})
			w := httptest.NewRecorder()
			req := newPost(url.Values{rfc7009.ParamToken: {"abc"}})
			req.Header.Set(rfc6749.HeaderAuthorization, authHeader)
			h.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 for %q, got %d", authHeader, w.Code)
			}
			if w.Header().Get(rfc6749.HeaderWWWAuthenticate) == "" {
				t.Fatalf("expected WWW-Authenticate header for %q", authHeader)
			}
			if strings.Contains(w.Body.String(), "internal db timeout") {
				t.Fatalf("raw internal error should not be leaked in error_description: %s", w.Body.String())
			}
		}
	})

	t.Run("Rejects nil client from authenticator with 401", func(t *testing.T) {
		h := NewRevocationHandler(nil, stubClientAuth{c: nil, err: nil})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newPost(url.Values{rfc7009.ParamToken: {"abc"}}))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when authenticator returns nil client, got %d", w.Code)
		}
	})

	t.Run("Returns 503 when revoker is nil", func(t *testing.T) {
		h := NewRevocationHandler(nil, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newPost(url.Values{rfc7009.ParamToken: {"abc"}}))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when revoker is nil, got %d", w.Code)
		}
	})

	t.Run("Rejects missing token with 400", func(t *testing.T) {
		h := NewRevocationHandler(nil, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newPost(url.Values{}))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
	})

	t.Run("Successful idempotent revocation returns 200 and no-store", func(t *testing.T) {
		var seenReq rfc7009.RevocationRequest
		var seenClient string
		h := NewRevocationHandler(
			TokenRevokerFunc(func(_ context.Context, req rfc7009.RevocationRequest, c client.Client) error {
				seenReq = req
				if c != nil {
					seenClient = c.ClientID()
				}
				return nil
			}),
			stubClientAuth{c: &client.DefaultClient{ID: "web-app"}},
		)

		w := httptest.NewRecorder()
		h.ServeHTTP(w, newPost(url.Values{
			rfc7009.ParamToken:         {"refresh-xyz"},
			rfc7009.ParamTokenTypeHint: {rfc7009.TokenTypeHintRefreshToken},
		}))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if w.Header().Get(rfc6749.HeaderCacheControl) != rfc6749.CacheControlNoStore {
			t.Fatalf("expected Cache-Control: no-store, got %q", w.Header().Get(rfc6749.HeaderCacheControl))
		}
		if seenReq.Token != "refresh-xyz" || seenClient != "web-app" {
			t.Fatalf("unexpected revoker args: req=%+v client=%q", seenReq, seenClient)
		}
	})

	t.Run("Backend persistence error returns 503", func(t *testing.T) {
		h := NewRevocationHandler(
			TokenRevokerFunc(func(context.Context, rfc7009.RevocationRequest, client.Client) error {
				return errors.New("storage timeout")
			}),
			nil,
		)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newPost(url.Values{rfc7009.ParamToken: {"refresh-xyz"}}))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", w.Code)
		}
		var errResp rfc6749.ErrorResponse
		if err := json.NewDecoder(w.Body).Decode(&errResp); err != nil {
			t.Fatalf("decode error response: %v", err)
		}
		if errResp.Error != rfc6749.ErrTemporarilyUnavailable {
			t.Fatalf("expected temporarily_unavailable, got %q", errResp.Error)
		}
	})
}

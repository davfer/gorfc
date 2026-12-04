package rfc7009

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/davfer/gorfc/rfc6749"
)

func TestParseRevocationRequest(t *testing.T) {
	t.Run("Valid request with token and hint", func(t *testing.T) {
		form := url.Values{
			ParamToken:         {"tok-123"},
			ParamTokenTypeHint: {TokenTypeHintRefreshToken},
		}
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)

		parsed, err := ParseRevocationRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.Token != "tok-123" || parsed.TokenTypeHint != TokenTypeHintRefreshToken {
			t.Fatalf("unexpected parsed request: %+v", parsed)
		}
	})

	t.Run("Missing token returns invalid_request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(""))
		req.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)

		_, err := ParseRevocationRequest(req)
		var protoErr rfc6749.ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != rfc6749.ErrInvalidRequest {
			t.Fatalf("expected invalid_request ProtocolError, got %v", err)
		}
	})

	t.Run("Rejects non-form Content-Type", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(`{"token":"tok-123"}`))
		req.Header.Set("Content-Type", "application/json")

		_, err := ParseRevocationRequest(req)
		var protoErr rfc6749.ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != rfc6749.ErrInvalidRequest {
			t.Fatalf("expected invalid_request ProtocolError, got %v", err)
		}
	})

	t.Run("Rejects token supplied only in URL query string", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/revoke?token=leaked-in-url", strings.NewReader(""))
		req.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)

		_, err := ParseRevocationRequest(req)
		var protoErr rfc6749.ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != rfc6749.ErrInvalidRequest {
			t.Fatalf("expected invalid_request ProtocolError for query-only token, got %v", err)
		}
	})
}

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

	t.Run("Accepts case-insensitive Content-Type with charset parameter", func(t *testing.T) {
		form := url.Values{ParamToken: {"tok-456"}}
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "Application/X-Www-Form-Urlencoded; charset=UTF-8")

		parsed, err := ParseRevocationRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if parsed.Token != "tok-456" {
			t.Fatalf("unexpected token: %q", parsed.Token)
		}
	})

	t.Run("Rejects duplicate token or token_type_hint parameters", func(t *testing.T) {
		for _, body := range []string{
			"token=tok-1&token=tok-2",
			"token=tok-1&token_type_hint=access_token&token_type_hint=refresh_token",
		} {
			req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(body))
			req.Header.Set("Content-Type", rfc6749.ContentTypeFormUrlEncoded)

			_, err := ParseRevocationRequest(req)
			var protoErr rfc6749.ProtocolError
			if !errors.As(err, &protoErr) || protoErr.Response.Error != rfc6749.ErrInvalidRequest {
				t.Fatalf("expected invalid_request for body %q, got %v", body, err)
			}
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

package rfc6749

import (
	"errors"
	"testing"
)

func TestValidateScopeSubset(t *testing.T) {
	t.Run("Empty request defaults to granted scope", func(t *testing.T) {
		got, err := ValidateScopeSubset("", "openid profile email", []string{"openid", "profile", "email"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "openid profile email" {
			t.Fatalf("expected 'openid profile email', got %q", got)
		}
	})

	t.Run("Narrowing subset succeeds and deduplicates", func(t *testing.T) {
		got, err := ValidateScopeSubset("openid profile openid", "openid profile email", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "openid profile" {
			t.Fatalf("expected 'openid profile', got %q", got)
		}
	})

	t.Run("Expanding beyond granted scope returns invalid_scope", func(t *testing.T) {
		_, err := ValidateScopeSubset("openid admin", "openid profile", nil)
		var protoErr ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != ErrInvalidScope {
			t.Fatalf("expected invalid_scope ProtocolError, got %v", err)
		}
	})

	t.Run("Requesting scope when granted scope is empty returns invalid_scope", func(t *testing.T) {
		_, err := ValidateScopeSubset("openid", "", nil)
		var protoErr ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != ErrInvalidScope {
			t.Fatalf("expected invalid_scope ProtocolError, got %v", err)
		}
	})

	t.Run("Disallowed client scope returns invalid_scope", func(t *testing.T) {
		_, err := ValidateScopeSubset("openid email", "openid email", []string{"openid"})
		var protoErr ProtocolError
		if !errors.As(err, &protoErr) || protoErr.Response.Error != ErrInvalidScope {
			t.Fatalf("expected invalid_scope ProtocolError, got %v", err)
		}
	})

	t.Run("Malformed scope returns invalid_scope", func(t *testing.T) {
		for _, bad := range []string{`openid "bad"`, " openid", "openid ", "\topenid", "   ", "openid  profile"} {
			_, err := ValidateScopeSubset(bad, "openid profile", nil)
			var protoErr ProtocolError
			if !errors.As(err, &protoErr) || protoErr.Response.Error != ErrInvalidScope {
				t.Fatalf("expected invalid_scope ProtocolError for %q, got %v", bad, err)
			}
		}
	})
}

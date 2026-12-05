package client

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type minimalClient struct {
	id string
}

func (m minimalClient) ClientID() string { return m.id }

func TestStrictRedirectURIValidator(t *testing.T) {
	v := NewStrictRedirectURIValidator()

	registered := &DefaultClient{
		ID:                  "app-1",
		AllowedRedirectURIs: []string{"https://app.example.com/cb", "http://127.0.0.1:8080/cb"},
	}

	// Exact match succeeds
	assert.True(t, v.ValidateRedirectURI(registered, "https://app.example.com/cb"))
	assert.True(t, v.ValidateRedirectURI(registered, "http://127.0.0.1:8080/cb"))

	// Mismatches and prefix/query/fragment variations fail
	assert.False(t, v.ValidateRedirectURI(registered, "https://app.example.com/cb?extra=1"))
	assert.False(t, v.ValidateRedirectURI(registered, "https://evil.example.com/cb"))
	assert.False(t, v.ValidateRedirectURI(registered, ""))

	// Fails closed when client is nil, has empty allowlist, or doesn't implement RedirectURIClient
	assert.False(t, v.ValidateRedirectURI(nil, "https://app.example.com/cb"))
	assert.False(t, v.ValidateRedirectURI(&DefaultClient{ID: "no-uris"}, "https://app.example.com/cb"))
	assert.False(t, v.ValidateRedirectURI(minimalClient{id: "minimal"}, "https://app.example.com/cb"))

	// Package-level ValidateRedirectURI uses StrictRedirectURIValidator by default
	assert.True(t, ValidateRedirectURI(registered, "https://app.example.com/cb"))
	assert.False(t, ValidateRedirectURI(&DefaultClient{ID: "no-uris"}, "https://app.example.com/cb"))
	assert.False(t, ValidateRedirectURI(minimalClient{id: "minimal"}, "https://app.example.com/cb"))
}

func TestAllOpenRedirectURIValidator(t *testing.T) {
	v := NewAllOpenRedirectURIValidator()

	assert.True(t, v.ValidateRedirectURI(&DefaultClient{ID: "no-uris"}, "https://anything.example.com/cb"))
	assert.True(t, v.ValidateRedirectURI(minimalClient{id: "minimal"}, "https://anything.example.com/cb"))
	assert.True(t, v.ValidateRedirectURI(nil, ""))
}

func TestRegexRedirectURIValidator_PerClientPatterns(t *testing.T) {
	v := NewRegexRedirectURIValidator()

	c := &DefaultClient{
		ID: "multi-tenant-app",
		AllowedRedirectURIs: []string{
			`https://[a-z0-9-]+\.example\.com/oauth/callback`,
			`[invalid-regex`,
		},
	}

	assert.True(t, v.ValidateRedirectURI(c, "https://tenant1.example.com/oauth/callback"))
	assert.True(t, v.ValidateRedirectURI(c, "https://my-org.example.com/oauth/callback"))

	// Must anchor full string (no partial-match or newline-injection bypass)
	assert.False(t, v.ValidateRedirectURI(c, "https://evil.com/?next=https://tenant1.example.com/oauth/callback"))
	assert.False(t, v.ValidateRedirectURI(c, "https://tenant1.example.com/oauth/callback.evil.com"))
	assert.False(t, v.ValidateRedirectURI(c, "https://tenant1.example.com/oauth/callback\nhttps://evil.com"))
	assert.False(t, v.ValidateRedirectURI(c, "http://tenant1.example.com/oauth/callback"))
	assert.False(t, v.ValidateRedirectURI(c, ""))

	// Fails closed on nil client, empty allowlist, or non-RedirectURIClient
	assert.False(t, v.ValidateRedirectURI(nil, "https://tenant1.example.com/oauth/callback"))
	assert.False(t, v.ValidateRedirectURI(&DefaultClient{ID: "empty"}, "https://tenant1.example.com/oauth/callback"))
	assert.False(t, v.ValidateRedirectURI(minimalClient{id: "minimal"}, "https://tenant1.example.com/oauth/callback"))

	// Safe under concurrent calls (exercises regex cache)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.True(t, v.ValidateRedirectURI(c, "https://tenant-race.example.com/oauth/callback"))
		}()
	}
	wg.Wait()
}

func TestRegexRedirectURIValidator_ExplicitPatterns(t *testing.T) {
	_, err := NewRegexRedirectURIValidatorWithPatterns()
	require.Error(t, err)

	_, err = NewRegexRedirectURIValidatorWithPatterns(`[invalid`)
	require.Error(t, err)

	_, err = NewRegexRedirectURIValidatorWithPatterns("")
	require.Error(t, err)

	v, err := NewRegexRedirectURIValidatorWithPatterns(
		`https://[a-z]+\.trusted\.dev/cb`,
		`http://localhost:[0-9]+/callback`,
	)
	require.NoError(t, err)

	c := minimalClient{id: "any-client"}
	assert.True(t, v.ValidateRedirectURI(c, "https://app.trusted.dev/cb"))
	assert.True(t, v.ValidateRedirectURI(c, "http://localhost:3000/callback"))
	assert.False(t, v.ValidateRedirectURI(c, "https://app.trusted.dev/cb/extra"))
	assert.False(t, v.ValidateRedirectURI(c, "https://evil.dev/cb"))
	assert.False(t, v.ValidateRedirectURI(nil, "https://app.trusted.dev/cb"))
}

func TestRedirectURIValidatorFunc(t *testing.T) {
	custom := RedirectURIValidatorFunc(func(c Client, uri string) bool {
		return c != nil && c.ClientID() == "special" && uri == "myapp://callback"
	})

	assert.True(t, custom.ValidateRedirectURI(minimalClient{id: "special"}, "myapp://callback"))
	assert.False(t, custom.ValidateRedirectURI(minimalClient{id: "other"}, "myapp://callback"))
}

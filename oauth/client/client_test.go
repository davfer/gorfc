package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClientInterfacesAndDefaultClient(t *testing.T) {
	c := &DefaultClient{
		ID:                  "client1",
		AllowedRedirectURIs: []string{"https://example.com/cb"},
		AllowedGrantTypes:   []string{"authorization_code"},
		AllowedScopes:       []string{"openid", "profile", "email"},
		RequirePKCE:         true,
	}

	assert.Equal(t, "client1", c.ClientID())
	assert.True(t, ValidateGrantType(c, "authorization_code"))
	assert.False(t, ValidateGrantType(c, "password"))
	assert.True(t, ValidateRedirectURI(c, "https://example.com/cb"))
	assert.False(t, ValidateRedirectURI(c, "https://evil.com/cb"))
	assert.True(t, RequiresPKCE(c))
	assert.Equal(t, []string{"openid", "profile", "email"}, AllowedScopes(c))
	assert.True(t, ValidateScopes(c, "openid profile"))
	assert.True(t, ValidateScopes(c, ""))
	assert.False(t, ValidateScopes(c, "openid admin"))

	// Client without scope restrictions permits any scope
	unrestricted := &DefaultClient{ID: "open-client"}
	assert.Empty(t, AllowedScopes(unrestricted))
	assert.True(t, ValidateScopes(unrestricted, "anything goes"))
}

func TestClientContext(t *testing.T) {
	ctx := context.Background()
	c := &DefaultClient{ID: "client123"}

	_, ok := FromContext(ctx)
	assert.False(t, ok)

	ctxWithClient := WithContext(ctx, c)
	retrieved, ok := FromContext(ctxWithClient)
	assert.True(t, ok)
	assert.Equal(t, c, retrieved)
}

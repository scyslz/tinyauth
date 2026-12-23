package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEffectiveAppURLs(t *testing.T) {
	t.Run("legacy single app url", func(t *testing.T) {
		got := EffectiveAppURLs("https://auth.example.com", nil)
		assert.Equal(t, []string{"https://auth.example.com"}, got)
	})

	t.Run("app urls override legacy app url", func(t *testing.T) {
		got := EffectiveAppURLs("https://legacy.example.com", []string{
			"https://auth.example.com",
			"https://auth.example.net",
		})
		assert.Equal(t, []string{"https://auth.example.com", "https://auth.example.net"}, got)
	})
}

func TestAppURLResolverResolveFromRequest(t *testing.T) {
	resolver, err := NewAppURLResolver([]string{
		"https://auth.example.com",
		"https://auth.example.net",
	}, false)
	require.NoError(t, err)

	got, err := resolver.ResolveFromRequest("auth.example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://auth.example.com", got.Issuer)

	got, err = resolver.ResolveFromRequest("AUTH.EXAMPLE.NET.")
	require.NoError(t, err)
	assert.Equal(t, "https://auth.example.net", got.Issuer)

	for _, host := range []string{"evil.example.org", "auth.example.com.evil.com", "", "auth.example.com:8443"} {
		_, err := resolver.ResolveFromRequest(host)
		assert.Error(t, err, "host %q must be rejected", host)
	}
}

func TestAppURLResolverPerHostCookieIsolation(t *testing.T) {
	resolver, err := NewAppURLResolver([]string{
		"https://auth.example.com",
		"https://auth.example.net",
	}, false)
	require.NoError(t, err)

	com, err := resolver.ResolveFromRequest("auth.example.com")
	require.NoError(t, err)
	net, err := resolver.ResolveFromRequest("auth.example.net")
	require.NoError(t, err)

	assert.NotEqual(t, com.SessionCookieName, net.SessionCookieName)
	assert.NotEqual(t, com.OAuthFlowCookie, net.OAuthFlowCookie)
	assert.Equal(t, "auth.example.com", com.CookieDomain)
	assert.Equal(t, "auth.example.net", net.CookieDomain)
}

func TestAppURLResolverResolveByResourceHost(t *testing.T) {
	resolver, err := NewAppURLResolver([]string{
		"https://auth.example.com",
		"https://auth.example.net",
	}, true)
	require.NoError(t, err)

	// Protected resource under the second configured root domain resolves to
	// that domain's app URL (most specific cookie domain match).
	ctx, ok := resolver.ResolveByResourceHost("81.fast.example.net")
	require.True(t, ok)
	assert.Equal(t, "https://auth.example.net", ctx.AppURL)

	ctx, ok = resolver.ResolveByResourceHost("auth.example.com")
	require.True(t, ok)
	assert.Equal(t, "https://auth.example.com", ctx.AppURL)

	// Unconfigured domains are not matched.
	_, ok = resolver.ResolveByResourceHost("app.example.org")
	assert.False(t, ok)
	_, ok = resolver.ResolveByResourceHost("")
	assert.False(t, ok)
}

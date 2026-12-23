package middleware

import (
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/tinyauthapp/tinyauth/internal/model"
)

// ResolveAppURL returns the per-request AppURLContext derived from the
// configured allowlist. The request Host is matched against the allowlist;
// an unknown Host never selects an issuer and falls back to the resolver's
// default URL. Forwarded host headers are never used to determine the issuer.
// For forward-auth subrequests (e.g. nginx auth_request) that reach TinyAuth
// with an internal proxy host, the protected resource host from X-Original-URL
// is matched against the configured cookie domains.
func ResolveAppURL(c *gin.Context, resolver *model.AppURLResolver) model.AppURLContext {
	if c != nil && c.Request != nil && resolver != nil {
		if ctx, err := resolver.ResolveFromRequest(c.Request.Host); err == nil {
			return ctx
		}
		if original := c.GetHeader("X-Original-URL"); original != "" {
			if u, err := url.Parse(original); err == nil && u.Host != "" {
				if ctx, ok := resolver.ResolveByResourceHost(u.Host); ok {
					return ctx
				}
			}
		}
	}
	if resolver != nil {
		return resolver.Default()
	}
	return model.AppURLContext{}
}

// CookieNames returns the session and OAuth flow cookie names for ctx.
// In single-issuer deployments the legacy runtime names are preserved so
// existing browser sessions stay valid across upgrades.
func CookieNames(ctx model.AppURLContext, runtime *model.RuntimeConfig) (session, oauthFlow string) {
	if runtime != nil && runtime.AppURLResolver != nil && len(runtime.AppURLResolver.All()) == 1 &&
		ctx.AppURL == runtime.AppURL {
		return runtime.SessionCookieName, runtime.OAuthFlowCookieName
	}
	return ctx.SessionCookieName, ctx.OAuthFlowCookie
}

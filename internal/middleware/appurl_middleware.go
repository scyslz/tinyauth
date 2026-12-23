package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/tinyauthapp/tinyauth/internal/model"
)

const AppURLContextKey = "appURLContext"

// NewAppURLMiddleware rejects requests whose Host is not in the configured
// allowlist and attaches the resolved AppURLContext to the gin context.
// Forwarded host headers are never used to determine the issuer.
func NewAppURLMiddleware(resolver *model.AppURLResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, err := resolver.ResolveFromRequest(c.Request.Host)
		if err != nil {
			c.AbortWithStatus(http.StatusMisdirectedRequest)
			return
		}
		c.Set(AppURLContextKey, ctx)
		c.Next()
	}
}

// ResolveAppURL returns the per-request AppURLContext set by
// NewAppURLMiddleware, falling back to the resolver's default URL when the
// middleware is not installed (e.g. in unit tests or trusted internal calls).
func ResolveAppURL(c *gin.Context, resolver *model.AppURLResolver) model.AppURLContext {
	if c != nil && c.Request != nil && resolver != nil {
		if v, ok := c.Get(AppURLContextKey); ok {
			if ctx, ok := v.(model.AppURLContext); ok && ctx.AppURL != "" {
				return ctx
			}
		}
		if ctx, err := resolver.ResolveFromRequest(c.Request.Host); err == nil {
			return ctx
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

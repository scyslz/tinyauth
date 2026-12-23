package model

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/weppos/publicsuffix-go/publicsuffix"
	"golang.org/x/net/idna"
)

// EffectiveAppURLs resolves the configured base URLs with the documented
// precedence: a non-empty AppURLs wins over the legacy single AppURL.
func EffectiveAppURLs(appURL string, appURLs []string) []string {
	if len(appURLs) > 0 {
		return appURLs
	}
	return []string{appURL}
}

// CSRFCookieNameFor returns the CSRF cookie name for ctx. Single-issuer
// deployments keep the legacy runtime name so existing cookies stay valid.
func CSRFCookieNameFor(ctx AppURLContext, runtime *RuntimeConfig) string {
	if runtime != nil && runtime.AppURLResolver != nil && len(runtime.AppURLResolver.All()) == 1 &&
		ctx.AppURL == runtime.AppURL {
		return runtime.CSRFCookieName
	}
	if ctx.CSRFCookieName != "" {
		return ctx.CSRFCookieName
	}
	if runtime != nil {
		return runtime.CSRFCookieName
	}
	return ""
}

// AppURLContext describes the canonical URL and derived settings for a single
// configured host. It is produced exclusively by the AppURLResolver from an
// allowlist of configured URLs, never from untrusted request headers.
type AppURLContext struct {
	AppURL            string
	Issuer            string
	CookieDomain      string
	SessionCookieName string
	OAuthFlowCookie   string
	CSRFCookieName    string
	UUID              string
}

// AppURLResolver maps a verified request host to one of the configured base
// URLs. Unknown hosts are rejected; no header can introduce a new issuer.
type AppURLResolver struct {
	defaultURL string
	byHost     map[string]AppURLContext
	issuers    map[string]struct{}
}

// NewAppURLResolver builds a resolver from normalized, already-validated URLs.
// The first entry is the default (legacy) app URL.
func NewAppURLResolver(appURLs []string, subdomainsEnabled bool) (*AppURLResolver, error) {
	if len(appURLs) == 0 {
		return nil, fmt.Errorf("at least one app url is required")
	}

	r := &AppURLResolver{
		byHost:  make(map[string]AppURLContext, len(appURLs)),
		issuers: make(map[string]struct{}, len(appURLs)),
	}

	for i, appURL := range appURLs {
		normalized, err := safeParseAppURL(appURL)
		if err != nil {
			return nil, fmt.Errorf("invalid app url %q: %w", appURL, err)
		}
		u, err := url.Parse(normalized)
		if err != nil {
			return nil, fmt.Errorf("invalid app url %q: %w", appURL, err)
		}
		host := canonicalHost(u.Host)
		if _, exists := r.byHost[host]; exists {
			return nil, fmt.Errorf("duplicate app url host %q", host)
		}

		cookieDomain, err := getCookieDomain(normalized, subdomainsEnabled)
		if err != nil {
			return nil, fmt.Errorf("failed to get cookie domain for %q: %w", normalized, err)
		}

		// Cookie names and instance UUID are derived from the host so that
		// different root domains never share a cookie.
		cookieID := strings.Split(generateUUID(u.Hostname()), "-")[0]
		ctx := AppURLContext{
			AppURL:            normalized,
			Issuer:            normalized,
			CookieDomain:      cookieDomain,
			SessionCookieName: fmt.Sprintf("%s-%s", SessionCookieName, cookieID),
			OAuthFlowCookie:   fmt.Sprintf("%s-%s", OAuthFlowCookieName, cookieID),
			CSRFCookieName:    fmt.Sprintf("%s-%s", CSRFCookieName, cookieID),
			UUID:              generateUUID(u.Hostname()),
		}

		r.byHost[host] = ctx
		r.issuers[normalized] = struct{}{}
		if i == 0 {
			r.defaultURL = normalized
		}
	}

	return r, nil
}

// Default returns the legacy/default app URL context.
func (r *AppURLResolver) Default() AppURLContext {
	if r == nil {
		return AppURLContext{}
	}
	return r.byHost[canonicalFromURL(r.defaultURL)]
}

// All returns all configured URL contexts in deterministic order.
func (r *AppURLResolver) All() []AppURLContext {
	res := make([]AppURLContext, 0)
	if r == nil {
		return res
	}
	seen := make(map[string]struct{}, len(r.byHost))
	if def, ok := r.byHost[canonicalFromURL(r.defaultURL)]; ok {
		res = append(res, def)
		seen[def.AppURL] = struct{}{}
	}
	rest := make([]AppURLContext, 0, len(r.byHost))
	for _, ctx := range r.byHost {
		if _, ok := seen[ctx.AppURL]; !ok {
			rest = append(rest, ctx)
		}
	}
	slices.SortFunc(rest, func(a, b AppURLContext) int {
		return strings.Compare(a.AppURL, b.AppURL)
	})
	return append(res, rest...)
}

// ResolveByHost resolves the canonical host (host[:port]) against the allowlist.
func (r *AppURLResolver) ResolveByHost(host string) (AppURLContext, bool) {
	if r == nil {
		return AppURLContext{}, false
	}
	ctx, ok := r.byHost[canonicalHost(host)]
	return ctx, ok
}

// IsAllowedIssuer reports whether issuer is one of the configured URLs.
func (r *AppURLResolver) IsAllowedIssuer(issuer string) bool {
	if r == nil {
		return false
	}
	_, ok := r.issuers[issuer]
	return ok
}

// ResolveByResourceHost resolves a protected resource's host (for example the
// X-Original-URL host of a forward-auth subrequest) to the configured app URL
// that owns it. It matches a configured app URL host exactly, or otherwise the
// most specific cookie domain covering the host. Unknown hosts are not matched.
func (r *AppURLResolver) ResolveByResourceHost(host string) (AppURLContext, bool) {
	if r == nil {
		return AppURLContext{}, false
	}
	canonical := canonicalHost(host)
	if canonical == "" {
		return AppURLContext{}, false
	}
	if ctx, ok := r.byHost[canonical]; ok {
		return ctx, true
	}
	hostname := canonical
	if h, _, err := net.SplitHostPort(canonical); err == nil {
		hostname = h
	}

	var best AppURLContext
	bestLen := -1
	for _, ctx := range r.byHost {
		domain := strings.ToLower(strings.TrimSuffix(ctx.CookieDomain, "."))
		if domain == "" {
			continue
		}
		if hostname == domain || strings.HasSuffix(hostname, "."+domain) {
			if len(domain) > bestLen {
				best = ctx
				bestLen = len(domain)
			}
		}
	}
	if bestLen < 0 {
		return AppURLContext{}, false
	}
	return best, true
}

// ResolveFromRequest resolves a request host against the configured allowlist.
// Forwarded host headers are never read: only the Host value accepted by the
// HTTP server (and rewritten by a trusted proxy, if any) is considered.
func (r *AppURLResolver) ResolveFromRequest(host string) (AppURLContext, error) {
	if r == nil {
		return AppURLContext{}, fmt.Errorf("app url resolver is not configured")
	}
	canonical := canonicalHost(host)
	if canonical == "" {
		return AppURLContext{}, fmt.Errorf("invalid host: %s", host)
	}
	ctx, ok := r.byHost[canonical]
	if !ok {
		return AppURLContext{}, fmt.Errorf("unconfigured host: %s", host)
	}
	return ctx, nil
}

func canonicalHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if strings.ContainsAny(host, "/\\?#@") {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		return host
	}
	hostname, port, hasPort := strings.Cut(host, ":")
	converted, err := idna.Lookup.ToASCII(hostname)
	if err != nil {
		return ""
	}
	if hasPort {
		return strings.ToLower(converted) + ":" + port
	}
	return strings.ToLower(converted)
}

func canonicalFromURL(appURL string) string {
	u, err := url.Parse(appURL)
	if err != nil {
		return ""
	}
	return canonicalHost(u.Host)
}

func generateUUID(str string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(str)).String()
}

// safeParseAppURL mirrors utils.SafeParseAppURL without importing utils
// (utils depends on model, so model cannot depend on utils).
func safeParseAppURL(str string) (string, error) {
	if strings.TrimSpace(str) == "" {
		return "", fmt.Errorf("invalid url")
	}

	u, err := url.Parse(str)
	if err != nil {
		return "", fmt.Errorf("invalid url: %w", err)
	}

	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid url, must be in format https(s)://host")
	}

	hostname := strings.ToLower(u.Hostname())
	hostname = strings.TrimSuffix(hostname, ".")

	if netIP := net.ParseIP(hostname); netIP != nil {
		return "", fmt.Errorf("ip addresses not allowed")
	}

	i := idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.BidiRule(),
		idna.StrictDomainName(false),
		idna.CheckHyphens(true),
		idna.CheckJoiners(false),
	)

	hostname, err = i.ToASCII(hostname)
	if err != nil {
		return "", fmt.Errorf("failed to convert hostname to ascii: %w", err)
	}

	appURL := fmt.Sprintf("%s://%s", u.Scheme, hostname)
	if u.Port() != "" {
		appURL += ":" + u.Port()
	}
	return appURL, nil
}

// getCookieDomain mirrors utils.GetCookieDomain without importing utils.
func getCookieDomain(appURL string, subdomainsEnabled bool) (string, error) {
	u, err := url.Parse(appURL)
	if err != nil {
		return "", fmt.Errorf("invalid app url: %w", err)
	}

	hostname := strings.ToLower(u.Hostname())
	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("invalid app url, must be in format subdomain.domain.tld or domain.tld")
	}

	if !subdomainsEnabled || len(parts) == 2 {
		if _, err := publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, hostname, nil); err != nil {
			return "", fmt.Errorf("domain in public suffix list, cannot set cookies: %w", err)
		}
		return hostname, nil
	}

	domain := strings.Join(parts[1:], ".")
	if _, err := publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, domain, nil); err != nil {
		return "", fmt.Errorf("domain in public suffix list, cannot set cookies: %w", err)
	}
	return domain, nil
}

package controller

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/paerser/cli"
	"github.com/tinyauthapp/paerser/env"
	"github.com/tinyauthapp/tinyauth/internal/middleware"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/repository"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/test"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

const (
	issuerA = "https://auth.example.com"
	issuerB = "https://auth.example.net"
	issuerC = "https://auth.example.org"
)

type multiDomainHarness struct {
	router   *gin.Engine
	cfg      *model.Config
	runtime  *model.RuntimeConfig
	oidc     *service.OIDCService
	resolver *model.AppURLResolver
	log      *logger.Logger
}

func newMultiDomainHarness(t *testing.T, appURLs []string) *multiDomainHarness {
	t.Helper()
	gin.SetMode(gin.TestMode)

	cfg, runtime := test.CreateTestConfigs(t)
	cfg.AppURLs = appURLs
	cfg.Auth.SecureCookie = true

	resolver, err := model.NewAppURLResolver(appURLs, true)
	require.NoError(t, err)
	runtime.AppURLResolver = resolver
	runtime.AppURLs = appURLs
	runtime.AppURL = resolver.Default().AppURL
	runtime.CookieDomain = resolver.Default().CookieDomain
	runtime.UUID = resolver.Default().UUID
	runtime.SessionCookieName = resolver.Default().SessionCookieName
	runtime.OAuthFlowCookieName = resolver.Default().OAuthFlowCookie
	runtime.CSRFCookieName = resolver.Default().CSRFCookieName

	log := logger.NewLogger().WithTestConfig()
	log.Init()

	dg := ding.New(t.Context())
	tdb, err := test.NewTestDatabase()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tdb.Close() })

	storeFactory := service.NewStoreFactory(service.StoreFactoryInput{
		DatabaseType: model.DatabaseTypeSQLite,
		Database:     tdb.DB(),
	})
	store, err := storeFactory.ProvideStore()
	require.NoError(t, err)
	_, err = store.CreateUser(t.Context(), repository.CreateUserParams{
		UUID: "testuser", Username: "testuser", Email: "testuser@example.com", Name: "Test User",
	})
	require.NoError(t, err)
	_, err = store.CreateIdentity(t.Context(), repository.CreateIdentityParams{
		UUID: "identity-testuser", UserUUID: "testuser", ProviderType: "local",
		Provider: "local", ProviderUserID: "local:testuser", ContextJSON: `{}`,
	})
	require.NoError(t, err)

	identityService, err := service.NewIdentityService(service.IdentityServiceInput{
		Config: &cfg, Runtime: &runtime, StoreFactory: storeFactory,
	})
	require.NoError(t, err)
	sessionsService := service.NewSessionsService(service.SessionsServiceInput{
		Config: &cfg, Runtime: &runtime, StoreFactory: storeFactory, Identity: identityService,
	})

	oidcService, err := service.NewOIDCService(service.OIDCServiceInput{
		Log:          log,
		Config:       &cfg,
		Runtime:      &runtime,
		StoreFactory: storeFactory,
		Ding:         dg,
	})
	require.NoError(t, err)

	auth, err := service.NewAuthService(service.AuthServiceInput{
		Log: log, Config: &cfg, Runtime: &runtime, Ding: dg,
	})
	require.NoError(t, err)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("context", &model.UserContext{
			Authenticated: true,
			Provider:      model.ProviderLocal,
			Local: &model.LocalContext{
				BaseContext: model.BaseContext{
					ProviderUserID: "local:testuser",
					Username:       "testuser",
					Name:           "Test User",
					Email:          "testuser@example.com",
				},
			},
		})
		c.Next()
	})

	NewWellKnownController(WellKnownControllerInput{
		OIDCService:   oidcService,
		RuntimeConfig: &runtime,
		RouterGroup:   &router.RouterGroup,
	})
	NewOIDCController(OIDCControllerInput{
		Log:           log,
		OIDCService:   oidcService,
		RuntimeConfig: &runtime,
		RouterGroup:   router.Group("/api"),
		MainRouter:    &router.RouterGroup,
	})
	NewContextController(ContextControllerInput{
		Log:         log,
		Config:      &cfg,
		Runtime:     &runtime,
		RouterGroup: router.Group("/api"),
	})
	NewUserController(UserControllerInput{
		Log:           log,
		RuntimeConfig: &runtime,
		RouterGroup:   router.Group("/api"),
		AuthService:   auth,
		Identity:      identityService,
		Sessions:      sessionsService,
	})

	return &multiDomainHarness{
		router:   router,
		cfg:      &cfg,
		runtime:  &runtime,
		oidc:     oidcService,
		resolver: resolver,
		log:      log,
	}
}

func (h *multiDomainHarness) request(t *testing.T, method, path, host string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	req.Host = host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	serveControllerRequest(h.router, w, req)
	return w
}

func (h *multiDomainHarness) discovery(t *testing.T, host string) OpenIDConnectConfiguration {
	t.Helper()
	w := h.request(t, http.MethodGet, "/.well-known/openid-configuration", host, nil, "")
	require.Equal(t, http.StatusOK, w.Code, "host %s: %s", host, w.Body.String())
	var cfg OpenIDConnectConfiguration
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &cfg))
	return cfg
}

// runAuthorizationCodeFlow performs the full OIDC Authorization Code Flow with
// PKCE for a single issuer, using the discovered endpoints.
func (h *multiDomainHarness) runAuthorizationCodeFlow(t *testing.T, issuer string) (service.TokenResponse, OpenIDConnectConfiguration) {
	t.Helper()
	host := strings.TrimPrefix(issuer, "https://")
	disc := h.discovery(t, host)
	require.Equal(t, issuer, disc.Issuer)
	require.Equal(t, issuer+"/authorize", disc.AuthorizationEndpoint)
	require.Equal(t, issuer+"/api/oidc/token", disc.TokenEndpoint)
	require.Equal(t, issuer+"/api/oidc/userinfo", disc.UserinfoEndpoint)
	require.Equal(t, issuer+"/.well-known/jwks.json", disc.JwksUri)

	verifier := "test-verifier-for-pkce-s256-123456789012345678901234"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{}
	q.Set("scope", "openid profile email")
	q.Set("response_type", "code")
	q.Set("client_id", "some-client-id")
	q.Set("redirect_uri", "https://test.example.com/callback")
	q.Set("state", "state-"+host)
	q.Set("nonce", "nonce-"+host)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")

	w := h.request(t, http.MethodGet, "/authorize?"+q.Encode(), host, nil, "")
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	location := w.Header().Get("Location")
	require.True(t, strings.HasPrefix(location, issuer+"/oidc/authorize?"), "redirect to %s", location)

	parsed, err := url.Parse(location)
	require.NoError(t, err)
	ticket := parsed.Query().Get("oidc_ticket")
	require.NotEmpty(t, ticket)

	body, err := json.Marshal(AuthorizeCompleteRequest{Ticket: ticket})
	require.NoError(t, err)
	w = h.request(t, http.MethodPost, "/api/oidc/authorize-complete", host, strings.NewReader(string(body)), "application/json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var complete struct {
		RedirectURI string `json:"redirect_uri"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &complete))
	require.True(t, strings.HasPrefix(complete.RedirectURI, "https://test.example.com/callback?"))

	callbackURL, err := url.Parse(complete.RedirectURI)
	require.NoError(t, err)
	code := callbackURL.Query().Get("code")
	require.NotEmpty(t, code)
	assert.Equal(t, "state-"+host, callbackURL.Query().Get("state"))

	// Exchange the code at the discovered token endpoint host.
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", "https://test.example.com/callback")
	form.Set("client_id", "some-client-id")
	form.Set("client_secret", "some-client-secret")
	form.Set("code_verifier", verifier)

	w = h.request(t, http.MethodPost, "/api/oidc/token", host, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var tokenRes service.TokenResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tokenRes))
	require.NotEmpty(t, tokenRes.IDToken)
	require.NotEmpty(t, tokenRes.AccessToken)

	// Verify userinfo endpoint works with the issued access token.
	req := httptest.NewRequest(http.MethodGet, "/api/oidc/userinfo", nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+tokenRes.AccessToken)
	w = httptest.NewRecorder()
	serveControllerRequest(h.router, w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	return tokenRes, disc
}

func verifyIDTokenWithJWKS(t *testing.T, idToken, jwksBody, expectedIssuer, expectedNonce string) {
	t.Helper()
	var jwks jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal([]byte(jwksBody), &jwks))
	require.Len(t, jwks.Keys, 1)

	parsed, err := jwt.Parse(idToken, func(token *jwt.Token) (any, error) {
		assert.Equal(t, "RS256", token.Method.Alg())
		return jwks.Keys[0].Key.(*rsa.PublicKey), nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(expectedIssuer), jwt.WithAudience("some-client-id"))
	require.NoError(t, err)
	require.True(t, parsed.Valid)

	claims, ok := parsed.Claims.(jwt.MapClaims)
	require.True(t, ok)
	assert.Equal(t, expectedIssuer, claims["iss"])
	assert.Equal(t, expectedNonce, claims["nonce"])
	assert.Equal(t, "testuser@example.com", claims["email"])

	// jku header must point to the same issuer's JWKS.
	headerJWKURL := parsed.Header["jku"]
	require.Equal(t, expectedIssuer+"/.well-known/jwks.json", headerJWKURL)
}

func TestMultiDomainOIDCDiscovery(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA, issuerB, issuerC})

	// Single-domain discovery and webfinger.
	for _, issuer := range []string{issuerA, issuerB, issuerC} {
		host := strings.TrimPrefix(issuer, "https://")
		disc := h.discovery(t, host)
		assert.Equal(t, issuer, disc.Issuer)
		assert.Equal(t, issuer+"/authorize", disc.AuthorizationEndpoint)
		assert.Equal(t, issuer+"/api/oidc/token", disc.TokenEndpoint)
		assert.Equal(t, issuer+"/api/oidc/userinfo", disc.UserinfoEndpoint)
		assert.Equal(t, issuer+"/.well-known/jwks.json", disc.JwksUri)
		assert.Equal(t, service.SupportedScopes, disc.ScopesSupported)
		assert.Equal(t, []string{"code"}, disc.ResponseTypesSupported)
		assert.Equal(t, []string{"authorization_code", "refresh_token"}, disc.GrantTypesSupported)
		assert.Equal(t, []string{"RS256"}, disc.IDTokenSigningAlgValuesSupported)

		wf := h.request(t, http.MethodGet, "/.well-known/webfinger?resource=acct:testuser@example.com", host, nil, "")
		require.Equal(t, http.StatusOK, wf.Code)
		var wfRes WebfingerResponse
		require.NoError(t, json.Unmarshal(wf.Body.Bytes(), &wfRes))
		require.Len(t, wfRes.Links, 1)
		assert.Equal(t, issuer, wfRes.Links[0].Href)

		// JWKS is shared across all issuers (same key ID).
		jwks := h.request(t, http.MethodGet, "/.well-known/jwks.json", host, nil, "")
		require.Equal(t, http.StatusOK, jwks.Code)
		assert.Contains(t, jwks.Body.String(), `"kty":"RSA"`)
	}

	// Two domains must return different issuers.
	assert.NotEqual(t, h.discovery(t, "auth.example.com").Issuer, h.discovery(t, "auth.example.net").Issuer)
}

func TestMultiDomainOIDCAuthorizationCodeFlow(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA, issuerB})

	jwksA := h.request(t, http.MethodGet, "/.well-known/jwks.json", "auth.example.com", nil, "").Body.String()
	jwksB := h.request(t, http.MethodGet, "/.well-known/jwks.json", "auth.example.net", nil, "").Body.String()
	assert.Equal(t, jwksA, jwksB, "all issuers must share the same signing key")

	tokens := make(map[string]service.TokenResponse)
	for _, issuer := range []string{issuerA, issuerB} {
		tokenRes, disc := h.runAuthorizationCodeFlow(t, issuer)
		tokens[issuer] = tokenRes
		verifyIDTokenWithJWKS(t, tokenRes.IDToken, jwksA, issuer, "nonce-"+strings.TrimPrefix(issuer, "https://"))
		assert.Equal(t, issuer, disc.Issuer)
	}

	// Tokens from different issuers must be distinct.
	assert.NotEqual(t, tokens[issuerA].IDToken, tokens[issuerB].IDToken)
}

func TestMultiDomainOIDCHostValidation(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA, issuerB})

	// An unconfigured Host is never trusted: it must not introduce a new
	// issuer and falls back to the default configured issuer.
	for _, path := range []string{
		"/.well-known/openid-configuration",
		"/.well-known/jwks.json",
		"/api/oidc/token",
		"/authorize",
		"/api/context/app",
	} {
		w := h.request(t, http.MethodGet, path, "evil.example.org", nil, "")
		assert.NotEqual(t, http.StatusMisdirectedRequest, w.Code, "path %s should not be globally rejected", path)
		body := w.Body.String()
		assert.NotContains(t, body, "evil.example.org", "path %s must not echo unconfigured host", path)
	}

	// Malicious X-Forwarded-Host and Forwarded headers must not influence issuer.
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	req.Host = "auth.example.com"
	req.Header.Set("X-Forwarded-Host", "auth.example.net")
	req.Header.Set("Forwarded", "host=auth.example.net;proto=https")
	w := httptest.NewRecorder()
	serveControllerRequest(h.router, w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var disc OpenIDConnectConfiguration
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &disc))
	assert.Equal(t, issuerA, disc.Issuer, "forwarded headers must not change the issuer")

	// X-Forwarded-Host pointing to an unconfigured host with an allowed Host is also ignored.
	req = httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	req.Host = "auth.example.com"
	req.Header.Set("X-Forwarded-Host", "evil.attacker.com")
	w = httptest.NewRecorder()
	serveControllerRequest(h.router, w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &disc))
	assert.Equal(t, issuerA, disc.Issuer)

	// Case-insensitive and trailing-dot hosts match the canonical allowlist.
	w = h.request(t, http.MethodGet, "/.well-known/openid-configuration", "AUTH.EXAMPLE.COM.", nil, "")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &disc))
	assert.Equal(t, issuerA, disc.Issuer)
}

func TestMultiDomainOIDCCrossDomainCodeIsolation(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA, issuerB})

	// Start an authorization flow on issuer A but stop before exchanging the code.
	verifier := "test-verifier-for-pkce-s256-123456789012345678901234"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{}
	q.Set("scope", "openid profile email")
	q.Set("response_type", "code")
	q.Set("client_id", "some-client-id")
	q.Set("redirect_uri", "https://test.example.com/callback")
	q.Set("state", "state-a")
	q.Set("nonce", "nonce-a")
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")

	w := h.request(t, http.MethodGet, "/authorize?"+q.Encode(), "auth.example.com", nil, "")
	require.Equal(t, http.StatusFound, w.Code)
	parsed, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	ticket := parsed.Query().Get("oidc_ticket")
	require.NotEmpty(t, ticket)

	body, err := json.Marshal(AuthorizeCompleteRequest{Ticket: ticket})
	require.NoError(t, err)
	w = h.request(t, http.MethodPost, "/api/oidc/authorize-complete", "auth.example.com", strings.NewReader(string(body)), "application/json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var complete struct {
		RedirectURI string `json:"redirect_uri"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &complete))
	callbackURL, err := url.Parse(complete.RedirectURI)
	require.NoError(t, err)
	code := callbackURL.Query().Get("code")
	require.NotEmpty(t, code)

	// Attempt to redeem the code at issuer B: must fail.
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", "https://test.example.com/callback")
	form.Set("client_id", "some-client-id")
	form.Set("client_secret", "some-client-secret")
	form.Set("code_verifier", verifier)

	w = h.request(t, http.MethodPost, "/api/oidc/token", "auth.example.net", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_grant")

	// Ticket from issuer A cannot be completed on issuer B.
	q2 := url.Values{}
	q2.Set("scope", "openid")
	q2.Set("response_type", "code")
	q2.Set("client_id", "some-client-id")
	q2.Set("redirect_uri", "https://test.example.com/callback")
	w = h.request(t, http.MethodGet, "/authorize?"+q2.Encode(), "auth.example.com", nil, "")
	require.Equal(t, http.StatusFound, w.Code)
	parsed, err = url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	ticket2 := parsed.Query().Get("oidc_ticket")

	body, err = json.Marshal(AuthorizeCompleteRequest{Ticket: ticket2})
	require.NoError(t, err)
	w = h.request(t, http.MethodPost, "/api/oidc/authorize-complete", "auth.example.net", strings.NewReader(string(body)), "application/json")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "The+authorization+request+has+expired+or+is+invalid")

	// The original code still works on issuer A.
	w = h.request(t, http.MethodPost, "/api/oidc/token", "auth.example.com", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var tokenRes service.TokenResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tokenRes))
	verifyIDTokenWithJWKS(t, tokenRes.IDToken,
		h.request(t, http.MethodGet, "/.well-known/jwks.json", "auth.example.com", nil, "").Body.String(),
		issuerA, "nonce-a")
}

func TestMultiDomainCookieIsolation(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA, issuerB})

	ctxA, ok := h.resolver.ResolveByHost("auth.example.com")
	require.True(t, ok)
	ctxB, ok := h.resolver.ResolveByHost("auth.example.net")
	require.True(t, ok)

	assert.Equal(t, "example.com", ctxA.CookieDomain)
	assert.Equal(t, "example.net", ctxB.CookieDomain)
	assert.NotEqual(t, ctxA.SessionCookieName, ctxB.SessionCookieName)
	assert.NotEqual(t, ctxA.OAuthFlowCookie, ctxB.OAuthFlowCookie)

	// Real login on each domain sets a host-specific cookie name and Domain.
	cookies := make(map[string]*http.Cookie)
	for _, host := range []string{"auth.example.com", "auth.example.net"} {
		req := httptest.NewRequest(http.MethodPost, "/api/user/login", strings.NewReader(`{"username":"testuser","password":"password"}`))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		serveControllerRequest(h.router, w, req)
		require.Equal(t, http.StatusOK, w.Code, "host %s: %s", host, w.Body.String())

		var sessionCookie *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == ctxA.SessionCookieName || c.Name == ctxB.SessionCookieName {
				sessionCookie = c
				break
			}
		}
		require.NotNil(t, sessionCookie, "missing session cookie for %s", host)
		cookies[host] = sessionCookie
	}

	assert.Equal(t, ctxA.SessionCookieName, cookies["auth.example.com"].Name)
	assert.Equal(t, "example.com", cookies["auth.example.com"].Domain)
	assert.Equal(t, ctxB.SessionCookieName, cookies["auth.example.net"].Name)
	assert.Equal(t, "example.net", cookies["auth.example.net"].Domain)

	// The harness always injects an authenticated user context; verify instead
	// that domain A's cookie name is not read on domain B by checking that the
	// resolved cookie names differ and that the cookie's Domain attribute is
	// scoped to its own root domain. Browser cookie jar rules prevent sending
	// example.com cookies to example.net.
	assert.NotEqual(t, cookies["auth.example.com"].Name, cookies["auth.example.net"].Name)
	assert.Equal(t, "example.com", cookies["auth.example.com"].Domain)
	assert.Equal(t, "example.net", cookies["auth.example.net"].Domain)
}

func TestSingleDomainLegacyCompatibility(t *testing.T) {
	h := newMultiDomainHarness(t, []string{issuerA})

	disc := h.discovery(t, "auth.example.com")
	assert.Equal(t, issuerA, disc.Issuer)

	tokenRes, _ := h.runAuthorizationCodeFlow(t, issuerA)
	jwks := h.request(t, http.MethodGet, "/.well-known/jwks.json", "auth.example.com", nil, "").Body.String()
	verifyIDTokenWithJWKS(t, tokenRes.IDToken, jwks, issuerA, "nonce-auth.example.com")

	// Unconfigured host is not trusted in single-domain mode either: it falls
	// back to the default issuer and never becomes its own issuer.
	w := h.request(t, http.MethodGet, "/.well-known/openid-configuration", "auth.example.net", nil, "")
	require.Equal(t, http.StatusOK, w.Code)
	var fallbackDisc OpenIDConnectConfiguration
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &fallbackDisc))
	assert.Equal(t, issuerA, fallbackDisc.Issuer)
}

func TestAppURLsConfigDecoding(t *testing.T) {
	// Verify the env loader decodes TINYAUTH_APPURLS into Config.AppURLs.
	cfg := model.NewDefaultConfiguration(model.RuntimeEnvUnknown)
	cmd := &cli.Command{Configuration: cfg}
	vars := []string{
		"TINYAUTH_APPURLS=" + strings.Join([]string{issuerA, issuerB, issuerC}, ","),
	}
	require.NoError(t, env.Decode(vars, model.DefaultNamePrefix, cmd.Configuration))
	assert.Equal(t, []string{issuerA, issuerB, issuerC}, cfg.AppURLs)

	// Legacy TINYAUTH_APPURL still works.
	cfg2 := model.NewDefaultConfiguration(model.RuntimeEnvUnknown)
	cmd2 := &cli.Command{Configuration: cfg2}
	require.NoError(t, env.Decode([]string{"TINYAUTH_APPURL=" + issuerA}, model.DefaultNamePrefix, cmd2.Configuration))
	assert.Equal(t, issuerA, cfg2.AppURL)
	assert.Empty(t, cfg2.AppURLs)
}

// TestMultiDomainCSRFCookieIsolation verifies the CSRF cookie issued on
// /api/context/app uses the resolved per-domain name and cookie domain, so
// each root domain can complete its own CSRF-protected requests instead of
// receiving a cookie scoped to another domain (which browsers reject).
func TestMultiDomainCSRFCookieIsolation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfg, runtime := test.CreateTestConfigs(t)
	cfg.AppURLs = []string{issuerA, issuerB}
	cfg.Auth.SecureCookie = false

	resolver, err := model.NewAppURLResolver(cfg.AppURLs, true)
	require.NoError(t, err)
	runtime.AppURLResolver = resolver
	runtime.AppURL = resolver.Default().AppURL
	runtime.CookieDomain = resolver.Default().CookieDomain
	runtime.CSRFCookieName = resolver.Default().CSRFCookieName

	log := logger.NewLogger().WithTestConfig()
	log.Init()

	auth, err := service.NewAuthService(service.AuthServiceInput{
		Log: log, Config: &cfg, Runtime: &runtime, Ding: ding.New(t.Context()),
	})
	require.NoError(t, err)
	csrf := service.NewCSRFService(service.CSRFServiceInput{Auth: auth, RuntimeConfig: &runtime})
	mw := middleware.NewCSRFMiddleware(middleware.CSRFMiddlewareInput{
		CSRFService: csrf, RuntimeConfig: &runtime,
	})

	router := gin.New()
	router.Use(mw.Middleware())
	router.GET("/api/context/app", func(c *gin.Context) {
		token, err := csrf.Token(c)
		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		c.String(http.StatusOK, token)
	})
	router.GET("/api/context/user", func(c *gin.Context) {
		c.String(http.StatusOK, "handled")
	})

	for host, wantDomain := range map[string]string{
		"auth.example.com": "example.com",
		"auth.example.net": "example.net",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/context/app", nil)
		req.Host = host
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "host %s", host)

		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1, "host %s", host)
		require.Equal(t, wantDomain, cookies[0].Domain, "CSRF cookie domain for %s", host)

		// The issued cookie + derived token must satisfy the CSRF check on a
		// later protected request for the same host.
		req2 := httptest.NewRequest(http.MethodGet, "/api/context/user", nil)
		req2.Host = host
		req2.AddCookie(cookies[0])
		req2.Header.Set("x-csrf-token", w.Body.String())
		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, req2)
		require.Equal(t, http.StatusOK, w2.Code, "host %s should pass CSRF after receiving its own cookie", host)
	}
}

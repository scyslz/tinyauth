package controller

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/test"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

func newRelayControllerTest(t *testing.T, ssoEnabled bool) (*gin.Engine, *model.Config, *model.RuntimeConfig, *service.SessionsService, *service.RelayService, *service.IdentityService) {
	t.Helper()

	cfg, runtime := test.CreateTestConfigs(t)
	runtime.AppURL = "https://auth.a.com"
	runtime.CookieDomain = "a.com"
	runtime.SessionCookieName = "tinyauth-session-test"
	cfg.Auth.SsoEnabled = ssoEnabled
	cfg.Auth.SsoDomains = []string{"https://auth.a.com", "https://auth.b.com"}
	cfg.Auth.AllowedRedirects = []string{"https://app.b.com"}

	dg := ding.New(t.Context())

	log := logger.NewLogger().WithTestConfig()
	log.Init()

	policy, err := service.NewPolicyEngine(service.PolicyEngineInput{
		Config: &cfg,
		Log:    log,
	})
	require.NoError(t, err)

	_, err = service.NewAuthService(service.AuthServiceInput{
		Config:       &cfg,
		Runtime:      &runtime,
		Log:          log,
		Ding:         dg,
		PolicyEngine: policy,
	})
	require.NoError(t, err)

	factory, identity := newControllerTestIdentity(t, &cfg, &runtime)
	sessions := service.NewSessionsService(service.SessionsServiceInput{
		Config:       &cfg,
		Runtime:      &runtime,
		StoreFactory: factory,
		Identity:     identity,
	})
	relay := service.NewRelayService(service.RelayServiceInput{
		Ding: dg,
		Ctx:  t.Context(),
	})

	router := gin.New()
	NewRelayController(RelayControllerInput{
		Log:             log,
		Config:          &cfg,
		RuntimeConfig:   &runtime,
		RouterGroup:     router.Group("/api"),
		SessionsService: sessions,
		RelayService:    relay,
	})

	return router, &cfg, &runtime, sessions, relay, identity
}

func TestRelayController_SSOCheck(t *testing.T) {
	t.Run("same domain redirects to login without relay", func(t *testing.T) {
		router, _, runtime, _, _, _ := newRelayControllerTest(t, true)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/check?redirect_uri=https%3A%2F%2Fapp.a.com", nil)
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		location := recorder.Header().Get("Location")
		assert.Contains(t, location, runtime.AppURL+"/login")
		assert.NotContains(t, location, "/sso/relay")
	})

	t.Run("sso disabled redirects to login", func(t *testing.T) {
		router, _, runtime, _, _, _ := newRelayControllerTest(t, false)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/check?redirect_uri=https%3A%2F%2Fapp.b.com", nil)
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		assert.Contains(t, recorder.Header().Get("Location"), runtime.AppURL+"/login")
	})

	t.Run("unstored session redirects to login", func(t *testing.T) {
		router, _, runtime, _, _, _ := newRelayControllerTest(t, true)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/check?redirect_uri=https%3A%2F%2Fapp.b.com", nil)
		req.AddCookie(&http.Cookie{Name: runtime.SessionCookieName, Value: "not-a-real-session"})
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		assert.Contains(t, recorder.Header().Get("Location"), runtime.AppURL+"/login")
	})

	t.Run("valid session on other domain issues relay ticket", func(t *testing.T) {
		router, _, runtime, sessions, relay, identity := newRelayControllerTest(t, true)

		identityResult, err := identity.Store(t.Context(), service.StoreIdentityParams{
			Username:     "relay-user",
			Email:        "relay@example.com",
			Name:         "Relay User",
			ProviderID:   "local",
			ProviderType: model.ProviderLocal,
		})
		require.NoError(t, err)
		identityUUID := identityResult.UUID
		require.NoError(t, err)

		session, err := sessions.Create(t.Context(), identityUUID, model.SessionContext{})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/check?redirect_uri=https%3A%2F%2Fapp.b.com", nil)
		req.AddCookie(&http.Cookie{Name: runtime.SessionCookieName, Value: session.UUID})
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		location := recorder.Header().Get("Location")
		require.NotEmpty(t, location)
		assert.Contains(t, location, "https://auth.b.com/api/sso/relay")

		parsed, err := url.Parse(location)
		require.NoError(t, err)
		ticket := parsed.Query().Get("ticket")
		require.NotEmpty(t, ticket)

		stored, ok := relay.Consume(ticket)
		require.True(t, ok)
		assert.Equal(t, session.UUID, stored.SessionUUID)
		assert.Equal(t, "b.com", stored.Domain)
	})
}

func TestRelayController_SSORelay(t *testing.T) {
	t.Run("valid ticket sets domain cookie and redirects", func(t *testing.T) {
		router, _, runtime, sessions, relay, identity := newRelayControllerTest(t, true)

		identityResult, err := identity.Store(t.Context(), service.StoreIdentityParams{
			Username:     "relay-user",
			Email:        "relay@example.com",
			Name:         "Relay User",
			ProviderID:   "local",
			ProviderType: model.ProviderLocal,
		})
		require.NoError(t, err)
		identityUUID := identityResult.UUID
		require.NoError(t, err)

		session, err := sessions.Create(t.Context(), identityUUID, model.SessionContext{})
		require.NoError(t, err)

		ticket, err := relay.Create(session.UUID, "b.com")
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/relay?ticket="+ticket+"&redirect_uri=https%3A%2F%2Fapp.b.com", nil)
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		assert.Equal(t, http.StatusTemporaryRedirect, recorder.Code)
		assert.Equal(t, "https://app.b.com", recorder.Header().Get("Location"))

		cookies := recorder.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, runtime.SessionCookieName, cookies[0].Name)
		assert.Equal(t, session.UUID, cookies[0].Value)
		assert.Equal(t, "b.com", cookies[0].Domain)
	})

	t.Run("ticket is single use across requests", func(t *testing.T) {
		router, _, _, sessions, relay, identity := newRelayControllerTest(t, true)

		identityResult, err := identity.Store(t.Context(), service.StoreIdentityParams{
			Username:     "relay-user",
			Email:        "relay@example.com",
			Name:         "Relay User",
			ProviderID:   "local",
			ProviderType: model.ProviderLocal,
		})
		require.NoError(t, err)
		identityUUID := identityResult.UUID

		session, err := sessions.Create(t.Context(), identityUUID, model.SessionContext{})
		require.NoError(t, err)

		ticket, err := relay.Create(session.UUID, "b.com")
		require.NoError(t, err)

		target := "/api/sso/relay?ticket=" + ticket + "&redirect_uri=https%3A%2F%2Fapp.b.com"

		first := httptest.NewRecorder()
		serveControllerRequest(router, first, httptest.NewRequest(http.MethodGet, target, nil))
		assert.Equal(t, "https://app.b.com", first.Header().Get("Location"))

		second := httptest.NewRecorder()
		serveControllerRequest(router, second, httptest.NewRequest(http.MethodGet, target, nil))
		assert.Contains(t, second.Header().Get("Location"), "/error")
	})

	t.Run("invalid ticket redirects to error", func(t *testing.T) {
		router, _, runtime, _, _, _ := newRelayControllerTest(t, true)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/relay?ticket=nope&redirect_uri=https%3A%2F%2Fapp.b.com", nil)
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		assert.Contains(t, recorder.Header().Get("Location"), runtime.AppURL+"/error")
	})

	t.Run("unsafe redirect is rejected", func(t *testing.T) {
		router, _, runtime, _, relay, _ := newRelayControllerTest(t, true)

		ticket, err := relay.Create("some-session", "evil.com")
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/api/sso/relay?ticket="+ticket+"&redirect_uri=https%3A%2F%2Fapp.b.com.evil.com", nil)
		recorder := httptest.NewRecorder()
		serveControllerRequest(router, recorder, req)

		assert.Contains(t, recorder.Header().Get("Location"), runtime.AppURL+"/error")
	})
}

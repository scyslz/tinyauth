package controller

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/go-querystring/query"
	"go.uber.org/dig"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/service"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
)

// SSOQuery is the query string accepted by the /sso and /relay endpoints.
type SSOQuery struct {
	RedirectURI string `form:"redirect_uri" url:"redirect_uri"`
	Ticket      string `form:"ticket" url:"ticket"`
}

// RelayController implements cross-domain SSO. When a user is already logged
// in on the primary domain but requests an app on a different parent domain,
// /sso issues a single-use ticket and /relay (served from that parent domain)
// projects the same session into a cookie scoped to that domain.
type RelayController struct {
	log      *logger.Logger
	config   *model.Config
	runtime  *model.RuntimeConfig
	sessions *service.SessionsService
	relay    *service.RelayService
}

type RelayControllerInput struct {
	dig.In

	Log             *logger.Logger
	Config          *model.Config
	RuntimeConfig   *model.RuntimeConfig
	RouterGroup     *gin.RouterGroup `name:"apiRouterGroup"`
	SessionsService *service.SessionsService
	RelayService    *service.RelayService
}

func NewRelayController(i RelayControllerInput) *RelayController {
	controller := &RelayController{
		log:      i.Log,
		config:   i.Config,
		runtime:  i.RuntimeConfig,
		sessions: i.SessionsService,
		relay:    i.RelayService,
	}

	ssoGroup := i.RouterGroup.Group("/sso")
	ssoGroup.GET("/check", controller.ssoCheckHandler)
	ssoGroup.GET("/relay", controller.ssoRelayHandler)

	return controller
}

// ssoCheckHandler decides how a login request for a different parent domain
// should continue. If the user has a valid session, it generates a ticket and
// redirects to the target domain's relay endpoint. Otherwise it falls back to
// the normal login page.
func (controller *RelayController) ssoCheckHandler(c *gin.Context) {
	var params SSOQuery

	err := c.BindQuery(&params)

	if err != nil {
		controller.redirectToError(c)
		return
	}

	if !controller.config.Auth.SsoEnabled || controller.isSameDomain(params.RedirectURI) {
		controller.redirectToLogin(c, params.RedirectURI)
		return
	}

	if !controller.isRelayRedirectAllowed(params.RedirectURI) {
		controller.log.App.Warn().Str("redirectUri", params.RedirectURI).Msg("Unsafe redirect URI in SSO check")
		controller.redirectToError(c)
		return
	}

	sessionUUID, err := c.Cookie(controller.runtime.SessionCookieName)

	if err != nil {
		controller.redirectToLogin(c, params.RedirectURI)
		return
	}

	_, err = controller.sessions.Get(c, sessionUUID)

	if err != nil {
		controller.redirectToLogin(c, params.RedirectURI)
		return
	}

	entry, ok := utils.FindEntryForDomain(params.RedirectURI, controller.config.Auth.SsoDomains)

	if !ok {
		controller.log.App.Warn().Str("redirectUri", params.RedirectURI).Msg("No SSO entry configured for redirect URI")
		controller.redirectToLogin(c, params.RedirectURI)
		return
	}

	redirectURL, err := url.Parse(params.RedirectURI)

	if err != nil {
		controller.redirectToError(c)
		return
	}

	domain, err := utils.ExtractRegistrableDomain(redirectURL.Hostname())

	if err != nil {
		controller.redirectToError(c)
		return
	}

	ticket, err := controller.relay.Create(sessionUUID, domain)

	if err != nil {
		controller.log.App.Error().Err(err).Msg("Failed to create SSO relay ticket")
		controller.redirectToError(c)
		return
	}

	queries, err := query.Values(SSOQuery{
		RedirectURI: params.RedirectURI,
		Ticket:      ticket,
	})

	if err != nil {
		controller.redirectToError(c)
		return
	}

	relayURL := fmt.Sprintf("%s/api/sso/relay?%s", strings.TrimSuffix(entry, "/"), queries.Encode())
	c.Redirect(http.StatusTemporaryRedirect, relayURL)
}

// ssoRelayHandler consumes a relay ticket and sets the session cookie for the
// current domain. It is served from the target domain's auth entry so the
// browser accepts the Domain attribute.
func (controller *RelayController) ssoRelayHandler(c *gin.Context) {
	var params SSOQuery

	err := c.BindQuery(&params)

	if err != nil {
		controller.redirectToError(c)
		return
	}

	if !controller.isRelayRedirectAllowed(params.RedirectURI) {
		controller.log.App.Warn().Str("redirectUri", params.RedirectURI).Msg("Unsafe redirect URI in SSO relay")
		controller.redirectToError(c)
		return
	}

	ticket, ok := controller.relay.Consume(params.Ticket)

	if !ok {
		controller.log.App.Warn().Msg("Invalid or expired SSO relay ticket")
		controller.redirectToError(c)
		return
	}

	redirectURL, err := url.Parse(params.RedirectURI)

	if err != nil {
		controller.redirectToError(c)
		return
	}

	domain, err := utils.ExtractRegistrableDomain(redirectURL.Hostname())

	if err != nil {
		controller.redirectToError(c)
		return
	}

	if ticket.Domain != domain {
		controller.log.App.Warn().Str("ticketDomain", ticket.Domain).Str("redirectDomain", domain).Msg("SSO relay ticket domain mismatch")
		controller.redirectToError(c)
		return
	}

	session, err := controller.sessions.Get(c, ticket.SessionUUID)

	if err != nil || session.Session.ExpiresAt <= time.Now().Unix() {
		controller.redirectToLogin(c, params.RedirectURI)
		return
	}

	cookie := controller.createDomainCookie(controller.runtime.SessionCookieName, ticket.SessionUUID, time.Unix(session.Session.ExpiresAt, 0), domain)
	http.SetCookie(c.Writer, cookie)

	c.Redirect(http.StatusTemporaryRedirect, params.RedirectURI)
}

// createDomainCookie builds a session cookie scoped to an explicit domain.
func (controller *RelayController) createDomainCookie(name, value string, expires time.Time, domain string) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   domain,
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		Secure:   controller.config.Auth.SecureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// isRelayRedirectAllowed requires an explicit allowed redirect URL. Unlike the
// normal login flow, the relay sets a cookie, so it must not accept arbitrary
// subdomains of the primary domain.
func (controller *RelayController) isRelayRedirectAllowed(redirectURI string) bool {
	return utils.IsAllowedRedirect(redirectURI, controller.config.Auth.AllowedRedirects)
}

// isSameDomain reports whether the redirect URI shares the primary app's
// registrable domain, in which case no relay is needed.
func (controller *RelayController) isSameDomain(redirectURI string) bool {
	return utils.SameRegistrableDomain(redirectURI, controller.runtime.AppURL)
}

func (controller *RelayController) redirectToLogin(c *gin.Context, redirectURI string) {
	queries, err := query.Values(SSOQuery{RedirectURI: redirectURI})

	if err != nil {
		controller.redirectToError(c)
		return
	}

	c.Redirect(http.StatusTemporaryRedirect, fmt.Sprintf("%s/login?%s", controller.runtime.AppURL, queries.Encode()))
}

func (controller *RelayController) redirectToError(c *gin.Context) {
	c.Redirect(http.StatusTemporaryRedirect, fmt.Sprintf("%s/error", controller.runtime.AppURL))
}

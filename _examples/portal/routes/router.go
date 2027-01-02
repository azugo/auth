// Package routes registers the example portal HTTP routes.
package routes

import (
	"example/portal"

	"azugo.io/auth/middleware"
	"azugo.io/auth/routes"

	"azugo.io/azugo/healthz"
)

type router struct {
	*portal.App
}

// Init registers all HTTP routes.
func Init(a *portal.App) error {
	r := &router{App: a}

	// Portal pages render failures as HTML.
	a.RouterOptions().ErrorHandler = r.errorPage
	a.RouterOptions().NotFound = r.notFound

	a.Get("/healthz", healthz.Handler())

	routes.Bind(a, "/auth", a.Auth())

	// Pages sign in with the session cookie; API keys are accepted as bearer tokens.
	a.Use(middleware.Auth(a.Auth(), middleware.Cookie(), middleware.APIKey()))

	a.Get("/", r.home)
	a.Get("/error", r.errorRedirected)
	a.Get("/login", r.loginForm)
	a.Post("/login", r.login)
	a.Post("/login/passkey/begin", middleware.SecurityHeaders(r.passkeyBegin))
	a.Post("/login/passkey", r.passkeyLogin)
	a.Get("/mfa", middleware.SecurityHeaders(r.mfaPage))
	a.Post("/mfa/verify", r.mfaVerify)
	a.Post("/mfa/begin", r.mfaBegin)
	a.Post("/mfa/resend", r.mfaResend)
	a.Get("/password", r.passwordForm)
	a.Post("/password", r.changePassword)
	a.Get("/rules", r.rulesPage)
	a.Post("/rules", r.acceptRules)
	a.Post("/logout", r.logout)
	a.Get("/consent", middleware.SecurityHeaders(r.consentPage))
	a.Get("/partner", r.partnerPage)
	a.Get("/partner/login", middleware.SecurityHeaders(r.partnerLogin))
	a.Get(portal.PartnerCallbackPath, middleware.SecurityHeaders(r.partnerCallback))

	sessions := a.Group("/sessions")
	sessions.Use(middleware.RequireAuth(middleware.RedirectTo("/login"), middleware.ReturnTo()))
	sessions.Get("", r.sessionsPage)
	sessions.Post("/{id}/revoke", r.revokeSession)

	security := a.Group("/security")
	security.Use(middleware.RequireAuth(middleware.RedirectTo("/login"), middleware.ReturnTo()))
	security.Use(middleware.SecurityHeaders)
	security.Get("", r.securityPage)
	security.Post("/mfa/{method}/enroll", r.mfaEnroll)
	security.Post("/mfa/{method}/finish", r.mfaEnrollFinish)
	security.Post("/mfa/{method}/{id}/revoke", r.mfaRevoke)
	security.Post("/passkeys/begin", r.passkeyEnrollBegin)
	security.Post("/passkeys", r.passkeyEnroll)
	security.Post("/passkeys/{id}/rename", r.passkeyRename)
	security.Post("/passkeys/{id}/revoke", r.passkeyRevoke)

	apikeys := a.Group("/apikeys")
	apikeys.Use(middleware.RequireAuth(middleware.RedirectTo("/login"), middleware.ReturnTo()))
	apikeys.Use(middleware.SecurityHeaders)
	apikeys.Get("", r.apiKeysPage)
	apikeys.Post("", r.createAPIKey)
	apikeys.Post("/{id}/rotate", r.rotateAPIKey)
	apikeys.Post("/{id}/revoke", r.revokeAPIKey)

	api := a.Group("/api")
	api.Use(middleware.RequireAuth())
	api.Get("/me", r.me)

	return nil
}

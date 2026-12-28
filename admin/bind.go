package admin

import (
	"errors"
	"strings"

	"azugo.io/auth"
	"azugo.io/auth/apikey"
	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/middleware"
	"azugo.io/auth/provider"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// Action names an admin endpoint's operation for an Authorizer.
type Action string

// Admin endpoint actions.
const (
	ActionListUsers             Action = "users.list"
	ActionGetUser               Action = "users.get"
	ActionGetSecurity           Action = "users.security"
	ActionUnlockLogin           Action = "users.unlock"
	ActionDisableUser           Action = "users.disable"
	ActionEnableUser            Action = "users.enable"
	ActionRequirePasswordChange Action = "users.require_password_change"
	ActionSendPasswordReset     Action = "users.password_reset"
	ActionListSessions          Action = "sessions.list"
	ActionRevokeSessions        Action = "sessions.revoke"
	ActionListMFA               Action = "mfa.list"
	ActionRevokeMFA             Action = "mfa.revoke"
	ActionListAuthenticators    Action = "authn.list"
	ActionRevokeAuthenticators  Action = "authn.revoke"
	ActionListIdentities        Action = "identities.list"
	ActionUnlinkIdentities      Action = "identities.unlink"
	ActionListAPIKeys           Action = "apikeys.list"
	ActionRevokeAPIKeys         Action = "apikeys.revoke"
	ActionListClients           Action = "clients.list"
	ActionGetClient             Action = "clients.get"
)

// Authorizer decides whether the authenticated user of the request may perform action.
type Authorizer interface {
	Authorize(ctx *azugo.Context, action Action) bool
}

// Scope is an Authorizer that admits users granted exactly the scope, its level included, to
// every action: "admin" admits a bare "admin" grant but not "admin:read"; an empty one admits
// no one.
type Scope string

// Authorize reports whether the request's user is granted the scope.
func (s Scope) Authorize(ctx *azugo.Context, _ Action) bool {
	name, level, _ := strings.Cut(string(s), ":")

	return name != "" && ctx.User().HasScopeLevel(name, level)
}

// Scopes is an Authorizer that requires a scope per action; an action it does not list is denied.
type Scopes map[Action]Scope

// Authorize reports whether the request's user is granted the scope of action.
func (s Scopes) Authorize(ctx *azugo.Context, action Action) bool {
	scope, ok := s[action]

	return ok && scope.Authorize(ctx, action)
}

// StepUpPrefix prefixes an Action in the name the StepUpPolicy is asked about, e.g.
// "admin.users.disable".
const StepUpPrefix = "admin."

// Authorize halts the chain with 403 and an admin.denied event unless authz admits action, then,
// when a StepUpPolicy is configured, with the step-up error unless the request's session meets
// what the policy requires for StepUpPrefix+action (a client_credentials token has none to meet);
// mount it after middleware.Auth and middleware.RequireAuth.
func Authorize(a *auth.Auth, authz Authorizer, action Action) azugo.RequestHandlerFunc {
	if a == nil || authz == nil {
		panic("admin.Authorize: auth and authorizer are required")
	}

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if !authz.Authorize(ctx, action) {
				a.Emit(ctx, event.Event{
					Type:   event.TypeAdminDenied,
					UserID: ctx.User().ID(),
					IP:     ctx.IP().String(),
					Detail: map[string]any{"action": string(action), "method": string(ctx.Method()), "path": strings.Clone(ctx.Path())},
				})

				ctx.Error(auth.NewOAuthError(http.StatusForbidden, auth.ErrCodeAccessDenied, ""))

				return
			}

			if a.StepUpPolicy() != nil {
				if err := a.RequireCredentialStepUp(ctx, a.ReadSessionToken(ctx), StepUpPrefix+string(action)); err != nil {
					ctx.Error(err)

					return
				}
			}

			next(ctx)
		}
	}
}

// BindOption configures Bind.
type BindOption interface {
	apply(o *bindOptions)
}

type bindOptions struct {
	cookie bool
}

// SessionCookie also accepts the session cookie as the credential, for an admin UI served from
// the auth server's origin; a cross-origin change it authenticates is refused. The cookie's path
// must cover the admin prefix.
func SessionCookie() BindOption {
	return sessionCookieOption{}
}

type sessionCookieOption struct{}

func (sessionCookieOption) apply(o *bindOptions) {
	o.cookie = true
}

// Bind mounts the admin endpoints under prefix on r behind the Auth and RequireAuth guards and authz
// for each endpoint's Action; an endpoint is mounted only when its backing capability is configured.
func Bind(r azugo.Router, prefix string, adm *Admin, authz Authorizer, opts ...BindOption) {
	if adm == nil {
		panic("admin.Bind: admin is required")
	}

	if authz == nil {
		panic("admin.Bind: authorizer is required")
	}

	a := adm.auth
	g := r.Group(prefix)

	var o bindOptions
	for _, opt := range opts {
		opt.apply(&o)
	}

	g.Use(middleware.SecurityHeaders)

	if o.cookie {
		// Refused before Auth, so a forged request records no session activity.
		g.Use(middleware.CrossOriginCookie())
		g.Use(middleware.Auth(a, middleware.Cookie()))
	} else {
		g.Use(middleware.Auth(a))
	}

	g.Use(middleware.RequireAuth())

	if adm.directory != nil || adm.state != nil {
		g.Get("/users", Authorize(a, authz, ActionListUsers)(adm.listUsers))
	}

	g.Get("/users/{userID}", Authorize(a, authz, ActionGetUser)(adm.getUser))
	g.Get("/users/{userID}/security", Authorize(a, authz, ActionGetSecurity)(adm.getSecurity))
	g.Post("/users/{userID}/unlock", Authorize(a, authz, ActionUnlockLogin)(adm.unlockLogin))

	if adm.locker != nil {
		g.Post("/users/{userID}/disable", Authorize(a, authz, ActionDisableUser)(adm.disableUser))
		g.Post("/users/{userID}/enable", Authorize(a, authz, ActionEnableUser)(adm.enableUser))
	}

	if adm.forcer != nil {
		g.Post("/users/{userID}/require-password-change", Authorize(a, authz, ActionRequirePasswordChange)(adm.requirePasswordChange))
	}

	if _, ok := a.Users().(auth.PasswordResetter); ok {
		g.Post("/users/{userID}/password-reset", Authorize(a, authz, ActionSendPasswordReset)(adm.sendPasswordReset))
	}

	if _, ok := a.Sessions().(session.Lister); ok {
		g.Get("/users/{userID}/sessions", Authorize(a, authz, ActionListSessions)(adm.listSessions))
		g.Delete("/users/{userID}/sessions", Authorize(a, authz, ActionRevokeSessions)(adm.revokeSessions))
	}

	g.Delete("/users/{userID}/sessions/{sessionID}", Authorize(a, authz, ActionRevokeSessions)(adm.revokeSession))

	if a.MFA() != nil {
		g.Get("/users/{userID}/mfa", Authorize(a, authz, ActionListMFA)(adm.listMFA))
		g.Delete("/users/{userID}/mfa", Authorize(a, authz, ActionRevokeMFA)(adm.revokeAllMFA))
		g.Delete("/users/{userID}/mfa/{method}", Authorize(a, authz, ActionRevokeMFA)(adm.revokeMFA))
		g.Delete("/users/{userID}/mfa/{method}/{enrollmentID}", Authorize(a, authz, ActionRevokeMFA)(adm.revokeMFAEnrollment))
	}

	if a.Authn() != nil {
		g.Get("/users/{userID}/authn", Authorize(a, authz, ActionListAuthenticators)(adm.listCredentials))
		g.Delete("/users/{userID}/authn", Authorize(a, authz, ActionRevokeAuthenticators)(adm.revokeAllCredentials))
		g.Delete("/users/{userID}/authn/{method}/{credentialID}", Authorize(a, authz, ActionRevokeAuthenticators)(adm.revokeCredential))
	}

	if a.Identities() != nil {
		g.Get("/users/{userID}/identities", Authorize(a, authz, ActionListIdentities)(adm.listIdentities))
		g.Delete("/users/{userID}/identities", Authorize(a, authz, ActionUnlinkIdentities)(adm.unlinkIdentities))
		g.Delete("/users/{userID}/identities/{linkID}", Authorize(a, authz, ActionUnlinkIdentities)(adm.unlinkIdentity))
	}

	if a.APIKeys() != nil {
		g.Get("/users/{userID}/apikeys", Authorize(a, authz, ActionListAPIKeys)(adm.listAPIKeys))
		g.Delete("/users/{userID}/apikeys/{keyID}", Authorize(a, authz, ActionRevokeAPIKeys)(adm.revokeAPIKey))
	}

	if adm.clients != nil {
		g.Get("/clients", Authorize(a, authz, ActionListClients)(adm.listClients))
	}

	g.Get("/clients/{clientID}", Authorize(a, authz, ActionGetClient)(adm.getClient))
}

// operator returns the Operator acting as the request's user.
func (adm *Admin) operator(ctx *azugo.Context) (*Operator, error) {
	return adm.As(Actor{ID: ctx.User().ID(), IP: ctx.IP().String()})
}

// writeError answers err with the HTTP status of its sentinel.
func writeError(ctx *azugo.Context, err error) {
	switch {
	case errors.Is(err, ErrNotSupported):
		ctx.Error(auth.NewOAuthError(http.StatusNotImplemented, auth.ErrCodeInvalidRequest, "not supported"))
	case errors.Is(err, ErrNoActor):
		ctx.Error(auth.NewOAuthError(http.StatusForbidden, auth.ErrCodeAccessDenied, ""))
	case errors.Is(err, auth.ErrUserNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "user not found"))
	case errors.Is(err, session.ErrNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "session not found"))
	case errors.Is(err, client.ErrNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "client not found"))
	case errors.Is(err, apikey.ErrNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "api key not found"))
	case errors.Is(err, provider.ErrLinkNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "identity link not found"))
	case errors.Is(err, authn.ErrCredentialNotFound):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "credential not found"))
	case errors.Is(err, mfa.ErrNotEnrolled):
		ctx.Error(auth.NewOAuthError(http.StatusNotFound, auth.ErrCodeInvalidRequest, "mfa enrollment not found"))
	default:
		ctx.Error(auth.NewOAuthErrorFrom(err))
	}
}

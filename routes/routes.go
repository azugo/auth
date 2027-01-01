// Package routes is the optional HTTP adapter tier over the transport-free auth service.
package routes

import (
	"cmp"

	"azugo.io/auth"
	"azugo.io/auth/dpop"
	"azugo.io/auth/middleware"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	azugomw "azugo.io/azugo/middleware"
	"azugo.io/core/http"
)

// OIDCRoutes holds the always-mounted protocol adapters.
type OIDCRoutes struct {
	Authorize     azugo.RequestHandler // POST /authorize (portal silent re-auth)
	AuthorizeCode azugo.RequestHandler // GET /authorize (authorization-code flow)
	Token         azugo.RequestHandler // POST /token (password, authorization_code, client_credentials)
	Revoke        azugo.RequestHandler // POST /revoke (RFC 7009)
	Introspect    azugo.RequestHandler // POST /introspect (RFC 7662)
	Discovery     azugo.RequestHandler // GET /.well-known/openid-configuration
	UserInfo      azugo.RequestHandler // GET /userinfo
	JWKS          azugo.RequestHandler // GET /.well-known/jwks.json
	Logout        azugo.RequestHandler // GET /logout (RP-initiated browser logout)
	// Consent and ResolveConsent are set only when a consent store is configured.
	Consent        azugo.RequestHandler // GET /authorize/consent
	ResolveConsent azugo.RequestHandler // POST /authorize/consent
}

// ExternalRoutes holds the external-provider adapters: the browser redirects are always
// mounted ({provider} resolves per request, 404 on unknown); the linking adapters are set only
// when an IdentityStore is configured and mounted under LinkingGroup.
type ExternalRoutes struct {
	Login          azugo.RequestHandler // GET /external/{provider}/login
	Callback       azugo.RequestHandler // GET /external/{provider}/callback
	LogoutCallback azugo.RequestHandler // GET /external/{provider}/logout/callback
	Link           azugo.RequestHandler // GET /external/{provider}/link
	Identities     azugo.RequestHandler // GET /external/identities
	Unlink         azugo.RequestHandler // DELETE /external/{provider}/identities/{id}
}

// SessionRoutes holds the suppressible self-service session adapters.
type SessionRoutes struct {
	Get      azugo.RequestHandler // GET /session
	Delete   azugo.RequestHandler // DELETE /session
	Activity azugo.RequestHandler // POST /session/activity
	List     azugo.RequestHandler // GET /sessions
	Revoke   azugo.RequestHandler // DELETE /sessions/{id}
	// ResolveStep is set only when login steps are registered.
	ResolveStep azugo.RequestHandler // POST /steps/{name}
	// Switch is set only when a login step implements auth.Switcher.
	Switch azugo.RequestHandler // POST /session/switch
	// Reauth and ReauthVerify are set when any action may require step-up: a step-up policy, an MFA
	// store, contact management, an API key store or a passwordless credential store is configured.
	Reauth       azugo.RequestHandler // POST /session/reauth
	ReauthVerify azugo.RequestHandler // POST /session/reauth/verify
}

// AccountRoutes holds the self-service account adapters, each set only when the user provider
// implements its interface, and mounted under AccountGroup.
type AccountRoutes struct {
	Register             azugo.RequestHandler // POST /account/register (Registerer)
	ChangePassword       azugo.RequestHandler // POST /account/password (PasswordChanger)
	RequestPasswordReset azugo.RequestHandler // POST /account/password/reset (PasswordResetter)
	BeginPasswordReset   azugo.RequestHandler // POST /account/password/reset/begin (PasswordResetter)
	PasswordResetStatus  azugo.RequestHandler // GET /account/password/reset/status (PasswordResetter)
	ResetPassword        azugo.RequestHandler // POST /account/password/reset/confirm (PasswordResetter)
	Security             azugo.RequestHandler // GET /account/security (PasswordHolder, MFA, identity or credential store)
	Profile              azugo.RequestHandler // GET /account/profile (ProfileManager)
	UpdateProfile        azugo.RequestHandler // PUT /account/profile (ProfileManager)
	VerifyContact        azugo.RequestHandler // POST /account/contact/verify (ContactVerification)
	Contacts             azugo.RequestHandler // GET /account/contacts (ContactVerification)
	AddContact           azugo.RequestHandler // POST /account/contacts (ContactVerification)
	PrimaryContact       azugo.RequestHandler // POST /account/contacts/primary (ContactManager)
	RemoveContact        azugo.RequestHandler // POST /account/contacts/remove (ContactManager)
}

// MFARoutes holds the MFA adapters, set only when an MFA store is configured and mounted under
// MFAGroup.
type MFARoutes struct {
	Verify       azugo.RequestHandler // POST /mfa/verify
	Begin        azugo.RequestHandler // POST /mfa/begin
	Resend       azugo.RequestHandler // POST /mfa/resend
	Status       azugo.RequestHandler // GET /mfa/status
	Callback     azugo.RequestHandler // POST /mfa/callback/{method}
	Methods      azugo.RequestHandler // GET /mfa/methods
	Enroll       azugo.RequestHandler // POST /mfa/enroll/{method}
	EnrollFinish azugo.RequestHandler // POST /mfa/enroll/{method}/finish
	EnrollRevoke azugo.RequestHandler // DELETE /mfa/enroll/{method}
	// EnrollmentRevoke removes one enrollment.
	EnrollmentRevoke azugo.RequestHandler // DELETE /mfa/enroll/{method}/{id}
}

// APIKeyRoutes holds the API key adapters, set only when an API key store is configured and
// mounted under APIKeysGroup.
type APIKeyRoutes struct {
	List   azugo.RequestHandler // GET /apikeys
	Create azugo.RequestHandler // POST /apikeys
	Revoke azugo.RequestHandler // DELETE /apikeys/{id}
	Rotate azugo.RequestHandler // POST /apikeys/{id}/rotate
}

// Handler exposes the HTTP adapters over a constructed *auth.Auth as grouped fields.
type Handler struct {
	OIDC     OIDCRoutes
	External ExternalRoutes
	Authn    AuthnRoutes
	Session  SessionRoutes
	Account  AccountRoutes
	MFA      MFARoutes
	APIKeys  APIKeyRoutes

	auth *auth.Auth
	// mountPrefix is the prefix Bind mounted this Handler under.
	mountPrefix string
	// logoutConfirmation renders the page asking the user to confirm a logout.
	logoutConfirmation azugo.RequestHandler
	// endpoints holds the path or absolute URL discovery reports for each endpoint - the
	// default mountPrefix-relative path, or an Option override applied in New.
	endpoints discoveryEndpoints
}

// discoveryEndpoints holds the path (or absolute URL) reported for each discovery endpoint.
type discoveryEndpoints struct {
	Authorize  string
	Token      string
	Userinfo   string
	JWKS       string
	Revoke     string
	Introspect string
	EndSession string
}

// Group identifies a suppressible endpoint group for Bind.
type Group int

const (
	// SessionGroup mounts the /sessions, /session and /steps routes.
	SessionGroup Group = iota
	// AccountGroup mounts the /account/* routes.
	AccountGroup
	// LinkingGroup mounts the account-linking routes (/external/{provider}/link and
	// /external/identities), distinct from the always-on external login redirects.
	LinkingGroup
	// MFAGroup mounts the /mfa/* routes.
	MFAGroup
	// APIKeysGroup mounts the /apikeys routes.
	APIKeysGroup
	// AuthnGroup mounts the passwordless credential routes (/authn/{method}/enroll,
	// /authn/credentials), distinct from the always-on passwordless sign-in.
	AuthnGroup
)

func (g Group) apply(o *bindOptions) {
	o.groupsSet = true
	o.groups = append(o.groups, g)
}

// Option to configure Bind.
type Option interface {
	apply(o *bindOptions)
}

type bindOptions struct {
	groups    []Group
	groupsSet bool

	mountPrefix        *string
	logoutConfirmation azugo.RequestHandler
	authorizeEndpoint  string
	tokenEndpoint      string
	userinfoEndpoint   string
	jwksEndpoint       string
	revokeEndpoint     string
	introspectEndpoint string
	endSessionEndpoint string
	trustedOrigins     []string
}

// OIDC explicitly forces Bind to mount only OIDC routes.
func OIDC() Option {
	return oidcOption{}
}

type oidcOption struct{}

func (oidcOption) apply(o *bindOptions) {
	o.groupsSet = true
}

// MountPrefix sets the prefix used to derive the issuer and default endpoint URLs.
type MountPrefix string

func (o MountPrefix) apply(b *bindOptions) {
	p := string(o)
	b.mountPrefix = &p
}

// TokenEndpoint overrides the token_endpoint URL reported by the discovery document.
type TokenEndpoint string

func (o TokenEndpoint) apply(b *bindOptions) {
	b.tokenEndpoint = string(o)
}

// UserinfoEndpoint overrides the userinfo_endpoint URL reported by the discovery document.
type UserinfoEndpoint string

func (o UserinfoEndpoint) apply(b *bindOptions) {
	b.userinfoEndpoint = string(o)
}

// JWKSEndpoint overrides the jwks_uri URL reported by the discovery document.
type JWKSEndpoint string

func (o JWKSEndpoint) apply(b *bindOptions) {
	b.jwksEndpoint = string(o)
}

// AuthorizeEndpoint overrides the authorization_endpoint URL reported by the discovery
// document.
type AuthorizeEndpoint string

func (o AuthorizeEndpoint) apply(b *bindOptions) {
	b.authorizeEndpoint = string(o)
}

// RevokeEndpoint overrides the revocation_endpoint URL reported by the discovery document.
type RevokeEndpoint string

func (o RevokeEndpoint) apply(b *bindOptions) {
	b.revokeEndpoint = string(o)
}

// IntrospectEndpoint overrides the introspection_endpoint URL reported by the discovery
// document.
type IntrospectEndpoint string

func (o IntrospectEndpoint) apply(b *bindOptions) {
	b.introspectEndpoint = string(o)
}

// LogoutConfirmation supplies the page rendered under Configuration.LogoutPolicy "confirm" when
// a logout arrives without an id_token_hint. The page must post back to the same path.
func LogoutConfirmation(h azugo.RequestHandler) Option {
	return logoutConfirmationOption{h: h}
}

type logoutConfirmationOption struct {
	h azugo.RequestHandler
}

func (o logoutConfirmationOption) apply(b *bindOptions) {
	b.logoutConfirmation = o.h
}

// TrustedOrigins are origins, "scheme://host[:port]", whose pages may call the session-cookie and
// passwordless routes like same-origin ones, such as an SPA on a sibling subdomain.
type TrustedOrigins []string

func (o TrustedOrigins) apply(b *bindOptions) {
	b.trustedOrigins = append(b.trustedOrigins, o...)
}

// EndSessionEndpoint overrides the end_session_endpoint URL reported by the discovery
// document.
type EndSessionEndpoint string

func (o EndSessionEndpoint) apply(b *bindOptions) {
	b.endSessionEndpoint = string(o)
}

// hasAccountSecurity reports whether any AccountSecurity section is configured.
func hasAccountSecurity(a *auth.Auth) bool {
	_, holder := a.Users().(auth.PasswordHolder)

	return holder || a.MFA() != nil || a.Identities() != nil || a.Authn() != nil
}

// supportedGroups calculates supported groups to mount based on implemented stores.
func supportedGroups(a *auth.Auth) []Group {
	groups := []Group{SessionGroup}

	switch a.Users().(type) {
	case auth.Registerer, auth.PasswordChanger, auth.PasswordResetter, auth.ProfileManager, auth.ContactVerifier, auth.ContactManager:
		groups = append(groups, AccountGroup)
	default:
		if hasAccountSecurity(a) {
			groups = append(groups, AccountGroup)
		}
	}

	if a.Identities() != nil {
		groups = append(groups, LinkingGroup)
	}

	if a.MFA() != nil {
		groups = append(groups, MFAGroup)
	}

	if a.APIKeys() != nil {
		groups = append(groups, APIKeysGroup)
	}

	if a.Authn() != nil {
		groups = append(groups, AuthnGroup)
	}

	return groups
}

// New builds the grouped HTTP adapters.
func New(a *auth.Auth, opts ...Option) *Handler {
	var o bindOptions
	for _, opt := range opts {
		opt.apply(&o)
	}

	h := &Handler{
		auth: a,
		endpoints: discoveryEndpoints{
			Authorize:  cmp.Or(o.authorizeEndpoint, "/authorize"),
			Token:      cmp.Or(o.tokenEndpoint, "/token"),
			Userinfo:   cmp.Or(o.userinfoEndpoint, "/userinfo"),
			JWKS:       cmp.Or(o.jwksEndpoint, "/.well-known/jwks.json"),
			Revoke:     cmp.Or(o.revokeEndpoint, "/revoke"),
			Introspect: cmp.Or(o.introspectEndpoint, "/introspect"),
			EndSession: cmp.Or(o.endSessionEndpoint, "/logout"),
		},
	}

	if o.mountPrefix != nil {
		h.mountPrefix = *o.mountPrefix
		a.Cookie.SetMountPath(h.mountPrefix)
	}

	h.logoutConfirmation = o.logoutConfirmation

	// CSRF protection
	cookieCSRF := middleware.CrossOriginCookie(o.trustedOrigins...)
	loginCSRF := azugomw.CrossOriginProtection(azugomw.TrustedOrigins(o.trustedOrigins))

	h.OIDC.Authorize = h.authorize
	h.OIDC.AuthorizeCode = h.authorizeCode
	h.OIDC.Token = h.token
	h.OIDC.Revoke = h.revoke
	h.OIDC.Introspect = h.introspect
	h.OIDC.Discovery = h.discovery
	h.OIDC.UserInfo = h.userInfo
	h.OIDC.Logout = h.logout

	if a.Consent() != nil {
		h.OIDC.Consent = h.consentPrompt
		// It reads only the cookie, so an Authorization header must not lift the check.
		h.OIDC.ResolveConsent = cookieCSRF(loginCSRF(h.resolveConsent))
	}

	h.Authn.Begin = loginCSRF(h.authnBegin)
	h.Authn.Finish = loginCSRF(h.authnFinish)
	h.Authn.LinkFinish = h.authnLinkFinish
	h.Authn.Methods = h.loginMethods

	if a.Authn() != nil {
		h.Authn.Enroll = cookieCSRF(h.authnEnroll)
		h.Authn.EnrollFinish = cookieCSRF(h.authnEnrollFinish)
		h.Authn.Credentials = h.authnCredentials
		h.Authn.RenameCredential = cookieCSRF(h.authnRenameCredential)

		if _, ok := a.Sessions().(session.Lister); ok {
			h.Authn.RevokeCredential = h.authnRevokeCredential
		}
	}

	h.External.Login = h.externalLogin
	h.External.Callback = h.externalCallback
	h.External.LogoutCallback = h.externalLogoutCallback

	if a.Identities() != nil {
		h.External.Link = h.externalLink
		h.External.Identities = h.listIdentities
		h.External.Unlink = h.unlinkIdentity
	}

	// Bind mounts the route and discovery advertises
	// the endpoint based on what is set here.
	if a.Keys() != nil {
		h.OIDC.JWKS = h.jwks
	} else {
		h.endpoints.JWKS = ""
	}

	if a.MFA() != nil {
		h.MFA.Verify = cookieCSRF(h.mfaVerify)
		h.MFA.Begin = cookieCSRF(h.mfaBegin)
		h.MFA.Resend = cookieCSRF(h.mfaResend)
		h.MFA.Status = h.mfaStatus
		h.MFA.Callback = h.mfaCallback
		h.MFA.Methods = h.mfaMethods
		h.MFA.Enroll = cookieCSRF(h.mfaEnroll)
		h.MFA.EnrollFinish = cookieCSRF(h.mfaEnrollFinish)
		h.MFA.EnrollRevoke = h.mfaEnrollRevoke
		h.MFA.EnrollmentRevoke = h.mfaEnrollmentRevoke
	}

	if a.APIKeys() != nil {
		h.APIKeys.List = h.listAPIKeys
		h.APIKeys.Create = cookieCSRF(h.createAPIKey)
		h.APIKeys.Revoke = h.revokeAPIKey
		h.APIKeys.Rotate = cookieCSRF(h.rotateAPIKey)
	}

	h.Session.Get = h.getSession
	h.Session.Delete = h.deleteSession
	h.Session.Activity = cookieCSRF(h.sessionActivity)

	if _, ok := a.Users().(auth.Registerer); ok {
		h.Account.Register = h.register
	}

	if _, ok := a.Users().(auth.PasswordChanger); ok {
		h.Account.ChangePassword = cookieCSRF(h.changePassword)
	}

	if _, ok := a.Users().(auth.PasswordResetter); ok {
		h.Account.RequestPasswordReset = h.requestPasswordReset
		h.Account.BeginPasswordReset = h.beginPasswordReset
		h.Account.PasswordResetStatus = h.passwordResetStatus
		h.Account.ResetPassword = h.resetPassword
	}

	if hasAccountSecurity(a) {
		h.Account.Security = h.security
	}

	if _, ok := a.Users().(auth.ProfileManager); ok {
		h.Account.Profile = h.profile
		h.Account.UpdateProfile = h.updateProfile
	}

	if len(a.ContactChannels()) > 0 {
		h.Account.VerifyContact = h.verifyContact
		h.Account.Contacts = h.contacts
		h.Account.AddContact = cookieCSRF(h.addContact)
	}

	if _, ok := a.Users().(auth.ContactManager); ok {
		h.Account.PrimaryContact = cookieCSRF(h.primaryContact)
		h.Account.RemoveContact = cookieCSRF(h.removeContact)
	}

	if _, ok := a.Sessions().(session.Lister); ok {
		h.Session.List = h.listSessions
		h.Session.Revoke = h.revokeSession
	}

	if len(a.LoginSteps()) > 0 {
		h.Session.ResolveStep = cookieCSRF(h.resolveStep)
	}

	if a.SessionSwitching() {
		h.Session.Switch = cookieCSRF(h.switchSession)
	}

	if a.StepUpEnabled() {
		h.Session.Reauth = cookieCSRF(h.reauth)
		h.Session.ReauthVerify = cookieCSRF(h.reauthVerify)
	}

	return h
}

// Bind mounts routes under prefix on router.
func Bind(r azugo.Router, prefix string, a *auth.Auth, opts ...Option) *Handler {
	var o bindOptions
	for _, opt := range opts {
		opt.apply(&o)
	}

	groups := o.groups
	if !o.groupsSet {
		groups = supportedGroups(a)
	}

	h := New(a, opts...)
	h.mountPrefix = prefix
	a.Cookie.SetMountPath(prefix)
	g := r.Group(prefix)

	g.Get("/.well-known/openid-configuration", h.OIDC.Discovery)

	if h.OIDC.JWKS != nil {
		g.Get("/.well-known/jwks.json", h.OIDC.JWKS)
	}

	g.Use(middleware.SecurityHeaders)
	g.Use(middleware.DPoP(a))

	g.Get("/authorize", h.OIDC.AuthorizeCode)
	g.Post("/authorize", h.OIDC.Authorize)

	if h.OIDC.Consent != nil {
		g.Get("/authorize/consent", h.OIDC.Consent)
		g.Post("/authorize/consent", h.OIDC.ResolveConsent)
	}

	g.Post("/token", h.OIDC.Token)
	g.Post("/revoke", h.OIDC.Revoke)
	g.Post("/introspect", h.OIDC.Introspect)
	g.Get("/userinfo", h.OIDC.UserInfo)
	g.Get("/logout", h.OIDC.Logout)
	g.Post("/logout", h.OIDC.Logout)

	g.Get("/external/{provider}/login", h.External.Login)
	g.Get("/external/{provider}/callback", h.External.Callback)
	g.Get("/external/{provider}/logout/callback", h.External.LogoutCallback)

	g.Post("/authn/{method}/begin", h.Authn.Begin)
	g.Post("/authn/{method}/finish", h.Authn.Finish)
	g.Get("/authn/{method}/finish", h.Authn.LinkFinish)
	g.Get("/methods", h.Authn.Methods)

	for _, group := range groups {
		switch group {
		case SessionGroup:
			g.Get("/session", h.Session.Get)
			g.Delete("/session", h.Session.Delete)
			g.Post("/session/activity", h.Session.Activity)

			if h.Session.List != nil {
				g.Get("/sessions", h.Session.List)
			}

			if h.Session.Revoke != nil {
				g.Delete("/sessions/{id}", h.Session.Revoke)
			}

			if h.Session.ResolveStep != nil {
				g.Post("/steps/{name}", h.Session.ResolveStep)
			}

			if h.Session.Switch != nil {
				g.Post("/session/switch", h.Session.Switch)
			}

			if h.Session.Reauth != nil {
				g.Post("/session/reauth", h.Session.Reauth)
				g.Post("/session/reauth/verify", h.Session.ReauthVerify)
			}
		case AccountGroup:
			if h.Account.Register != nil {
				g.Post("/account/register", h.Account.Register)
			}

			if h.Account.ChangePassword != nil {
				g.Post("/account/password", h.Account.ChangePassword)
			}

			if h.Account.RequestPasswordReset != nil {
				g.Post("/account/password/reset", h.Account.RequestPasswordReset)
				g.Post("/account/password/reset/begin", h.Account.BeginPasswordReset)
				g.Get("/account/password/reset/status", h.Account.PasswordResetStatus)
				g.Post("/account/password/reset/confirm", h.Account.ResetPassword)
			}

			if h.Account.Security != nil {
				g.Get("/account/security", h.Account.Security)
			}

			if h.Account.Profile != nil {
				g.Get("/account/profile", h.Account.Profile)
				g.Put("/account/profile", h.Account.UpdateProfile)
			}

			if h.Account.VerifyContact != nil {
				g.Post("/account/contact/verify", h.Account.VerifyContact)
				g.Get("/account/contacts", h.Account.Contacts)
				g.Post("/account/contacts", h.Account.AddContact)
			}

			if h.Account.PrimaryContact != nil {
				g.Post("/account/contacts/primary", h.Account.PrimaryContact)
				g.Post("/account/contacts/remove", h.Account.RemoveContact)
			}
		case LinkingGroup:
			if h.External.Link == nil {
				continue
			}

			g.Get("/external/{provider}/link", h.External.Link)
			g.Get("/external/identities", h.External.Identities)
			g.Delete("/external/{provider}/identities/{id}", h.External.Unlink)
		case MFAGroup:
			if h.MFA.Verify == nil {
				continue
			}

			g.Post("/mfa/verify", h.MFA.Verify)
			g.Post("/mfa/begin", h.MFA.Begin)
			g.Post("/mfa/resend", h.MFA.Resend)
			g.Get("/mfa/status", h.MFA.Status)
			g.Get("/mfa/methods", h.MFA.Methods)
			g.Post("/mfa/enroll/{method}", h.MFA.Enroll)
			g.Post("/mfa/enroll/{method}/finish", h.MFA.EnrollFinish)
			g.Delete("/mfa/enroll/{method}", h.MFA.EnrollRevoke)
			g.Delete("/mfa/enroll/{method}/{id}", h.MFA.EnrollmentRevoke)
			g.Post("/mfa/callback/{method}", h.MFA.Callback)
		case AuthnGroup:
			if h.Authn.Enroll == nil {
				continue
			}

			g.Post("/authn/{method}/enroll", h.Authn.Enroll)
			g.Post("/authn/{method}/enroll/finish", h.Authn.EnrollFinish)
			g.Get("/authn/credentials", h.Authn.Credentials)
			g.Patch("/authn/{method}/credentials/{id}", h.Authn.RenameCredential)

			if h.Authn.RevokeCredential != nil {
				g.Delete("/authn/{method}/credentials/{id}", h.Authn.RevokeCredential)
			}
		case APIKeysGroup:
			if h.APIKeys.List == nil {
				continue
			}

			g.Get("/apikeys", h.APIKeys.List)
			g.Post("/apikeys", h.APIKeys.Create)
			g.Delete("/apikeys/{id}", h.APIKeys.Revoke)
			g.Post("/apikeys/{id}/rotate", h.APIKeys.Rotate)
		}
	}

	return h
}

// writeLoginResult applies a LoginResult's cookie directive and writes the response shape
// implied by client.ResponseMode.
func (h *Handler) writeLoginResult(ctx *azugo.Context, res auth.LoginResult) {
	h.auth.WriteCookie(ctx, res.Cookie)

	if res.DPoPNonce != "" {
		ctx.Header.Set(dpop.NonceHeaderName, res.DPoPNonce)
	}

	if res.Status != session.StatusActive {
		if res.ReturnTo != "" {
			ctx.Redirect(res.ReturnTo)

			return
		}

		ctx.StatusCode(http.StatusAccepted)
		ctx.JSON(&struct {
			Status      session.Status `json:"status"`
			Step        string         `json:"step,omitempty"`
			StepToken   string         `json:"step_token,omitempty"`
			Available   []string       `json:"available,omitempty"`
			Selected    string         `json:"selected,omitempty"`
			Interaction string         `json:"interaction,omitempty"`
			Data        map[string]any `json:"data,omitempty"`
		}{
			Status:      res.Status,
			Step:        res.Step,
			StepToken:   res.StepToken,
			Available:   res.Available,
			Selected:    res.Selected,
			Interaction: res.Interaction,
			Data:        res.Data,
		})

		return
	}

	switch {
	case res.AccessToken != "":
		// RFC 6749 §5.1 access token response body.
		ctx.JSON(&struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
			ExpiresIn   int    `json:"expires_in"`
			IDToken     string `json:"id_token,omitempty"`
		}{AccessToken: res.AccessToken, TokenType: res.TokenType, ExpiresIn: res.ExpiresIn, IDToken: res.IDToken})
	case res.ReturnTo != "":
		ctx.Redirect(res.ReturnTo)
	default:
		ctx.StatusCode(http.StatusNoContent)
	}
}

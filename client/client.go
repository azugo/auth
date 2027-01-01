// Package client defines the OAuth client model and the Registry that resolves client
// metadata.
package client

import (
	"context"
	"slices"

	"azugo.io/core/paginator"
)

// AuthMethodPassword is the method name for internal username/password login.
const AuthMethodPassword = "password"

// GrantTypeAuthorizationCode is the RFC 6749 grant_type value for the authorization code grant.
const GrantTypeAuthorizationCode = "authorization_code"

// GrantTypeClientCredentials is the RFC 6749 grant_type value for the client credentials grant.
const GrantTypeClientCredentials = "client_credentials"

// GrantTypePassword is the RFC 6749 grant_type value for the password grant.
const GrantTypePassword = "password"

// AccessTokenType controls which kind of access token is issued to a client.
type AccessTokenType string

const (
	// AccessTokenTypeIntrospect issues an encrypted PASETO v4.local token containing only
	// {sid, jti, iat, exp}, validated via the session store on every request.
	// Default for all clients.
	AccessTokenTypeIntrospect AccessTokenType = "introspect"
	// AccessTokenTypeJWT issues a signed JWT with standard OIDC claims, validated by signature
	// only. Requires a KeyProvider.
	AccessTokenTypeJWT AccessTokenType = "jwt"
)

// TokenEndpointAuthMethod declares how a client authenticates at the token endpoint. Aligns
// with the OIDC token_endpoint_auth_method registration parameter.
type TokenEndpointAuthMethod string

// Registered OIDC token_endpoint_auth_method values.
const (
	TokenEndpointAuthNone         TokenEndpointAuthMethod = "none"          // public client - no secret
	TokenEndpointAuthClientSecret TokenEndpointAuthMethod = "client_secret" // shared secret (PHC-hashed)
	//nolint:gosec
	TokenEndpointAuthPrivateKeyJWT TokenEndpointAuthMethod = "private_key_jwt"
)

// ResponseMode controls the token response shape for a client (SPA vs SSR).
type ResponseMode string

// ResponseMode values.
const (
	ResponseModeJSON     ResponseMode = "json"     // SPA/API: return tokens in JSON body
	ResponseModeRedirect ResponseMode = "redirect" // SSR: Set-Cookie + redirect
	ResponseModeCookie   ResponseMode = "cookie"   // SSR: Set-Cookie only, 204 No Content
)

// MFAPolicy declares whether MFA is required for a client.
type MFAPolicy string

// MFAPolicy values.
const (
	MFAPolicyDisabled MFAPolicy = "disabled" // MFA never required (default)
	MFAPolicyOptional MFAPolicy = "optional" // MFA used if the user is enrolled
	MFAPolicyRequired MFAPolicy = "required" // MFA always required; onboarding if not enrolled
)

// DPoPPolicy declares how a client's access tokens are bound to its DPoP key (RFC 9449).
type DPoPPolicy string

// DPoPPolicy values.
const (
	DPoPPolicyOptional DPoPPolicy = ""         // a DPoP proof binds the token when sent (default)
	DPoPPolicyRequired DPoPPolicy = "required" // a DPoP proof is mandatory
	DPoPPolicyNonce    DPoPPolicy = "nonce"    // a DPoP proof with a current server nonce is mandatory
)

// RegistrationPolicy declares whether a client may self-register users and what follows.
type RegistrationPolicy string

// RegistrationPolicy values.
const (
	RegistrationPolicyDisabled     RegistrationPolicy = ""              // no self-registration (default)
	RegistrationPolicyRequireLogin RegistrationPolicy = "require_login" // account created; the user then logs in normally
	RegistrationPolicySignIn       RegistrationPolicy = "sign_in"       // account created and signed in at once, like a password login
)

// AllowsRegistration reports whether p is a known policy that lets users self-register.
func (p RegistrationPolicy) AllowsRegistration() bool {
	return p == RegistrationPolicyRequireLogin || p == RegistrationPolicySignIn
}

// TrustLevel declares how much the deployment trusts a client.
type TrustLevel string

// TrustLevel values.
const (
	TrustLevelFirstParty TrustLevel = ""            // your own app; no consent (default)
	TrustLevelTrusted    TrustLevel = "trusted"     // a server-side client you operate; no consent
	TrustLevelThirdParty TrustLevel = "third_party" // a client you do not control; users must consent to it
)

// Client is the registered OAuth client metadata.
type Client struct {
	ID           string
	Name         string
	SecretHash   string // PHC-encoded; required when TokenEndpointAuthMethod = client_secret
	PublicKey    string // PEM; required when TokenEndpointAuthMethod = private_key_jwt
	GrantTypes   []string
	Scopes       []string
	RedirectURIs []string
	TrustLevel   TrustLevel
	Public       bool // true = public client; no client secret required
	// AllowNoPrompt permits prompt=none (silent re-auth) at GET /authorize.
	AllowNoPrompt bool
	RequirePKCE   bool // true for public clients
	DPoPPolicy    DPoPPolicy
	ResponseMode  ResponseMode
	// StepRedirectURI is the local path a ResponseModeRedirect client is sent to while a login
	// step (MFA, password change, app gate) is pending.
	StepRedirectURI         string
	AccessTokenType         AccessTokenType
	TokenEndpointAuthMethod TokenEndpointAuthMethod // how this client authenticates at /token
	// IDTokenSignedResponseAlg is the OIDC id_token_signed_response_alg registration
	// parameter.
	IDTokenSignedResponseAlg string
	MFAPolicy                MFAPolicy
	RegistrationPolicy       RegistrationPolicy
	// AllowedMFAMethods restricts which registered MFA drivers are offered. Empty = all.
	AllowedMFAMethods []string
	// AllowedPasswordResetMethods restricts which reset methods are offered. Empty = all.
	AllowedPasswordResetMethods []string
	// AllowedAuthMethods restricts which auth methods are permitted. Empty = all.
	// Use AuthMethodPassword for internal login; use the provider name for external ones.
	AllowedAuthMethods []string
	DefaultACR         string // acr applied when the request omits acr_values
	// MinACR that is always forced to at least this level.
	MinACR string
	// AllowedACRValues whitelists the acr values the client may request. Empty = any configured.
	AllowedACRValues []string
	// FederatedLogout, if true, chains GET /logout to the IdP's end_session_endpoint for
	// externally-authenticated sessions if supported.
	FederatedLogout bool
	// PostLogoutRedirectURIs is the exact-match allowlist for post_logout_redirect_uri.
	PostLogoutRedirectURIs []string
	// ContextClaims lists the Session.Context keys released to this client in the id_token and
	// /userinfo when the session belongs to another client; its own sessions release them all.
	ContextClaims []string
}

// AuthMethodAllowed returns true when method is a permitted primary auth method for this
// client.
func (c *Client) AuthMethodAllowed(method string) bool {
	return len(c.AllowedAuthMethods) == 0 || slices.Contains(c.AllowedAuthMethods, method)
}

// ThirdParty reports whether users must consent to the client; an unknown trust level fails closed.
func (c *Client) ThirdParty() bool {
	return c.TrustLevel != TrustLevelFirstParty && c.TrustLevel != TrustLevelTrusted
}

// SignInAllowed reports whether the client may sign users in itself with method; a third-party
// client gets its users only through GET /authorize.
func (c *Client) SignInAllowed(method string) bool {
	return !c.ThirdParty() && c.AuthMethodAllowed(method)
}

// GrantTypeAllowed returns true when grantType is one of this client's registered GrantTypes.
func (c *Client) GrantTypeAllowed(grantType string) bool {
	return slices.Contains(c.GrantTypes, grantType)
}

// AuthMethod returns the effective token endpoint authentication method.
func (c *Client) AuthMethod() TokenEndpointAuthMethod {
	switch {
	case c.TokenEndpointAuthMethod != "":
		return c.TokenEndpointAuthMethod
	case c.SecretHash != "" && c.PublicKey != "":
		return ""
	case c.SecretHash != "":
		return TokenEndpointAuthClientSecret
	case c.PublicKey != "":
		return TokenEndpointAuthPrivateKeyJWT
	default:
		return TokenEndpointAuthNone
	}
}

// Confidential returns true when the client authenticates at the token endpoint.
func (c *Client) Confidential() bool {
	m := c.AuthMethod()

	return !c.Public && m != TokenEndpointAuthNone && m != ""
}

// Registry provides OAuth client metadata.
type Registry interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
}

// Lister is an optional Registry extension listing the registered clients, for the admin surface
// and so auth.New can refuse a misconfigured one.
type Lister interface {
	// ListClients returns the registered clients; a nil page returns all of them.
	ListClients(ctx context.Context, page *paginator.Paginator) (clients []*Client, pages *paginator.Paginator, err error)
}

// DPoPRequired reports whether the client gets only DPoP-bound tokens; an unknown policy fails closed.
func (c *Client) DPoPRequired() bool {
	return c.DPoPPolicy != DPoPPolicyOptional
}

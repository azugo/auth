package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/consent"
	"azugo.io/core/password"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// flakyConsents fails its lookups once down.
type flakyConsents struct {
	consent.Store
	down bool
}

func (s *flakyConsents) Lookup(ctx context.Context, userID, clientID string) (*consent.Grant, error) {
	if s.down {
		return nil, errors.New("connection refused")
	}

	return s.Store.Lookup(ctx, userID, clientID)
}

func TestAuthMiddlewareThirdPartyClient(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig()
	cfg.ConsentURI = "/consent"

	consents := &flakyConsents{Store: consent.NewMemoryStore()}
	a := newTestAuthWithConfig(t, cfg, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword}, AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}, auth.KeyProvider(jwtKeys(t)), auth.ConsentStore(consents))

	registry, _ := a.Clients().(*client.MemoryRegistry)
	registry.Add(&client.Client{
		ID: "web", GrantTypes: []string{client.GrantTypeAuthorizationCode}, RedirectURIs: []string{"https://web.example/callback"}, Public: true,
		ResponseMode: client.ResponseModeJSON, AccessTokenType: client.AccessTokenTypeJWT, TrustLevel: client.TrustLevelThirdParty,
	})

	cookie := loginFor(t, a, "spa").Cookie.Value
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))

	res, err := a.Authorize(ctx, auth.AuthorizeRequest{
		ResponseType: "code", ClientID: "web", RedirectURI: "https://web.example/callback", Scope: "openid", SessionToken: cookie,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256",
	})
	qt.Assert(t, qt.IsNil(err))

	_, handle, _ := strings.Cut(res.Redirect, "consent=")
	res, err = a.ResolveConsent(ctx, auth.ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	u, err := url.Parse(res.Redirect)
	qt.Assert(t, qt.IsNil(err))

	tok, err := a.AuthorizationCodeGrant(ctx, auth.AuthorizationCodeGrantRequest{
		Credentials: auth.ClientCredentials{ClientID: "web"}, Code: u.Query().Get("code"), RedirectURI: "https://web.example/callback", CodeVerifier: verifier,
	})
	qt.Assert(t, qt.IsNil(err))

	for name, tt := range map[string]struct {
		opts []AuthOption
		want string
	}{
		"default":        {nil, "anonymous"},
		"allowed":        {[]AuthOption{ThirdPartyClients()}, "u1"},
		"audience":       {[]AuthOption{Audience("web")}, "u1"},
		"other audience": {[]AuthOption{ThirdPartyClients(), Audience("spa")}, "anonymous"},
	} {
		qt.Check(t, qt.Equals(authorizedAs(t, a, tok.AccessToken, tt.opts...), tt.want), qt.Commentf("%s", name))
	}

	// An outage does not make the token look invalid.
	consents.down = true

	_, err = a.UserInfoClaims(ctx, tok.AccessToken)
	oe, ok := errors.AsType[*auth.OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.StatusCode(), 500))
	qt.Check(t, qt.Equals(authorizedStatus(t, a, tok.AccessToken, ThirdPartyClients()), 500))

	consents.down = false

	qt.Assert(t, qt.IsNil(a.Consent().Revoke(ctx, "u1", "web")))
	qt.Check(t, qt.Equals(authorizedAs(t, a, tok.AccessToken, ThirdPartyClients()), "anonymous"))
}

func TestAuthMiddlewareRefusesTokensFromBeforeThirdParty(t *testing.T) {
	for name, typ := range map[string]client.AccessTokenType{"opaque": client.AccessTokenTypeIntrospect, "jwt": client.AccessTokenTypeJWT} {
		cl := client.Client{
			ID: "web", GrantTypes: []string{client.GrantTypePassword}, AccessTokenType: typ,
			AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
		}

		// No consent store is needed for the check.
		a := newTestAuth(t, &cl, auth.KeyProvider(jwtKeys(t)))
		tok := loginFor(t, a, "web").AccessToken
		qt.Check(t, qt.Equals(authorizedAs(t, a, tok), "u1"), qt.Commentf("%s", name))

		partner := cl
		partner.TrustLevel = client.TrustLevelThirdParty
		registry, _ := a.Clients().(*client.MemoryRegistry)
		registry.Add(&partner)

		qt.Check(t, qt.Equals(authorizedAs(t, a, tok), "anonymous"), qt.Commentf("%s", name))
		qt.Check(t, qt.Equals(authorizedAs(t, a, tok, ThirdPartyClients()), "anonymous"), qt.Commentf("%s", name))
	}
}

// flakyRegistry fails its lookups once down.
type flakyRegistry struct {
	client.Registry
	down bool
}

func (r *flakyRegistry) GetClient(ctx context.Context, id string) (*client.Client, error) {
	if r.down {
		return nil, errors.New("connection refused")
	}

	return r.Registry.GetClient(ctx, id)
}

func TestAuthMiddlewareReportsRegistryOutage(t *testing.T) {
	cl := &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword}, AccessTokenType: client.AccessTokenTypeJWT,
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}
	registry := &flakyRegistry{Registry: client.NewMemoryRegistry(cl)}
	a := newTestAuthWithRegistry(t, testConfig(), registry, auth.KeyProvider(jwtKeys(t)))
	tok := loginFor(t, a, "spa").AccessToken
	registry.down = true

	qt.Check(t, qt.Equals(authorizedStatus(t, a, tok), 500))
}

func TestAuthMiddlewareAcceptsThirdPartyClientItself(t *testing.T) {
	hash, err := password.Hash("s3cret")
	qt.Assert(t, qt.IsNil(err))

	a := newTestAuth(t, &client.Client{
		ID: "job", SecretHash: hash, TokenEndpointAuthMethod: client.TokenEndpointAuthClientSecret, GrantTypes: []string{client.GrantTypeClientCredentials}, TrustLevel: client.TrustLevelThirdParty,
		AccessTokenType: client.AccessTokenTypeJWT,
	}, auth.KeyProvider(jwtKeys(t)), auth.ConsentStore(consent.NewMemoryStore()))

	res, err := a.ClientCredentialsGrant(context.Background(), auth.ClientCredentialsGrantRequest{Credentials: auth.ClientCredentials{ClientID: "job", Secret: "s3cret"}})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(authorizedAs(t, a, res.AccessToken), "anonymous")))
}

// authorizedAs returns the user a route behind Auth sees for tok.
func authorizedAs(t *testing.T, a *auth.Auth, tok string, opts ...AuthOption) string {
	t.Helper()

	app := newTestApp(t)
	app.Use(Auth(a, opts...))
	app.Get("/", func(ctx *azugo.Context) {
		if ctx.User().Authorized() {
			ctx.Text(ctx.User().ID())

			return
		}

		ctx.Text("anonymous")
	})

	tc := app.TestClient()

	resp, err := tc.Get("/", tc.WithHeader("Authorization", "Bearer "+tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))

	return string(resp.Body())
}

// authorizedStatus returns the status a route behind Auth answers tok with.
func authorizedStatus(t *testing.T, a *auth.Auth, tok string, opts ...AuthOption) int {
	t.Helper()

	app := newTestApp(t)
	app.Use(Auth(a, opts...))
	app.Get("/", func(ctx *azugo.Context) { ctx.Text("reached") })

	tc := app.TestClient()

	resp, err := tc.Get("/", tc.WithHeader("Authorization", "Bearer "+tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))

	return resp.StatusCode()
}

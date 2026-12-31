package routes

import (
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/authn"
	_ "azugo.io/auth/authn/passkey"
	"azugo.io/auth/client"
	"azugo.io/auth/internal/passkeytest"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

type credentialBody struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	Label  string `json:"label"`
}

type challengeBody struct {
	State       string         `json:"state"`
	Interaction string         `json:"interaction"`
	Data        map[string]any `json:"data"`
}

// passkeyTestAuth builds an Auth with the passkey driver configured over a memory store.
func passkeyTestAuth(t *testing.T) *auth.Auth {
	t.Helper()

	a := newTestAuthWithOpts(t, session.NewMemoryStore(), []auth.Option{auth.AuthenticatorStore(authn.NewMemoryStore())}, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword, "passkey"}, ResponseMode: client.ResponseModeJSON,
	}, &client.Client{
		ID: "plain", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})
	a.Config().Authenticators = []auth.AuthenticatorConfig{{Name: "passkey", Driver: "passkey", Config: map[string]string{
		"rp_id": passkeytest.RPID, "origins": passkeytest.Origin, "label": "Passkey",
	}}}

	return a
}

// enrollPasskey enrolls d for the bearer over HTTP and returns the stored credential.
func enrollPasskey(t *testing.T, tc *azugo.TestClient, bearer azugo.TestClientOption, d *passkeytest.Device, label string) credentialBody {
	t.Helper()

	resp, err := tc.Post("/auth/authn/passkey/enroll", nil, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	begin := decodeJSON[challengeBody](t, resp)
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.PostJSON("/auth/authn/passkey/enroll/finish", map[string]any{
		"state": begin.State, "label": label, "response": d.Create(t, begin.Data, passkeytest.Origin),
	}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	defer fasthttp.ReleaseResponse(resp)

	return decodeJSON[credentialBody](t, resp)
}

func TestPasskeyRoutesEndToEnd(t *testing.T) {
	a := passkeyTestAuth(t)
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()
	login := loginFor(t, a, "spa")
	bearer := tc.WithHeader("Authorization", "Bearer "+login.AccessToken)
	d := passkeytest.NewDevice(t)

	cred := enrollPasskey(t, tc, bearer, d, "laptop")
	qt.Check(t, qt.Equals(cred.ID, passkeytest.B64(d.ID)))
	qt.Check(t, qt.Equals(cred.Method, "passkey"))
	qt.Check(t, qt.Equals(cred.Label, "laptop"))

	list := func(query string) []credentialBody {
		t.Helper()

		resp, err := tc.Get("/auth/authn/credentials"+query, bearer)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

		defer fasthttp.ReleaseResponse(resp)

		return decodeJSON[[]credentialBody](t, resp)
	}

	qt.Assert(t, qt.HasLen(list(""), 1))
	qt.Check(t, qt.HasLen(list("?method=other"), 0))

	resp, err := tc.Get("/auth/account/security", bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	sec := decodeJSON[struct {
		Passwordless []credentialBody `json:"passwordless"`
	}](t, resp)
	fasthttp.ReleaseResponse(resp)

	qt.Assert(t, qt.HasLen(sec.Passwordless, 1))
	qt.Check(t, qt.Equals(sec.Passwordless[0].ID, cred.ID))

	// The passkey signs in a browser that holds no session, without naming the user.
	browser := app.TestClient()

	resp, err = browser.PostJSON("/auth/authn/passkey/begin", map[string]any{"client_id": "spa"}, sameOrigin(browser))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	begin := decodeJSON[challengeBody](t, resp)
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(begin.Interaction, "webauthn"))

	resp, err = browser.PostJSON("/auth/authn/passkey/finish", map[string]any{"state": begin.State, "response": d.Get(t, begin.Data, passkeytest.Origin)}, sameOrigin(browser))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	tokens := decodeJSON[struct {
		AccessToken string `json:"access_token"`
	}](t, resp)
	fasthttp.ReleaseResponse(resp)

	signedIn := browser.WithHeader("Authorization", "Bearer "+tokens.AccessToken)

	resp, err = browser.Get("/auth/session", signedIn)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 200))
	fasthttp.ReleaseResponse(resp)

	// Renaming keeps the session; removing the passkey ends the session it started.
	resp, err = tc.PatchJSON("/auth/authn/passkey/credentials/"+cred.ID, map[string]any{"label": "desk"}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(list("")[0].Label, "desk"))

	resp, err = tc.Delete("/auth/authn/passkey/credentials/"+cred.ID, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.HasLen(list(""), 0))

	resp, err = browser.Get("/auth/session", signedIn)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 401))
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Delete("/auth/authn/passkey/credentials/"+cred.ID, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
	fasthttp.ReleaseResponse(resp)
}

func TestPasskeyEnrollRefusals(t *testing.T) {
	a := passkeyTestAuth(t)
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()
	login := loginFor(t, a, "spa")

	// No session.
	resp, err := tc.Post("/auth/authn/passkey/enroll", nil, sameOrigin(tc))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 401))
	fasthttp.ReleaseResponse(resp)

	// A page of another site riding the session cookie.
	resp, err = tc.Post("/auth/authn/passkey/enroll", nil, tc.WithCookie(a.Config().CookieName, login.Cookie.Value), tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 403))
	fasthttp.ReleaseResponse(resp)

	// A client that may not sign in with passkeys.
	plain := loginFor(t, a, "plain")

	resp, err = tc.Post("/auth/authn/passkey/enroll", nil, tc.WithHeader("Authorization", "Bearer "+plain.AccessToken))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
	fasthttp.ReleaseResponse(resp)

	// An attestation made for another site.
	bearer := tc.WithHeader("Authorization", "Bearer "+login.AccessToken)

	resp, err = tc.Post("/auth/authn/passkey/enroll", nil, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	begin := decodeJSON[challengeBody](t, resp)
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.PostJSON("/auth/authn/passkey/enroll/finish", map[string]any{
		"state": begin.State, "response": passkeytest.NewDevice(t).Create(t, begin.Data, "https://evil.example"),
	}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 400))
	fasthttp.ReleaseResponse(resp)
}

func TestCredentialRoutesNeedAStore(t *testing.T) {
	a := newTestAuth(t, session.NewMemoryStore(), &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})
	app := newTestApp(t)
	h := Bind(app, "/auth", a)

	qt.Check(t, qt.IsNil(h.Authn.Enroll))
	qt.Check(t, qt.IsNil(h.Authn.Credentials))

	tc := app.TestClient()

	resp, err := tc.Get("/auth/authn/credentials", tc.WithHeader("Authorization", "Bearer "+loginFor(t, a, "spa").AccessToken))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
	fasthttp.ReleaseResponse(resp)
}

func TestLoginMethodsRoute(t *testing.T) {
	a := passkeyTestAuth(t)
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	type method struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Display struct {
			Label string `json:"label"`
		} `json:"display"`
		BeginURL    string `json:"begin_url"`
		Interaction string `json:"interaction"`
	}

	type body struct {
		Password       bool     `json:"password"`
		Providers      []method `json:"providers"`
		Authenticators []method `json:"authenticators"`
	}

	resp, err := tc.Get("/auth/methods?client_id=spa")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	out := decodeJSON[body](t, resp)
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.IsTrue(out.Password))
	qt.Check(t, qt.HasLen(out.Providers, 0))
	qt.Assert(t, qt.HasLen(out.Authenticators, 1))
	qt.Check(t, qt.Equals(out.Authenticators[0].Name, "passkey"))
	qt.Check(t, qt.Equals(out.Authenticators[0].Type, "passwordless"))
	qt.Check(t, qt.Equals(out.Authenticators[0].Display.Label, "Passkey"))
	qt.Check(t, qt.Equals(out.Authenticators[0].Interaction, "webauthn"))
	qt.Check(t, qt.Equals(out.Authenticators[0].BeginURL, "https://issuer.example/authn/passkey/begin"))

	// The list is read live and filtered by the client.
	resp, err = tc.Get("/auth/methods?client_id=plain")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	out = decodeJSON[body](t, resp)
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.IsTrue(out.Password))
	qt.Check(t, qt.HasLen(out.Authenticators, 0))

	a.Config().Authenticators = nil

	resp, err = tc.Get("/auth/methods?client_id=spa")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	out = decodeJSON[body](t, resp)
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.HasLen(out.Authenticators, 0))

	for _, query := range []string{"", "?client_id=nope"} {
		resp, err = tc.Get("/auth/methods" + query)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), 400))
		fasthttp.ReleaseResponse(resp)
	}
}

func TestChangePasswordFormRevokesCredentials(t *testing.T) {
	store := authn.NewMemoryStore()
	a, _ := accountTestAuth(t, apiKeySPA(), auth.AuthenticatorStore(store))
	login := loginFor(t, a, "spa")

	_, sess, err := a.IntrospectToken(t.Context(), login.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(store.Create(t.Context(), &authn.Credential{ID: "k1", UserID: sess.UserID, Method: "passkey"})))

	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()
	bearer := tc.WithHeader("Authorization", "Bearer "+login.AccessToken)

	resp, err := tc.PostForm("/auth/account/password", map[string]any{"client_id": "spa", "current_password": "right", "new_password": "other123", "revoke_credentials": "false"}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	left, err := store.List(t.Context(), sess.UserID)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 1))

	resp, err = tc.PostForm("/auth/account/password", map[string]any{"client_id": "spa", "current_password": "other123", "new_password": "third123", "revoke_credentials": "on"}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	left, err = store.List(t.Context(), sess.UserID)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))
}

func TestReauthWithPasskeyOverHTTP(t *testing.T) {
	a := passkeyTestAuth(t)
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()
	d := passkeytest.NewDevice(t)

	enrollPasskey(t, tc, tc.WithHeader("Authorization", "Bearer "+loginFor(t, a, "spa").AccessToken), d, "laptop")

	login := loginFor(t, a, "spa")
	bearer := tc.WithHeader("Authorization", "Bearer "+login.AccessToken)

	_, sess, err := a.IntrospectToken(t.Context(), login.AccessToken)
	qt.Assert(t, qt.IsNil(err))

	sess.AuthTime = time.Now().Add(-time.Hour)
	qt.Assert(t, qt.IsNil(a.Sessions().Update(t.Context(), sess)))

	resp, err := tc.PostJSON("/auth/session/reauth", map[string]any{"action": auth.ActionEnrollAuthenticator, "method": "passkey"}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	begin := decodeJSON[challengeBody](t, resp)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(begin.Interaction, "webauthn"))

	resp, err = tc.PostJSON("/auth/session/reauth/verify", map[string]any{"response": d.Get(t, begin.Data, passkeytest.Origin)}, bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	_, err = a.RequireStepUp(t.Context(), login.AccessToken, auth.ActionEnrollAuthenticator)
	qt.Check(t, qt.IsNil(err))
}

package admin

import (
	"context"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// cookieClient is a first-party client whose logins answer with the session cookie.
func cookieClient() *client.Client {
	return &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	}
}

// bindCookieAdmin mounts the admin endpoints of a with the session cookie accepted and returns
// the test client with root's session cookie.
func bindCookieAdmin(t *testing.T, a *auth.Auth, opts ...BindOption) (*azugo.TestClient, azugo.TestClientOption) {
	t.Helper()

	adm, err := New(a)
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	Bind(app, "/admin", adm, Scope("admin"), opts...)

	res, err := a.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "ssr"}, Username: "root", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(res.Cookie))

	tc := app.TestClient()

	return tc, tc.WithCookie("__Host-"+a.Config().CookieName, res.Cookie.Value)
}

func TestBindSessionCookie(t *testing.T) {
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient(), cookieClient()))
	tc, cookie := bindCookieAdmin(t, a, SessionCookie())

	resp, err := tc.Get("/admin/users", cookie, tc.WithHeader("Sec-Fetch-Site", "same-origin"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 200))

	// A read the browser does not prove same-origin is refused too.
	resp1, err := tc.Get("/admin/users", cookie)
	defer fasthttp.ReleaseResponse(resp1)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp1.StatusCode(), 403))

	// A change another site's page sends with the cookie is refused.
	resp2, err := tc.Post("/admin/users/alice/disable", nil, cookie, tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 403))

	resp3, err := tc.Post("/admin/users/alice/disable", nil, cookie, tc.WithHeader("Sec-Fetch-Site", "same-origin"))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 204))

	// A bearer token from another origin is no forgery.
	tok := login(t, operator(t, a), "root")

	resp4, err := tc.Post("/admin/users/alice/enable", nil, bearer(tc, tok), tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	defer fasthttp.ReleaseResponse(resp4)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp4.StatusCode(), 204))
}

func TestBindIgnoresCookieByDefault(t *testing.T) {
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient(), cookieClient()))
	tc, cookie := bindCookieAdmin(t, a)

	resp, err := tc.Get("/admin/users", cookie)
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 401))
}

func TestAuthorizeAppliesStepUp(t *testing.T) {
	var asked []string

	policy := auth.StepUpPolicyFunc(func(_ context.Context, _ *session.Session, action string) (auth.StepUpRequirement, bool) {
		asked = append(asked, action)

		return auth.StepUpRequirement{MFA: true}, action == StepUpPrefix+string(ActionDisableUser)
	})

	op, _ := newTestOperator(t, auth.StepUp(policy))
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")

	// An action the policy leaves alone passes.
	resp, err := tc.Get("/admin/users", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 200))

	// One it guards needs the session to meet it.
	resp2, err := tc.Post("/admin/users/alice/disable", nil, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 401))
	qt.Check(t, qt.StringContains(string(resp2.Body()), string(auth.ErrCodeInsufficientUserAuthentication)))

	qt.Check(t, qt.DeepEquals(asked, []string{"admin.users.list", "admin.users.disable"}))
}

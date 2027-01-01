package routes

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/url"
	"strings"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/consent"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
	"github.com/valyala/fasthttp"
)

func TestConsentEndpoints(t *testing.T) {
	priv, pub := genRSAPEM(t)
	portal, web := grantsTestClients()
	a := newTestAuthWithOpts(t, session.NewMemoryStore(), []auth.Option{auth.ConsentStore(consent.NewMemoryStore()), auth.KeyProvider(mustKeyProvider(t, priv, pub))}, portal, web)
	a.Config().ConsentURI = "/consent"

	web.TrustLevel = client.TrustLevelThirdParty
	web.AccessTokenType = client.AccessTokenTypeJWT

	registry, _ := a.Clients().(*client.MemoryRegistry)
	registry.Add(web)

	cookie := loginFor(t, a, "spa").Cookie.Value

	app := newTestApp(t)
	// The flow is part of the protocol, so it is mounted with every selection of groups.
	Bind(app, "/auth", a, OIDC())

	tc := app.TestClient()
	withCookie := tc.WithHeader("Cookie", "__Secure-session="+cookie)
	sameOrigin := tc.WithHeader("Sec-Fetch-Site", "same-origin")

	ask := func() string {
		resp, err := tc.Get("/auth/authorize?response_type=code&client_id=web&redirect_uri="+url.QueryEscape("https://web.example/callback")+
			"&scope=openid+email&state=xyz&code_challenge="+pkceChallenge+"&code_challenge_method=S256", withCookie)
		defer fasthttp.ReleaseResponse(resp)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), 302))

		_, handle, ok := strings.Cut(string(resp.Header.Peek("Location")), "/consent?consent=")
		qt.Assert(t, qt.IsTrue(ok), qt.Commentf("%s", resp.Header.Peek("Location")))

		return handle
	}

	handle := ask()

	resp, err := tc.Get("/auth/authorize/consent?consent="+handle, withCookie)
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))
	qt.Check(t, qt.JSONEquals(resp.Body(), map[string]any{
		"client_id": "web", "redirect_uri": "https://web.example/callback",
		"scopes": []any{
			map[string]any{"name": "openid", "claims": []any{"sub"}},
			map[string]any{"name": "email", "claims": []any{"email", "email_verified"}},
		},
	}))

	// Without the session cookie there is nothing to see.
	anon, err := tc.Get("/auth/authorize/consent?consent=" + handle)
	defer fasthttp.ReleaseResponse(anon)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(anon.StatusCode(), 401))

	body := map[string]any{"consent": handle, "approve": true, "scopes": []string{"openid"}}

	// Another site cannot answer for the user.
	cross, err := tc.PostJSON("/auth/authorize/consent", body, withCookie, tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	defer fasthttp.ReleaseResponse(cross)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(cross.StatusCode(), 403))

	approved, err := tc.PostJSON("/auth/authorize/consent", body, withCookie, sameOrigin)
	defer fasthttp.ReleaseResponse(approved)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(approved.StatusCode(), 200))

	var out struct {
		RedirectTo string `json:"redirect_to"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(approved.Body(), &out)))
	qt.Check(t, qt.StringContains(out.RedirectTo, "https://web.example/callback?code="))

	// A plain form is redirected; without approve it denies.
	denied, err := tc.PostForm("/auth/authorize/consent", map[string]any{"consent": ask()}, withCookie, sameOrigin)
	defer fasthttp.ReleaseResponse(denied)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(denied.StatusCode(), 303))
	qt.Check(t, qt.StringContains(string(denied.Header.Peek("Location")), "error=access_denied"))

	form, err := tc.PostForm("/auth/authorize/consent", map[string]any{"consent": ask(), "approve": "true", "scope": "openid email"}, withCookie, sameOrigin)
	defer fasthttp.ReleaseResponse(form)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(form.StatusCode(), 303))
	qt.Check(t, qt.StringContains(string(form.Header.Peek("Location")), "https://web.example/callback?code="))

	// An Authorization header does not lift the cross-site check.
	lifted, err := tc.PostForm("/auth/authorize/consent", map[string]any{"consent": ask()}, withCookie, tc.WithHeader("Sec-Fetch-Site", "cross-site"), tc.WithHeader("Authorization", "Bearer x"))
	defer fasthttp.ReleaseResponse(lifted)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(lifted.StatusCode(), 403))

	// So is a multipart one, with a field per ticked scope.
	var upload bytes.Buffer

	w := multipart.NewWriter(&upload)
	for _, f := range [][2]string{{"consent", ask()}, {"approve", "on"}, {"scope", "openid"}, {"scope", "email"}} {
		qt.Assert(t, qt.IsNil(w.WriteField(f[0], f[1])))
	}

	qt.Assert(t, qt.IsNil(w.Close()))

	multi, err := tc.Post("/auth/authorize/consent", upload.Bytes(), withCookie, sameOrigin, tc.WithHeader("Content-Type", w.FormDataContentType()))
	defer fasthttp.ReleaseResponse(multi)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(multi.StatusCode(), 303))
	qt.Check(t, qt.StringContains(string(multi.Header.Peek("Location")), "https://web.example/callback?code="))
}

func TestConsentEndpointsNeedAStore(t *testing.T) {
	portal, web := grantsTestClients()
	h := New(newTestAuth(t, session.NewMemoryStore(), portal, web))
	qt.Check(t, qt.IsNil(h.OIDC.Consent))
	qt.Check(t, qt.IsNil(h.OIDC.ResolveConsent))
}

// newConsentTestAuth returns an Auth with the third-party client "web" allowed scopes, and a session cookie.
func newConsentTestAuth(t *testing.T, scopes ...string) (*auth.Auth, string) {
	t.Helper()

	priv, pub := genRSAPEM(t)
	portal, web := grantsTestClients()
	a := newTestAuthWithOpts(t, session.NewMemoryStore(), []auth.Option{auth.ConsentStore(consent.NewMemoryStore()), auth.KeyProvider(mustKeyProvider(t, priv, pub))}, portal, web)
	a.Config().ConsentURI = "/consent"

	web.TrustLevel = client.TrustLevelThirdParty
	web.AccessTokenType = client.AccessTokenTypeJWT
	web.Scopes = scopes

	registry, _ := a.Clients().(*client.MemoryRegistry)
	registry.Add(web)

	return a, loginFor(t, a, "spa").Cookie.Value
}

func TestConsentPageUnderBasePath(t *testing.T) {
	for base, want := range map[string]string{"": "/consent?consent=", "/app": "/app/consent?consent="} {
		t.Run("base"+base, func(t *testing.T) {
			if base != "" {
				t.Setenv("BASE_PATH", base)
			}

			a, cookie := newConsentTestAuth(t)
			app := newTestApp(t)
			Bind(app, "/auth", a, OIDC())

			tc := app.TestClient()
			withCookie := tc.WithHeader("Cookie", "__Secure-session="+cookie)

			resp, err := tc.Get(base+"/auth/authorize?response_type=code&client_id=web&redirect_uri="+url.QueryEscape("https://web.example/callback")+
				"&scope=openid&code_challenge="+pkceChallenge+"&code_challenge_method=S256", withCookie)
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.IsNil(err))

			_, handle, _ := strings.Cut(string(resp.Header.Peek("Location")), "consent=")
			qt.Check(t, qt.Equals(string(resp.Header.Peek("Location")), want+handle))

			// Asked again because the client is allowed more by now.
			registry, _ := a.Clients().(*client.MemoryRegistry)
			_, web := grantsTestClients()
			web.TrustLevel = client.TrustLevelThirdParty
			web.AccessTokenType = client.AccessTokenTypeJWT
			web.ContextClaims = []string{"org"}
			registry.Add(web)

			again, err := tc.PostJSON(base+"/auth/authorize/consent", map[string]any{"consent": handle, "approve": true, "scopes": []string{"openid"}}, withCookie, tc.WithHeader("Sec-Fetch-Site", "same-origin"))
			defer fasthttp.ReleaseResponse(again)
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.StringContains(string(again.Body()), `"redirect_to":"`+want))
		})
	}
}

func TestConsentFormKeepsCommasInScopes(t *testing.T) {
	a, cookie := newConsentTestAuth(t, "openid", "files:a,b")

	_, sess, err := a.IntrospectToken(context.Background(), cookie)
	qt.Assert(t, qt.IsNil(err))

	sess.Scope += " files:a,b"
	qt.Assert(t, qt.IsNil(a.Sessions().Update(context.Background(), sess)))

	for name, fields := range map[string]string{"one field": "scope=openid+files:a,b", "a field each": "scope=openid&scope=files:a%2Cb"} {
		app := newTestApp(t)
		Bind(app, "/auth", a, OIDC())

		tc := app.TestClient()
		withCookie := tc.WithHeader("Cookie", "__Secure-session="+cookie)

		resp, err := tc.Get("/auth/authorize?response_type=code&client_id=web&redirect_uri="+url.QueryEscape("https://web.example/callback")+
			"&scope=openid+files:a,b&code_challenge="+pkceChallenge+"&code_challenge_method=S256", withCookie)
		defer fasthttp.ReleaseResponse(resp)
		qt.Assert(t, qt.IsNil(err))

		_, handle, ok := strings.Cut(string(resp.Header.Peek("Location")), "consent=")
		qt.Assert(t, qt.IsTrue(ok), qt.Commentf("%s", resp.Header.Peek("Location")))

		form, err := tc.Post("/auth/authorize/consent", []byte("consent="+handle+"&approve=true&"+fields), withCookie, tc.WithHeader("Sec-Fetch-Site", "same-origin"), tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"))
		defer fasthttp.ReleaseResponse(form)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.StringContains(string(form.Header.Peek("Location")), "callback?code="), qt.Commentf("%s: %s", name, form.Body()))
	}
}

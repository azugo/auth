package routes

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

type securityBody struct {
	Password *bool `json:"password"`
	MFA      []struct {
		ID        string    `json:"id"`
		Method    string    `json:"method"`
		Label     string    `json:"label"`
		CreatedAt time.Time `json:"created_at"`
	} `json:"mfa"`
}

func TestAccountSecurity(t *testing.T) {
	a, store := mfaTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
		MFAPolicy: client.MFAPolicyOptional,
	})

	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	login := loginFor(t, a, "spa")
	bearer := tc.WithHeader("Authorization", "Bearer "+login.AccessToken)

	get := func() securityBody {
		t.Helper()

		resp, err := tc.Get("/auth/account/security", bearer)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

		defer fasthttp.ReleaseResponse(resp)

		return decodeJSON[securityBody](t, resp)
	}

	// Nothing enrolled yet: the configured section is present and empty; the user provider has no
	// password section.
	out := get()
	qt.Check(t, qt.IsNil(out.Password))
	qt.Check(t, qt.IsNotNil(out.MFA))
	qt.Check(t, qt.HasLen(out.MFA, 0))

	for _, id := range []string{"e1", "e2"} {
		qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), &mfa.Enrollment{ID: id, UserID: "u1", Method: "totp", Label: "Phone " + id, CreatedAt: time.Now()})))
	}

	// A session that has not passed MFA sees only the enrolled method.
	out = get()
	qt.Assert(t, qt.HasLen(out.MFA, 1))
	qt.Check(t, qt.Equals(out.MFA[0].Method, "totp"))
	qt.Check(t, qt.Equals(out.MFA[0].ID, ""))
	qt.Check(t, qt.Equals(out.MFA[0].Label, ""))
	qt.Check(t, qt.IsTrue(out.MFA[0].CreatedAt.IsZero()))

	// Once it has, it sees each enrollment.
	_, sess, err := a.IntrospectToken(context.Background(), login.AccessToken)
	qt.Assert(t, qt.IsNil(err))

	sess.MFAMethod = "totp"
	qt.Assert(t, qt.IsNil(a.Sessions().Update(context.Background(), sess)))

	out = get()
	qt.Assert(t, qt.HasLen(out.MFA, 2))
	qt.Check(t, qt.Equals(out.MFA[0].ID, "e1"))
	qt.Check(t, qt.Equals(out.MFA[0].Label, "Phone e1"))
}

func TestAccountSecurityRequiresSession(t *testing.T) {
	a, _ := mfaTestAuth(t, &client.Client{ID: "spa", GrantTypes: []string{client.GrantTypePassword}, AllowedAuthMethods: []string{client.AuthMethodPassword}})

	app := newTestApp(t)
	Bind(app, "/auth", a)

	resp, err := app.TestClient().Get("/auth/account/security")
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 401))
}

func TestBindSkipsAccountSecurityWithoutSections(t *testing.T) {
	a := newTestAuth(t, session.NewMemoryStore(), &client.Client{ID: "spa", GrantTypes: []string{client.GrantTypePassword}, AllowedAuthMethods: []string{client.AuthMethodPassword}})

	app := newTestApp(t)
	h := Bind(app, "/auth", a)
	qt.Check(t, qt.IsNil(h.Account.Security))

	resp, err := app.TestClient().Get("/auth/account/security")
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
}

package admin

import (
	"context"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
	"github.com/valyala/fasthttp"
)

// bindTestAdmin mounts the admin endpoints of a under /admin and returns the test client.
func bindTestAdmin(t *testing.T, a *auth.Auth) *azugo.TestClient {
	t.Helper()

	adm, err := New(a)
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	Bind(app, "/admin", adm, Scope("admin"))

	return app.TestClient()
}

func bearer(tc *azugo.TestClient, tok string) azugo.TestClientOption {
	return tc.WithHeader("Authorization", "Bearer "+tok)
}

func TestBindRequiresAuthorizer(t *testing.T) {
	adm, err := New(newTestAuth(t, newStubUsers(), session.NewMemoryStore(), client.NewMemoryRegistry(testClient())))
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.PanicMatches(func() { Bind(azugo.NewTestApp(), "/admin", adm, nil) }, ".*authorizer is required"))
}

func TestBindGuards(t *testing.T) {
	op, _ := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)

	resp, err := tc.Get("/admin/users")
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 401))

	resp2, err := tc.Get("/admin/users", bearer(tc, login(t, op, "alice")))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 403))

	resp3, err := tc.Get("/admin/users", bearer(tc, login(t, op, "root")))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 200))

	var users []struct {
		ID string `json:"id"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp3.Body(), &users)))
	qt.Check(t, qt.HasLen(users, 2))
}

func TestScopeRequiresItsLevel(t *testing.T) {
	op, _ := newTestOperator(t)
	a := op.adm.auth
	tok := login(t, op, "reader")

	adm, err := New(a)
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	Bind(app, "/admin", adm, Scope("admin"))
	Bind(app, "/reader", adm, Scope("admin:read"))
	Bind(app, "/none", adm, Scope(""))

	tc := app.TestClient()

	// An empty scope admits no one, not even a token without scopes.
	respNone, err := tc.Get("/none/users", bearer(tc, login(t, op, "root")))
	defer fasthttp.ReleaseResponse(respNone)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(respNone.StatusCode(), 403))

	// A level-limited grant is not the bare scope.
	resp, err := tc.Get("/admin/users", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 403))

	resp2, err := tc.Get("/reader/users", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 200))
}

func TestScopesAuthorizePerAction(t *testing.T) {
	op, ev := newTestOperator(t)

	adm, err := New(op.adm.auth)
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	Bind(app, "/admin", adm, Scopes{
		ActionListUsers:   "admin:read",
		ActionGetUser:     "admin:read",
		ActionDisableUser: "admin",
	})

	tc := app.TestClient()
	reader := login(t, op, "reader")
	root := login(t, op, "root")

	// The reader may read but not change.
	resp, err := tc.Get("/admin/users/alice", bearer(tc, reader))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 200))

	resp2, err := tc.Post("/admin/users/alice/disable", nil, bearer(tc, reader))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 403))

	denied := ev.ofType(event.TypeAdminDenied)
	qt.Assert(t, qt.HasLen(denied, 1))
	qt.Check(t, qt.Equals(denied[0].Detail["action"], any(string(ActionDisableUser))))

	// The bare admin grant may change, but not read with only the change listed for it.
	resp3, err := tc.Post("/admin/users/alice/disable", nil, bearer(tc, root))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 204))

	resp4, err := tc.Get("/admin/users/alice", bearer(tc, root))
	defer fasthttp.ReleaseResponse(resp4)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp4.StatusCode(), 403))

	// An action the map does not list is denied to everyone.
	resp5, err := tc.Post("/admin/users/alice/enable", nil, bearer(tc, root))
	defer fasthttp.ReleaseResponse(resp5)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp5.StatusCode(), 403))
}

func TestBindMountsByCapability(t *testing.T) {
	a := newTestAuth(t, newStubUsers(), session.NewMemoryStore(), unlistedRegistry{client.NewMemoryRegistry(testClient())})
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	for _, path := range []string{"/admin/users", "/admin/users/alice/mfa", "/admin/users/alice/identities", "/admin/users/alice/apikeys", "/admin/clients"} {
		resp, err := tc.Get(path, bearer(tc, tok))
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), 404), qt.Commentf("%s", path))
		fasthttp.ReleaseResponse(resp)
	}

	resp, err := tc.Post("/admin/users/alice/disable", nil, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))

	// A user is still readable without a UserDirectory.
	resp2, err := tc.Get("/admin/users/alice", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 200))
}

func TestBindListUsersRejectsBadTime(t *testing.T) {
	op, _ := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)

	resp, err := tc.Get("/admin/users", bearer(tc, login(t, op, "root")), tc.WithQuery(map[string]any{"authenticated_before": "yesterday"}))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 422))
}

func TestBindGetUser(t *testing.T) {
	op, _ := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")

	login(t, op, "alice")

	resp, err := tc.Get("/admin/users/alice", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	var out struct {
		ID             string `json:"id"`
		Disabled       bool   `json:"disabled"`
		ActiveSessions *int   `json:"active_sessions"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)))
	qt.Check(t, qt.Equals(out.ID, "alice"))
	qt.Assert(t, qt.IsNotNil(out.ActiveSessions))
	qt.Check(t, qt.Equals(*out.ActiveSessions, 1))

	resp2, err := tc.Get("/admin/users/nobody", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 404))
}

func TestBindDisableUserRecordsActor(t *testing.T) {
	op, ev := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")
	aliceTok := login(t, op, "alice")

	resp, err := tc.Post("/admin/users/alice/disable", nil, bearer(tc, tok), tc.WithHeader("User-Agent", "console/2.0"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 204))

	got := ev.ofType(event.TypeUserDisabled)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))
	qt.Check(t, qt.Equals(got[0].UserAgent, "console/2.0"))
	qt.Check(t, qt.Not(qt.Equals(got[0].RequestID, "")))

	// The side-effect revocations share the request.
	revoked := ev.ofType(event.TypeSessionRevoked)
	qt.Assert(t, qt.HasLen(revoked, 1))
	qt.Check(t, qt.Equals(revoked[0].RequestID, got[0].RequestID))

	_, _, err = op.adm.auth.IntrospectToken(context.Background(), aliceTok)
	qt.Check(t, qt.IsNotNil(err))
}

func TestBindRequirePasswordChange(t *testing.T) {
	op, ev := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")

	login(t, op, "alice")

	resp, err := tc.PostJSON("/admin/users/alice/require-password-change", map[string]any{"revoke_sessions": true}, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 204))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypePasswordChangeRequired), 1))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))

	// No body leaves the sessions alone.
	resp2, err := tc.Post("/admin/users/bob/require-password-change", nil, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 204))
}

func TestBindSessions(t *testing.T) {
	op, ev := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")

	login(t, op, "alice")
	login(t, op, "alice")

	resp, err := tc.Get("/admin/users/alice/sessions", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	var sessions []struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &sessions)))
	qt.Assert(t, qt.HasLen(sessions, 2))
	qt.Check(t, qt.IsTrue(sessions[0].Active))

	// Another user's session is not found.
	resp2, err := tc.Delete("/admin/users/bob/sessions/"+sessions[0].ID, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 404))

	resp3, err := tc.Delete("/admin/users/alice/sessions/"+sessions[0].ID, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 204))

	resp4, err := tc.Delete("/admin/users/alice/sessions", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp4)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp4.StatusCode(), 200))

	var out struct {
		Revoked []string `json:"revoked"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp4.Body(), &out)))
	qt.Check(t, qt.DeepEquals(out.Revoked, []string{sessions[1].ID}))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 2))
}

func TestBindMFA(t *testing.T) {
	op, ev := newMFATestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	tok := login(t, op, "root")

	resp, err := tc.Get("/admin/users/alice/mfa", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	var enrolled []map[string]any

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &enrolled)))
	qt.Assert(t, qt.HasLen(enrolled, 3))

	_, hasSecret := enrolled[0]["secret"]
	qt.Check(t, qt.IsFalse(hasSecret))

	// An enrollment under another method is not found.
	resp2, err := tc.Delete("/admin/users/alice/mfa/recovery/e1", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 404))

	resp3, err := tc.Delete("/admin/users/alice/mfa/totp/e1", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 204))

	resp4, err := tc.Delete("/admin/users/alice/mfa", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp4)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp4.StatusCode(), 204))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 3))

	left, err := op.adm.auth.MFA().List(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))

	resp5, err := tc.Delete("/admin/users/alice/mfa", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp5)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp5.StatusCode(), 404))
}

func TestBindClientsRedactSecret(t *testing.T) {
	cl := confidentialClient()
	ev := &events{}
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(),
		listingRegistry{MemoryRegistry: client.NewMemoryRegistry(testClient(), cl), clients: []*client.Client{cl}}, auth.Events(ev))
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	resp, err := tc.Get("/admin/clients", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))
	qt.Check(t, qt.Not(qt.StringContains(string(resp.Body()), "argon2id")))

	resp2, err := tc.Get("/admin/clients/backend", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp2.StatusCode(), 200))
	qt.Check(t, qt.Not(qt.StringContains(string(resp2.Body()), "argon2id")))

	var out struct {
		ID         string   `json:"id"`
		GrantTypes []string `json:"grant_types"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp2.Body(), &out)))
	qt.Check(t, qt.Equals(out.ID, "backend"))
	qt.Check(t, qt.DeepEquals(out.GrantTypes, []string{client.GrantTypeClientCredentials}))

	resp3, err := tc.Get("/admin/clients/nope", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 404))
}

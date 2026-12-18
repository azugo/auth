package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/provider"
	"azugo.io/auth/reset"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
	"github.com/valyala/fasthttp"
)

// resetUsers adds password reset and password state to directoryUsers; bob has no password and
// no reset destination.
type resetUsers struct {
	directoryUsers
}

func (u resetUsers) FindUser(ctx context.Context, identifier string) (auth.UserInfo, error) {
	return u.GetUser(ctx, identifier)
}

func (resetUsers) ResetPassword(context.Context, string, string) error {
	return nil
}

func (resetUsers) HasPassword(_ context.Context, userID string) (bool, error) {
	return userID != "bob", nil
}

// delivery is a reset secret handed to the user.
type delivery struct {
	requestID string
	secret    string
}

// mailer delivers reset links to everyone but bob.
type mailer chan delivery

func (mailer) Available(info auth.UserInfo) bool {
	return info.ID != "bob"
}

func (m mailer) Deliver(_ context.Context, _ auth.UserInfo, req *reset.Request, secret string) error {
	m <- delivery{requestID: strings.Clone(req.ID), secret: secret}

	return nil
}

// newResetTestAuth builds an Auth with a link ("email") and a code ("sms") reset method.
func newResetTestAuth(t *testing.T, opts ...auth.Option) (*auth.Auth, mailer, *events) {
	t.Helper()

	m := make(mailer, 4)
	ev := &events{}
	methods := reset.Methods(map[string]reset.Method{"email": reset.Link(m), "sms": reset.Code(m, 6)})
	a := newTestAuth(t, resetUsers{directoryUsers{newStubUsers()}}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient(), confidentialClient()),
		append([]auth.Option{auth.Events(ev), auth.PasswordResetRegistry(methods)}, opts...)...)

	return a, m, ev
}

func TestBindSendPasswordReset(t *testing.T) {
	a, m, ev := newResetTestAuth(t)
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	resp, err := tc.PostJSON("/admin/users/alice/password-reset", map[string]any{"client_id": "spa"}, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 202))

	var out struct {
		Method string `json:"method"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)))
	qt.Check(t, qt.Equals(out.Method, "email"))

	var d delivery

	select {
	case d = <-m:
	case <-time.After(5 * time.Second):
		t.Fatal("reset link was not delivered")
	}

	// The operator never sees the reset.
	qt.Check(t, qt.Not(qt.StringContains(string(resp.Body()), d.requestID)))

	got := ev.ofType(event.TypePasswordResetRequested)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[0].ClientID, "spa"))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))

	// The user completes it from the link.
	res, err := a.ResetPassword(context.Background(), auth.PasswordResetConfirmRequest{
		Token: d.requestID, Response: map[string]any{"token": d.secret}, NewPassword: "correct horse battery staple 42",
	})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Status, session.StatusActive))
}

func TestBindSendPasswordResetErrors(t *testing.T) {
	a, _, _ := newResetTestAuth(t)
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	for _, c := range []struct {
		name   string
		user   string
		body   map[string]any
		status int
	}{
		{"missing client", "alice", map[string]any{}, 400},
		{"unknown client", "alice", map[string]any{"client_id": "nope"}, 404},
		{"no password grant", "alice", map[string]any{"client_id": "backend"}, 400},
		{"code method", "alice", map[string]any{"client_id": "spa", "method": "sms"}, 400},
		{"unknown method", "alice", map[string]any{"client_id": "spa", "method": "pigeon"}, 400},
		{"unknown user", "nobody", map[string]any{"client_id": "spa"}, 404},
		{"undeliverable", "bob", map[string]any{"client_id": "spa"}, 422},
	} {
		resp, err := tc.PostJSON("/admin/users/"+c.user+"/password-reset", c.body, bearer(tc, tok))
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), c.status), qt.Commentf("%s: %s", c.name, resp.Body()))
		fasthttp.ReleaseResponse(resp)
	}
}

func TestBindSecurity(t *testing.T) {
	store := mfa.NewMemoryStore()
	qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), &mfa.Enrollment{ID: "e1", UserID: "alice", Method: "totp", Label: "phone", Secret: []byte("s1")})))

	links := provider.NewMemoryIdentityStore()
	qt.Assert(t, qt.IsNil(links.Link(context.Background(), &provider.IdentityLink{ID: "l1", UserID: "alice", Provider: "azure", Subject: "sub-1"})))

	a, _, _ := newResetTestAuth(t, auth.MFAStore(store), auth.IdentityStore(links))
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	resp, err := tc.Get("/admin/users/alice/security", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))
	qt.Check(t, qt.Not(qt.StringContains(string(resp.Body()), "s1")))

	var out struct {
		Password *struct {
			Set bool `json:"set"`
		} `json:"password"`
		MFA []struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Label  string `json:"label"`
		} `json:"mfa"`
		Identities []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Subject  string `json:"subject"`
		} `json:"identities"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)))
	qt.Assert(t, qt.IsNotNil(out.Password))
	qt.Check(t, qt.IsTrue(out.Password.Set))
	qt.Assert(t, qt.HasLen(out.MFA, 1))
	qt.Check(t, qt.Equals(out.MFA[0].Label, "phone"))
	qt.Assert(t, qt.HasLen(out.Identities, 1))
	qt.Check(t, qt.Equals(out.Identities[0].Subject, "sub-1"))

	// Configured stores answer empty sections, not missing ones.
	resp2, err := tc.Get("/admin/users/bob/security", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp2.StatusCode(), 200))
	qt.Check(t, qt.Equals(string(resp2.Body()), `{"password":{"set":false},"mfa":[],"identities":[]}`))

	resp3, err := tc.Get("/admin/users/nobody/security", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp3)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp3.StatusCode(), 404))
}

func TestBindSecurityOmitsUnconfigured(t *testing.T) {
	a := newTestAuth(t, newStubUsers(), session.NewMemoryStore(), client.NewMemoryRegistry(testClient()))
	tc := bindTestAdmin(t, a)
	tok := login(t, operator(t, a), "root")

	resp, err := tc.Get("/admin/users/alice/security", bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))
	qt.Check(t, qt.Equals(string(resp.Body()), `{}`))

	resp2, err := tc.PostJSON("/admin/users/alice/password-reset", map[string]any{"client_id": "spa"}, bearer(tc, tok))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 404))
}

// brokenRegistry lists a method it cannot load ahead of the working ones.
type brokenRegistry struct {
	reset.Registry
}

func (r brokenRegistry) Names(ctx context.Context) ([]string, error) {
	names, err := r.Registry.Names(ctx)

	return append([]string{"broken"}, names...), err
}

func (r brokenRegistry) Get(ctx context.Context, name string) (reset.Method, error) {
	if name == "broken" {
		return nil, errors.New("driver misconfigured")
	}

	return r.Registry.Get(ctx, name)
}

func TestSendPasswordResetSkipsBrokenMethod(t *testing.T) {
	m := make(mailer, 4)
	methods := brokenRegistry{reset.Methods(map[string]reset.Method{"email": reset.Link(m)})}
	a := newTestAuth(t, resetUsers{directoryUsers{newStubUsers()}}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient()), auth.PasswordResetRegistry(methods))
	op := operator(t, a)

	// Without a chosen method the next one is tried.
	used, err := op.SendPasswordReset(context.Background(), "alice", "spa", "")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(used, "email"))

	// A chosen method that cannot load fails.
	_, err = op.SendPasswordReset(context.Background(), "alice", "spa", "broken")
	qt.Check(t, qt.IsNotNil(err))
}

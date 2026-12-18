package admin

import (
	"context"
	"errors"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

func TestAuthorizeEmitsDenied(t *testing.T) {
	op, ev := newTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)

	resp, err := tc.Get("/admin/users", bearer(tc, login(t, op, "alice")), tc.WithHeader("User-Agent", "probe/1.0"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 403))

	got := ev.ofType(event.TypeAdminDenied)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[0].Detail["action"], any(string(ActionListUsers))))
	qt.Check(t, qt.Equals(got[0].Detail["method"], any("GET")))
	qt.Check(t, qt.Equals(got[0].Detail["path"], any("/admin/users")))
	qt.Check(t, qt.Equals(got[0].UserAgent, "probe/1.0"))
	qt.Check(t, qt.Not(qt.Equals(got[0].RequestID, "")))
	qt.Check(t, qt.IsFalse(got[0].At.IsZero()))

	// An admitted request is not denied.
	resp2, err := tc.Get("/admin/users", bearer(tc, login(t, op, "root")))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 200))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAdminDenied), 1))
}

func TestAuthorizeRequiresAuth(t *testing.T) {
	qt.Check(t, qt.PanicMatches(func() { Authorize(nil, Scope("admin"), ActionListUsers) }, ".*required"))
}

func TestFailedChangeEmitsFailure(t *testing.T) {
	store := mfa.NewMemoryStore()
	op, ev := newTestOperator(t, auth.MFAStore(store))

	err := op.RevokeAllMFA(context.Background(), "alice")
	qt.Assert(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))

	got := ev.ofType(event.TypeAdminFailure)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[0].Detail["action"], any(event.TypeMFARevoked)))
	qt.Check(t, qt.Equals(got[0].Detail["error"], any(mfa.ErrNotEnrolled.Error())))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))
	qt.Check(t, qt.Equals(got[0].IP, "10.0.0.1"))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 0))
}

func TestFailureRecordsCauseOfOAuthError(t *testing.T) {
	a, _, ev := newResetTestAuth(t)
	op := operator(t, a)

	_, err := op.SendPasswordReset(context.Background(), "nobody", "spa", "")
	qt.Assert(t, qt.ErrorIs(err, auth.ErrUserNotFound))

	got := ev.ofType(event.TypeAdminFailure)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["action"], any(event.TypePasswordResetRequested)))
	qt.Check(t, qt.Equals(got[0].Detail["client_id"], any("spa")))
	qt.Check(t, qt.Equals(got[0].Detail["error"], any(auth.ErrUserNotFound.Error())))
}

func TestSucceededAndNoOpChangesEmitNoFailure(t *testing.T) {
	op, ev := newTestOperator(t)

	qt.Assert(t, qt.IsNil(op.UnlockLogin(context.Background(), "alice")))
	// An unknown session is a no-op, not a failure.
	qt.Assert(t, qt.IsNil(op.RevokeSession(context.Background(), "alice", "gone")))

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAdminFailure), 0))
}

func TestReadsNotAuditedByDefault(t *testing.T) {
	op, ev := newTestOperator(t)

	_, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAdminRead), 0))
}

func TestAuditReads(t *testing.T) {
	ev := &events{}
	cl := confidentialClient()
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(),
		listingRegistry{MemoryRegistry: client.NewMemoryRegistry(testClient(), cl), clients: []*client.Client{cl}}, auth.Events(ev))

	adm, err := New(a, AuditReads())
	qt.Assert(t, qt.IsNil(err))

	op, err := adm.As(admin)
	qt.Assert(t, qt.IsNil(err))

	ctx := context.Background()

	_, err = op.User(ctx, "alice")
	qt.Assert(t, qt.IsNil(err))
	_, err = op.Security(ctx, "alice")
	qt.Assert(t, qt.IsNil(err))
	_, _, err = op.ListSessions(ctx, "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	_, _, err = op.ListUsers(ctx, UserQuery{Search: "bob"}, nil)
	qt.Assert(t, qt.IsNil(err))
	_, err = op.Client(ctx, "backend")
	qt.Assert(t, qt.IsNil(err))

	// A failed read is not recorded.
	_, err = op.User(ctx, "nobody")
	qt.Assert(t, qt.ErrorIs(err, auth.ErrUserNotFound))

	got := ev.ofType(event.TypeAdminRead)
	qt.Assert(t, qt.HasLen(got, 5))

	resources := make([]any, len(got))
	for i, e := range got {
		resources[i] = e.Detail["resource"]
		qt.Check(t, qt.Equals(e.Detail["actor"], any("root")))
	}

	qt.Check(t, qt.DeepEquals(resources, []any{"user", "security", "sessions", "users", "client"}))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[3].Detail["search"], any("bob")))
	qt.Check(t, qt.Equals(got[4].Detail["client_id"], any("backend")))
}

// failingMFA fails every revocation with a store error that carries data.
type failingMFA struct {
	mfa.Store
}

func (failingMFA) Revoke(context.Context, string, string) error {
	return errors.New(`pq: duplicate key value violates unique constraint "users_email_key" (email)=(alice@example.com)`)
}

func TestFailureHidesStoreError(t *testing.T) {
	store := mfa.NewMemoryStore()
	qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), &mfa.Enrollment{ID: "e1", UserID: "alice", Method: "totp"})))

	op, ev := newTestOperator(t, auth.MFAStore(failingMFA{store}))

	qt.Assert(t, qt.IsNotNil(op.RevokeAllMFA(context.Background(), "alice")))

	// The audit trail gets a generic reason; the store's own text stays in the server log.
	got := ev.ofType(event.TypeAdminFailure)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["error"], any("internal error")))
}

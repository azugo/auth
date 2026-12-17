package admin

import (
	"context"
	"errors"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"

	"azugo.io/core/paginator"

	"github.com/go-quicktest/qt"
)

func TestListUsers(t *testing.T) {
	op, _ := newTestOperator(t)

	users, pages, err := op.ListUsers(context.Background(), UserQuery{Search: "bob"}, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(users, 1))
	qt.Check(t, qt.Equals(users[0].ID, "bob"))
	qt.Check(t, qt.Equals(pages.Total(), 1))
}

// stateUsers adds UserStateDirectory to directoryUsers, recording the query it was given.
type stateUsers struct {
	directoryUsers

	query *UserQuery
}

func (d stateUsers) ListUsersWithState(ctx context.Context, q UserQuery, page *paginator.Paginator) ([]User, *paginator.Paginator, error) {
	*d.query = q

	users, pages, err := d.ListUsers(ctx, q, page)
	for i := range users {
		users[i].MFAEnabled = true
	}

	return users, pages, err
}

func TestListUsersWithState(t *testing.T) {
	var q UserQuery

	a := newTestAuth(t, stateUsers{directoryUsers{newStubUsers()}, &q}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient()))

	op := operator(t, a)

	enabled := true
	users, _, err := op.ListUsers(context.Background(), UserQuery{Search: "alice", MFAEnabled: &enabled}, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(users, 1))
	qt.Check(t, qt.IsTrue(users[0].MFAEnabled))
	qt.Assert(t, qt.IsNotNil(q.MFAEnabled))
	qt.Check(t, qt.IsTrue(*q.MFAEnabled))
}

func TestListUsersStateFilterNotSupported(t *testing.T) {
	op, _ := newTestOperator(t)

	enabled := false
	_, _, err := op.ListUsers(context.Background(), UserQuery{MFAEnabled: &enabled}, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	before := time.Now()
	_, _, err = op.ListUsers(context.Background(), UserQuery{AuthenticatedBefore: &before}, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))
}

func TestUser(t *testing.T) {
	op, _ := newTestOperator(t)

	info, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "alice"))

	_, err = op.User(context.Background(), "carol")
	qt.Check(t, qt.ErrorIs(err, auth.ErrUserNotFound))
}

func TestUserDetail(t *testing.T) {
	store := mfa.NewMemoryStore()
	qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), &mfa.Enrollment{ID: "e1", UserID: "alice", Method: "totp"})))

	op, _ := newTestOperator(t, auth.MFAStore(store))

	u, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(u.MFAMethods, []string{"totp"}))
	qt.Check(t, qt.IsTrue(u.MFAEnabled))
	qt.Assert(t, qt.IsNotNil(u.ActiveSessions))
	qt.Check(t, qt.Equals(*u.ActiveSessions, 0))
	qt.Check(t, qt.IsNil(u.LastAuthenticatedAt))

	before := time.Now()
	login(t, op, "alice")
	login(t, op, "alice")

	_, err = op.RevokeSessions(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))

	login(t, op, "alice")

	// A login still waiting for its second factor is neither active nor an authentication.
	pending := &session.Session{UserID: "alice", ClientID: "spa", Status: session.StatusPendingMFA, CreatedAt: time.Now(), AuthTime: time.Now().Add(time.Minute), ExpiresAt: time.Now().Add(time.Hour)}
	qt.Assert(t, qt.IsNil(op.adm.auth.Sessions().Create(context.Background(), pending)))

	u, err = op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(*u.ActiveSessions, 1))
	qt.Assert(t, qt.IsNotNil(u.LastAuthenticatedAt))
	qt.Check(t, qt.IsFalse(u.LastAuthenticatedAt.Before(before)))
	qt.Check(t, qt.IsTrue(u.LastAuthenticatedAt.Before(pending.AuthTime)))
}

func TestUserWithoutDirectory(t *testing.T) {
	op := operator(t, newTestAuth(t, newStubUsers(), session.NewMemoryStore(), client.NewMemoryRegistry(testClient())))

	u, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(u.Scope, "openid profile"))
}

func TestDisableUserRevokesSessions(t *testing.T) {
	op, ev := newTestOperator(t)
	tok := login(t, op, "alice")

	qt.Assert(t, qt.IsNil(op.DisableUser(context.Background(), "alice")))

	u, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(u.Disabled))

	_, err = op.adm.auth.Users().GetUser(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, auth.ErrUserNotFound))

	sessions, _, err := op.ListSessions(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(sessions, 1))
	qt.Check(t, qt.IsFalse(sessions[0].Valid()))

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeUserDisabled), 1))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))

	qt.Assert(t, qt.IsNil(op.EnableUser(context.Background(), "alice")))

	// Re-enabling does not bring the revoked session back.
	_, _, err = op.adm.auth.IntrospectToken(context.Background(), tok)
	qt.Check(t, qt.IsNotNil(err))

	u, err = op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(u.Disabled))
}

func TestDisableUserWithoutListingStore(t *testing.T) {
	ev := &events{}
	// Embedding the Store interface hides the memory store's List, as the cache store has none.
	a := newTestAuth(t, directoryUsers{newStubUsers()}, struct{ session.Store }{session.NewMemoryStore()}, client.NewMemoryRegistry(testClient()), auth.Events(ev))

	op := operator(t, a)

	res, err := a.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	refreshed, err := a.Refresh(context.Background(), auth.RefreshRequest{Token: res.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	qt.Assert(t, qt.IsNil(op.DisableUser(context.Background(), "alice")))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeUserDisabled), 1))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 0))

	// The surviving session is unusable: neither introspection nor refresh accepts it.
	_, _, err = a.IntrospectToken(context.Background(), res.AccessToken)
	qt.Check(t, qt.IsNotNil(err))

	_, err = a.Refresh(context.Background(), auth.RefreshRequest{Token: refreshed.Cookie.Value})
	qt.Check(t, qt.ErrorIs(err, auth.ErrLoginRequired))
}

func TestRequirePasswordChangeNeedsListingStore(t *testing.T) {
	ev := &events{}
	a := newTestAuth(t, directoryUsers{newStubUsers()}, struct{ session.Store }{session.NewMemoryStore()}, client.NewMemoryRegistry(testClient()), auth.Events(ev))

	op := operator(t, a)

	qt.Check(t, qt.ErrorIs(op.RequirePasswordChange(context.Background(), "alice", true), ErrNotSupported))

	info, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(info.RequiresPasswordChange))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypePasswordChangeRequired), 0))

	_, err = op.RevokeSessions(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	qt.Assert(t, qt.IsNil(op.RequirePasswordChange(context.Background(), "alice", false)))
}

func TestRequirePasswordChange(t *testing.T) {
	op, ev := newTestOperator(t)
	tok := login(t, op, "alice")

	qt.Assert(t, qt.IsNil(op.RequirePasswordChange(context.Background(), "alice", false)))

	info, err := op.User(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(info.RequiresPasswordChange))

	_, _, err = op.adm.auth.IntrospectToken(context.Background(), tok)
	qt.Check(t, qt.IsNil(err))

	qt.Check(t, qt.HasLen(ev.ofType(event.TypePasswordChangeRequired), 1))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 0))
}

func TestRequirePasswordChangeRevokesSessions(t *testing.T) {
	op, ev := newTestOperator(t)
	tok := login(t, op, "alice")

	qt.Assert(t, qt.IsNil(op.RequirePasswordChange(context.Background(), "alice", true)))

	_, _, err := op.adm.auth.IntrospectToken(context.Background(), tok)
	qt.Check(t, qt.IsNotNil(err))

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))
}

// lockOut spends alice's password-login budget so the correct password is refused.
func lockOut(t *testing.T, op *Operator) {
	t.Helper()

	for range 2 {
		_, err := op.adm.auth.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "wrong"})
		qt.Assert(t, qt.IsNotNil(err))
	}

	_, err := op.adm.auth.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	oe, ok := errors.AsType[*auth.OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Assert(t, qt.Equals(oe.Code, auth.ErrCodeSlowDown))
}

func newThrottledOperator(t *testing.T) (*Operator, *events) {
	t.Helper()

	op, ev := newTestOperator(t)
	op.adm.auth.Config().Throttle = contract.ThrottleConfig{Enabled: true, MaxAttempts: 2, Window: time.Minute, LockoutTTL: time.Minute}

	return op, ev
}

func TestUnlockLoginClearsLockout(t *testing.T) {
	op, ev := newThrottledOperator(t)
	lockOut(t, op)

	qt.Assert(t, qt.IsNil(op.UnlockLogin(context.Background(), "alice")))
	login(t, op, "alice")

	unlocked := ev.ofType(event.TypeLoginUnlocked)
	qt.Assert(t, qt.HasLen(unlocked, 1))
	qt.Check(t, qt.Equals(unlocked[0].UserID, "alice"))
	qt.Check(t, qt.Equals(unlocked[0].Detail["actor"], any("root")))
}

func TestEnableUserClearsLockout(t *testing.T) {
	op, _ := newThrottledOperator(t)
	lockOut(t, op)

	qt.Assert(t, qt.IsNil(op.DisableUser(context.Background(), "alice")))
	qt.Assert(t, qt.IsNil(op.EnableUser(context.Background(), "alice")))
	login(t, op, "alice")
}

func TestRequirePasswordChangeKeepsLockout(t *testing.T) {
	op, _ := newThrottledOperator(t)
	lockOut(t, op)

	qt.Assert(t, qt.IsNil(op.RequirePasswordChange(context.Background(), "alice", false)))

	_, err := op.adm.auth.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	oe, ok := errors.AsType[*auth.OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.Code, auth.ErrCodeSlowDown))
}

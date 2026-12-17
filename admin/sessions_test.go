package admin

import (
	"context"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core/cache"
	"github.com/go-quicktest/qt"
)

func TestListSessions(t *testing.T) {
	op, _ := newTestOperator(t)
	login(t, op, "alice")
	login(t, op, "alice")
	login(t, op, "bob")

	sessions, _, err := op.ListSessions(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(sessions, 2))
}

func TestRevokeSession(t *testing.T) {
	op, ev := newTestOperator(t)
	tok := login(t, op, "alice")

	sessions, _, err := op.ListSessions(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(sessions, 1))

	qt.Assert(t, qt.IsNil(op.RevokeSession(context.Background(), "alice", sessions[0].ID)))

	_, _, err = op.adm.auth.IntrospectToken(context.Background(), tok)
	qt.Check(t, qt.IsNotNil(err))

	got := ev.ofType(event.TypeSessionRevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["session_id"], any(sessions[0].ID)))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))

	// Revoking it again is a no-op.
	qt.Check(t, qt.IsNil(op.RevokeSession(context.Background(), "alice", sessions[0].ID)))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))
}

func TestRevokeSessionOfAnotherUserIsNotFound(t *testing.T) {
	op, _ := newTestOperator(t)
	tok := login(t, op, "alice")

	sessions, _, err := op.ListSessions(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))

	err = op.RevokeSession(context.Background(), "bob", sessions[0].ID)
	qt.Check(t, qt.ErrorIs(err, session.ErrNotFound))

	_, _, err = op.adm.auth.IntrospectToken(context.Background(), tok)
	qt.Check(t, qt.IsNil(err))
}

func TestRevokeSessions(t *testing.T) {
	op, ev := newTestOperator(t)
	first := login(t, op, "alice")
	second := login(t, op, "alice")
	other := login(t, op, "bob")

	ids, err := op.RevokeSessions(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(ids, 2))

	for _, tok := range []string{first, second} {
		_, _, err = op.adm.auth.IntrospectToken(context.Background(), tok)
		qt.Check(t, qt.IsNotNil(err))
	}

	_, _, err = op.adm.auth.IntrospectToken(context.Background(), other)
	qt.Check(t, qt.IsNil(err))

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 2))

	// Already revoked sessions are skipped.
	ids, err = op.RevokeSessions(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(ids, 0))
}

func TestRevokeSessionTwiceOnCacheStore(t *testing.T) {
	c := cache.New(cache.MemoryCache)
	qt.Assert(t, qt.IsNil(c.Start(context.Background())))
	t.Cleanup(c.Close)

	store, err := session.NewCacheStore(c)
	qt.Assert(t, qt.IsNil(err))

	ev := &events{}
	a := newTestAuth(t, directoryUsers{newStubUsers()}, store, client.NewMemoryRegistry(testClient()), auth.Events(ev))

	op := operator(t, a)

	res, err := a.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	_, sess, err := a.IntrospectToken(context.Background(), res.AccessToken)
	qt.Assert(t, qt.IsNil(err))

	// The cache store deletes a revoked session, so the retry finds nothing and is a no-op.
	for range 2 {
		qt.Check(t, qt.IsNil(op.RevokeSession(context.Background(), "alice", sess.ID)))
	}

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))
}

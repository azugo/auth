package admin

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/apikey"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"

	"github.com/go-quicktest/qt"
)

func newAPIKeyTestOperator(t *testing.T) (*Operator, *events) {
	t.Helper()

	store := apikey.NewMemoryStore()

	for _, k := range []*apikey.Key{
		{ID: "k1", UserID: "alice", ClientID: "spa", Name: "ci", CreatedAt: time.Now(), Hash: []byte("hash")},
		{ID: "k2", UserID: "bob", ClientID: "spa", Name: "ci", CreatedAt: time.Now()},
		{ID: "k3", ClientID: "spa", Name: "deploy", CreatedAt: time.Now(), Subject: &contract.AuthorizationDetail{Type: "deployment", Identifier: "1"}},
		{ID: "k4", ClientID: "spa", Name: "malformed", CreatedAt: time.Now()},
	} {
		qt.Assert(t, qt.IsNil(store.Create(context.Background(), k)))
	}

	return newTestOperator(t, auth.APIKeyStore(store))
}

func TestListAPIKeys(t *testing.T) {
	op, _ := newAPIKeyTestOperator(t)

	keys, _, err := op.ListAPIKeys(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(keys, 1))
	qt.Check(t, qt.Equals(keys[0].ID, "k1"))
	qt.Check(t, qt.IsNil(keys[0].Hash))

	// Subject keys have no user and are not listed.
	_, _, err = op.ListAPIKeys(context.Background(), "", nil, nil)
	qt.Check(t, qt.ErrorIs(err, apikey.ErrNotFound))
}

func TestRevokeAPIKey(t *testing.T) {
	op, ev := newAPIKeyTestOperator(t)

	qt.Assert(t, qt.IsNil(op.RevokeAPIKey(context.Background(), "alice", "k1")))

	keys, _, err := op.ListAPIKeys(context.Background(), "alice", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(keys, 1))
	qt.Check(t, qt.IsNotNil(keys[0].RevokedAt))

	got := ev.ofType(event.TypeAPIKeyRevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["key_id"], any("k1")))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))

	// Revoking it again is a no-op.
	qt.Check(t, qt.IsNil(op.RevokeAPIKey(context.Background(), "alice", "k1")))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAPIKeyRevoked), 1))
}

func TestRevokeAPIKeyOfAnotherOwnerIsNotFound(t *testing.T) {
	op, _ := newAPIKeyTestOperator(t)

	qt.Check(t, qt.ErrorIs(op.RevokeAPIKey(context.Background(), "alice", "k2"), apikey.ErrNotFound))
	qt.Check(t, qt.ErrorIs(op.RevokeAPIKey(context.Background(), "", "k3"), apikey.ErrNotFound))
	qt.Check(t, qt.ErrorIs(op.RevokeAPIKey(context.Background(), "", "k4"), apikey.ErrNotFound))

	key, err := op.adm.auth.APIKeys().Get(context.Background(), "k4")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNil(key.RevokedAt))
}

package admin

import (
	"context"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/event"
	"azugo.io/auth/provider"

	"github.com/go-quicktest/qt"
)

func newIdentityTestOperator(t *testing.T) (*Operator, *events) {
	t.Helper()

	store := provider.NewMemoryIdentityStore()

	for _, l := range []*provider.IdentityLink{
		{ID: "l1", UserID: "alice", Provider: "azure", Subject: "a1"},
		{ID: "l2", UserID: "alice", Provider: "google", Subject: "a2"},
		{ID: "l3", UserID: "bob", Provider: "azure", Subject: "b1"},
	} {
		qt.Assert(t, qt.IsNil(store.Link(context.Background(), l)))
	}

	return newTestOperator(t, auth.IdentityStore(store))
}

func TestListIdentities(t *testing.T) {
	op, _ := newIdentityTestOperator(t)

	links, _, err := op.ListIdentities(context.Background(), "alice", "", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(links, 2))

	links, _, err = op.ListIdentities(context.Background(), "alice", "azure", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(links, 1))
}

func TestUnlinkIdentity(t *testing.T) {
	op, ev := newIdentityTestOperator(t)

	links, _, err := op.ListIdentities(context.Background(), "alice", "azure", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(links, 1))

	qt.Assert(t, qt.IsNil(op.UnlinkIdentity(context.Background(), "alice", links[0].ID)))

	links, _, err = op.ListIdentities(context.Background(), "alice", "", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(links, 1))

	got := ev.ofType(event.TypeIdentityUnlinked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))

	// Another user's link is not found.
	bob, _, err := op.ListIdentities(context.Background(), "bob", "", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(bob, 1))

	err = op.UnlinkIdentity(context.Background(), "alice", bob[0].ID)
	qt.Check(t, qt.ErrorIs(err, provider.ErrLinkNotFound))
}

func TestUnlinkIdentities(t *testing.T) {
	op, ev := newIdentityTestOperator(t)

	qt.Assert(t, qt.IsNil(op.UnlinkIdentities(context.Background(), "alice")))

	links, _, err := op.ListIdentities(context.Background(), "alice", "", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(links, 0))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeIdentityUnlinked), 2))

	links, _, err = op.ListIdentities(context.Background(), "bob", "", nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(links, 1))
}

// racedIdentities reports the link gone as already unlinked by a concurrent request.
type racedIdentities struct {
	provider.IdentityStore

	gone string
}

func (r racedIdentities) Unlink(ctx context.Context, userID, linkID string) error {
	err := r.IdentityStore.Unlink(ctx, userID, linkID)
	if err == nil && linkID == r.gone {
		return provider.ErrLinkNotFound
	}

	return err
}

func TestUnlinkIdentitiesSkipsConcurrentlyUnlinked(t *testing.T) {
	store := provider.NewMemoryIdentityStore()

	for _, l := range []*provider.IdentityLink{
		{ID: "l1", UserID: "alice", Provider: "azure", Subject: "a1"},
		{ID: "l2", UserID: "alice", Provider: "google", Subject: "a2"},
	} {
		qt.Assert(t, qt.IsNil(store.Link(context.Background(), l)))
	}

	op, ev := newTestOperator(t, auth.IdentityStore(racedIdentities{IdentityStore: store, gone: "l1"}))

	qt.Assert(t, qt.IsNil(op.UnlinkIdentities(context.Background(), "alice")))

	got := ev.ofType(event.TypeIdentityUnlinked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["link_id"], any("l2")))
}

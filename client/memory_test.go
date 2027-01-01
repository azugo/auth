package client

import (
	"context"
	"testing"

	"azugo.io/core/paginator"
	"github.com/go-quicktest/qt"
)

func TestMemoryRegistryGetClient(t *testing.T) {
	reg := NewMemoryRegistry(&Client{ID: "portal", Name: "Portal"})
	ctx := context.Background()

	got, err := reg.GetClient(ctx, "portal")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.Name, "Portal"))
	// An unset ResponseMode defaults to JSON.
	qt.Check(t, qt.Equals(got.ResponseMode, ResponseModeJSON))

	_, err = reg.GetClient(ctx, "unknown")
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryRegistryPreservesExplicitResponseMode(t *testing.T) {
	reg := NewMemoryRegistry(&Client{ID: "ssr", ResponseMode: ResponseModeRedirect})

	got, err := reg.GetClient(context.Background(), "ssr")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.ResponseMode, ResponseModeRedirect))
}

func TestMemoryRegistryStoresCopy(t *testing.T) {
	c := &Client{ID: "portal", Name: "Portal"}
	reg := NewMemoryRegistry(c)

	c.Name = "Mutated"

	got, err := reg.GetClient(context.Background(), "portal")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.Name, "Portal"))
}

func TestMemoryRegistryListsClients(t *testing.T) {
	r := NewMemoryRegistry(&Client{ID: "b"}, &Client{ID: "a", Name: "A"})

	clients, pages, err := r.ListClients(context.Background(), nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(clients, 2))
	qt.Check(t, qt.Equals(pages.Total(), 2))

	paged, _, err := r.ListClients(context.Background(), paginator.New(2, 1, 2))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(paged, 1))
	qt.Check(t, qt.Equals(paged[0].ID, "b"))
	qt.Check(t, qt.Equals(clients[0].ID, "a"))

	// The registry does not share its state.
	clients[0].Name = "changed"

	got, err := r.GetClient(context.Background(), "a")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.Name, "A"))
}

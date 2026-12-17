package admin

import (
	"context"
	"testing"

	"azugo.io/auth/client"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
)

func TestClientRedactsSecret(t *testing.T) {
	op, _ := newTestOperator(t)

	cl, err := op.Client(context.Background(), "backend")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(cl.ID, "backend"))
	qt.Check(t, qt.Equals(cl.SecretHash, ""))

	// The registry's own record keeps its secret.
	stored, err := op.adm.auth.Clients().GetClient(context.Background(), "backend")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(stored.SecretHash, "")))

	_, err = op.Client(context.Background(), "missing")
	qt.Check(t, qt.ErrorIs(err, client.ErrNotFound))
}

func TestListClientsRedactsSecrets(t *testing.T) {
	cl := confidentialClient()
	registry := listingRegistry{MemoryRegistry: client.NewMemoryRegistry(cl), clients: []*client.Client{cl}}

	op := operator(t, newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), registry))

	clients, _, err := op.ListClients(context.Background(), nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(clients, 1))
	qt.Check(t, qt.Equals(clients[0].ID, "backend"))
	qt.Check(t, qt.Equals(clients[0].SecretHash, ""))
	qt.Check(t, qt.Not(qt.Equals(cl.SecretHash, "")))
}

// nilRegistry returns no client and no error for every unknown ID.
type nilRegistry struct {
	*client.MemoryRegistry
}

func (nilRegistry) GetClient(context.Context, string) (*client.Client, error) {
	return nil, nil //nolint:nilnil // a misbehaving registry
}

func TestClientNilFromRegistryIsNotFound(t *testing.T) {
	op := operator(t, newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), nilRegistry{client.NewMemoryRegistry(testClient())}))

	_, err := op.Client(context.Background(), "ghost")
	qt.Check(t, qt.ErrorIs(err, client.ErrNotFound))
}

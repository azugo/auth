package admin

import (
	"context"

	"azugo.io/auth/client"

	"azugo.io/core/paginator"
)

// ClientLister is an optional client.Registry extension for listing the registered clients.
type ClientLister interface {
	// ListClients returns the registered clients; a nil page returns all of them.
	ListClients(ctx context.Context, page *paginator.Paginator) (clients []*client.Client, pages *paginator.Paginator, err error)
}

// ListClients returns the registered clients with their secret hashes removed.
func (op *Operator) ListClients(ctx context.Context, page *paginator.Paginator) ([]*client.Client, *paginator.Paginator, error) {
	if op.adm.clients == nil {
		return nil, nil, ErrNotSupported
	}

	clients, pages, err := op.adm.clients.ListClients(ctx, page)
	if err != nil {
		return nil, nil, err
	}

	out := make([]*client.Client, 0, len(clients))
	for _, cl := range clients {
		out = append(out, redactClient(cl))
	}

	op.read(ctx, "clients", "", nil)

	return out, pages, nil
}

// Client returns the client clientID with its secret hash removed.
func (op *Operator) Client(ctx context.Context, clientID string) (*client.Client, error) {
	cl, err := op.adm.auth.Clients().GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}

	if cl == nil {
		return nil, client.ErrNotFound
	}

	op.read(ctx, "client", "", map[string]any{"client_id": clientID})

	return redactClient(cl), nil
}

// redactClient returns a copy of cl without secret material.
func redactClient(cl *client.Client) *client.Client {
	cp := *cl
	cp.SecretHash = ""

	return &cp
}

package admin

import (
	"context"
	"errors"

	"azugo.io/auth/event"
	"azugo.io/auth/provider"

	"azugo.io/core/paginator"
)

// ListIdentities returns userID's linked external identities; an empty providerName returns all.
func (op *Operator) ListIdentities(ctx context.Context, userID, providerName string, page *paginator.Paginator) ([]*provider.IdentityLink, *paginator.Paginator, error) {
	links, pages, err := op.adm.auth.ListIdentities(ctx, userID, providerName, page)
	if err != nil {
		return nil, nil, err
	}

	op.read(ctx, "identities", userID, nil)

	return links, pages, nil
}

// UnlinkIdentity removes one of userID's linked external identities.
func (op *Operator) UnlinkIdentity(ctx context.Context, userID, linkID string) error {
	store := op.adm.auth.Identities()
	if store == nil {
		return op.failed(ctx, event.TypeIdentityUnlinked, userID, map[string]any{"link_id": linkID}, ErrNotSupported)
	}

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := store.Unlink(ctx, userID, linkID); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeIdentityUnlinked, UserID: userID, Detail: map[string]any{"link_id": linkID}}}, nil
	}); err != nil {
		return op.failed(ctx, event.TypeIdentityUnlinked, userID, map[string]any{"link_id": linkID}, err)
	}

	return nil
}

// UnlinkIdentities removes every linked external identity of userID.
func (op *Operator) UnlinkIdentities(ctx context.Context, userID string) error {
	store := op.adm.auth.Identities()
	if store == nil {
		return op.failed(ctx, event.TypeIdentityUnlinked, userID, nil, ErrNotSupported)
	}

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		links, _, err := store.List(ctx, userID, "", nil)
		if err != nil {
			return nil, err
		}

		events := make([]event.Event, 0, len(links))

		for _, l := range links {
			err := store.Unlink(ctx, userID, l.ID)
			if errors.Is(err, provider.ErrLinkNotFound) {
				continue
			}

			if err != nil {
				return nil, err
			}

			events = append(events, event.Event{Type: event.TypeIdentityUnlinked, UserID: userID, Detail: map[string]any{"link_id": l.ID, "provider": l.Provider}})
		}

		return events, nil
	}); err != nil {
		return op.failed(ctx, event.TypeIdentityUnlinked, userID, nil, err)
	}

	return nil
}

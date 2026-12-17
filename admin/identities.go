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
	return op.adm.auth.ListIdentities(ctx, userID, providerName, page)
}

// UnlinkIdentity removes one of userID's linked external identities.
func (op *Operator) UnlinkIdentity(ctx context.Context, userID, linkID string) error {
	store := op.adm.auth.Identities()
	if store == nil {
		return ErrNotSupported
	}

	if err := store.Unlink(ctx, userID, linkID); err != nil {
		return err
	}

	op.emit(ctx, event.Event{Type: event.TypeIdentityUnlinked, UserID: userID, Detail: map[string]any{"link_id": linkID}})

	return nil
}

// UnlinkIdentities removes every linked external identity of userID.
func (op *Operator) UnlinkIdentities(ctx context.Context, userID string) error {
	store := op.adm.auth.Identities()
	if store == nil {
		return ErrNotSupported
	}

	var unlinked []*provider.IdentityLink

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		links, _, err := store.List(ctx, userID, "", nil)
		if err != nil {
			return err
		}

		unlinked = make([]*provider.IdentityLink, 0, len(links))

		for _, l := range links {
			err := store.Unlink(ctx, userID, l.ID)
			if errors.Is(err, provider.ErrLinkNotFound) {
				continue
			}

			if err != nil {
				return err
			}

			unlinked = append(unlinked, l)
		}

		return nil
	}); err != nil {
		return err
	}

	for _, l := range unlinked {
		op.emit(ctx, event.Event{Type: event.TypeIdentityUnlinked, UserID: userID, Detail: map[string]any{"link_id": l.ID, "provider": l.Provider}})
	}

	return nil
}

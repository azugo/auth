package admin

import (
	"context"
	"errors"

	"azugo.io/auth/apikey"
	"azugo.io/auth/event"

	"azugo.io/core/paginator"
)

// ListAPIKeys returns userID's API keys without their hashes, ordered by CreatedAt descending.
func (op *Operator) ListAPIKeys(ctx context.Context, userID string, filter *apikey.Filter, page *paginator.Paginator) ([]*apikey.Key, *paginator.Paginator, error) {
	store := op.adm.auth.APIKeys()
	if store == nil {
		return nil, nil, ErrNotSupported
	}

	if userID == "" {
		return nil, nil, apikey.ErrNotFound
	}

	keys, pages, err := store.List(ctx, userID, filter, page)
	if err != nil {
		return nil, nil, err
	}

	out := make([]*apikey.Key, 0, len(keys))

	for _, k := range keys {
		cp := *k
		cp.Hash = nil
		out = append(out, &cp)
	}

	op.read(ctx, "apikeys", userID, nil)

	return out, pages, nil
}

// RevokeAPIKey revokes one of userID's API keys; an empty userID, another user's or a subject key
// is not found and an already revoked key is left as is.
func (op *Operator) RevokeAPIKey(ctx context.Context, userID, keyID string) error {
	store := op.adm.auth.APIKeys()
	if store == nil {
		return op.failed(ctx, event.TypeAPIKeyRevoked, userID, map[string]any{"key_id": keyID}, ErrNotSupported)
	}

	if userID == "" {
		return op.failed(ctx, event.TypeAPIKeyRevoked, userID, map[string]any{"key_id": keyID}, apikey.ErrNotFound)
	}

	key, err := store.Get(ctx, keyID)
	if err != nil {
		return op.failed(ctx, event.TypeAPIKeyRevoked, userID, map[string]any{"key_id": keyID}, err)
	}

	if key.UserID != userID || key.Subject != nil {
		return op.failed(ctx, event.TypeAPIKeyRevoked, userID, map[string]any{"key_id": keyID}, apikey.ErrNotFound)
	}

	if key.RevokedAt != nil {
		return nil
	}

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		err := store.Revoke(ctx, keyID)
		if errors.Is(err, apikey.ErrNotFound) {
			// A concurrent revoke already did it.
			return nil, nil
		}

		if err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeAPIKeyRevoked, UserID: userID, ClientID: key.ClientID, Detail: map[string]any{"key_id": keyID}}}, nil
	}); err != nil {
		return op.failed(ctx, event.TypeAPIKeyRevoked, userID, map[string]any{"key_id": keyID}, err)
	}

	return nil
}

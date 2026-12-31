package admin

import (
	"context"

	"azugo.io/auth"
	"azugo.io/auth/event"
	"azugo.io/auth/session"
)

// ListCredentials returns userID's enrolled passwordless credentials.
func (op *Operator) ListCredentials(ctx context.Context, userID string) ([]auth.PasswordlessCredential, error) {
	if op.adm.auth.Authn() == nil {
		return nil, ErrNotSupported
	}

	creds, err := op.adm.auth.PasswordlessCredentials(ctx, userID, "")
	if err != nil {
		return nil, err
	}

	op.read(ctx, "authn", userID, nil)

	return creds, nil
}

// RevokeCredential removes userID's passwordless credential id of method and revokes the
// sessions that signed in or last re-authenticated with it.
func (op *Operator) RevokeCredential(ctx context.Context, userID, method, id string) error {
	var sessions []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		events, revoked, err := op.adm.auth.RevokeCredential(ctx, userID, "", method, id)
		if err != nil {
			return nil, err
		}

		sessions = revoked

		return append(events, sessionRevokedEvents(revoked)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeAuthnRevoked, userID, map[string]any{"authenticator": method, "credential_id": id}, err)
	}

	op.adm.auth.DropFederatedHints(ctx, sessions)

	return nil
}

// RevokeAllCredentials removes every passwordless credential of userID and revokes the sessions
// that signed in with them.
func (op *Operator) RevokeAllCredentials(ctx context.Context, userID string) error {
	var sessions []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		events, revoked, err := op.adm.auth.RevokeAllCredentials(ctx, userID, "")
		if err != nil {
			return nil, err
		}

		sessions = revoked

		return append(events, sessionRevokedEvents(revoked)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeAuthnRevoked, userID, nil, err)
	}

	op.adm.auth.DropFederatedHints(ctx, sessions)

	return nil
}

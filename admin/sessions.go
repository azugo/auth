package admin

import (
	"context"

	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core/paginator"
)

// ListSessions returns userID's sessions, ordered by LastSeen descending.
func (op *Operator) ListSessions(ctx context.Context, userID string, filter *session.Filter, page *paginator.Paginator) ([]*session.Session, *paginator.Paginator, error) {
	return op.adm.auth.ListSessions(ctx, userID, filter, page)
}

// RevokeSession revokes one of userID's sessions; another user's session is not found, and an
// already revoked, expired or unknown one is a no-op without an event, as stores may delete
// revoked sessions.
func (op *Operator) RevokeSession(ctx context.Context, userID, sessionID string) error {
	sess, err := op.adm.auth.RevokeSession(ctx, userID, sessionID)
	if err != nil {
		return err
	}

	if sess != nil {
		op.emit(ctx, event.Event{Type: event.TypeSessionRevoked, UserID: userID, ClientID: sess.ClientID, Detail: map[string]any{"session_id": sessionID}})
	}

	return nil
}

// RevokeSessions revokes every valid session of userID and returns their IDs.
func (op *Operator) RevokeSessions(ctx context.Context, userID string) ([]string, error) {
	var revoked []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		var err error

		revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, "")

		return err
	}); err != nil {
		return nil, err
	}

	op.sessionsRevoked(ctx, revoked)

	ids := make([]string, 0, len(revoked))
	for _, s := range revoked {
		ids = append(ids, s.ID)
	}

	return ids, nil
}

// sessionsRevoked drops the federated hints of sessions revoked in a succeeded unit and emits one
// session.revoked event each.
func (op *Operator) sessionsRevoked(ctx context.Context, sessions []*session.Session) {
	op.adm.auth.DropFederatedHints(ctx, sessions)

	for _, s := range sessions {
		op.emit(ctx, event.Event{Type: event.TypeSessionRevoked, UserID: s.UserID, ClientID: s.ClientID, Detail: map[string]any{"session_id": s.ID}})
	}
}

package admin

import (
	"context"

	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core/paginator"
)

// ListSessions returns userID's sessions, ordered by LastSeen descending.
func (op *Operator) ListSessions(ctx context.Context, userID string, filter *session.Filter, page *paginator.Paginator) ([]*session.Session, *paginator.Paginator, error) {
	sessions, pages, err := op.adm.auth.ListSessions(ctx, userID, filter, page)
	if err != nil {
		return nil, nil, err
	}

	op.read(ctx, "sessions", userID, nil)

	return sessions, pages, nil
}

// RevokeSession revokes one of userID's sessions; another user's session is not found, and an
// already revoked, expired or unknown one is a no-op without an event, as stores may delete
// revoked sessions.
func (op *Operator) RevokeSession(ctx context.Context, userID, sessionID string) error {
	var revoked []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		revoked = nil

		sess, err := op.adm.auth.RevokeUserSession(ctx, userID, sessionID)
		if err != nil || sess == nil {
			return nil, err
		}

		revoked = []*session.Session{sess}

		return sessionRevokedEvents(revoked), nil
	}); err != nil {
		return op.failed(ctx, event.TypeSessionRevoked, userID, map[string]any{"session_id": sessionID}, err)
	}

	op.adm.auth.DropFederatedHints(ctx, revoked)

	return nil
}

// RevokeSessions revokes every valid session of userID and returns their IDs.
func (op *Operator) RevokeSessions(ctx context.Context, userID string) ([]string, error) {
	var revoked []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		var err error

		if revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, ""); err != nil {
			return nil, err
		}

		return sessionRevokedEvents(revoked), nil
	}); err != nil {
		return nil, op.failed(ctx, event.TypeSessionRevoked, userID, nil, err)
	}

	op.adm.auth.DropFederatedHints(ctx, revoked)

	ids := make([]string, 0, len(revoked))
	for _, s := range revoked {
		ids = append(ids, s.ID)
	}

	return ids, nil
}

// sessionRevokedEvents returns one session.revoked event per revoked session.
func sessionRevokedEvents(sessions []*session.Session) []event.Event {
	events := make([]event.Event, 0, len(sessions))
	for _, s := range sessions {
		events = append(events, event.Event{Type: event.TypeSessionRevoked, UserID: s.UserID, ClientID: s.ClientID, Detail: map[string]any{"session_id": s.ID}})
	}

	return events
}

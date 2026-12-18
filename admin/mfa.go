package admin

import (
	"context"
	"errors"
	"slices"

	"azugo.io/auth"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"
)

// ListMFA returns userID's MFA enrollments.
func (op *Operator) ListMFA(ctx context.Context, userID string) ([]auth.MFAEnrollment, error) {
	store := op.adm.auth.MFA()
	if store == nil {
		return nil, ErrNotSupported
	}

	enrolled, err := store.List(ctx, userID)
	if err != nil {
		return nil, err
	}

	out := make([]auth.MFAEnrollment, 0, len(enrolled))
	for _, e := range enrolled {
		out = append(out, auth.MFAEnrollment{ID: e.ID, Method: e.Method, Label: e.Label, CreatedAt: e.CreatedAt, LastUsedAt: e.LastUsedAt})
	}

	op.read(ctx, "mfa", userID, nil)

	return out, nil
}

// RevokeMFAEnrollment removes one of userID's MFA enrollments in method and revokes the sessions
// that passed MFA with it.
func (op *Operator) RevokeMFAEnrollment(ctx context.Context, userID, method, id string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, map[string]any{"method": method, "enrollment_id": id}, ErrNotSupported)
	}

	var sessions []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		enrolled, err := store.List(ctx, userID)
		if err != nil {
			return nil, err
		}

		i := slices.IndexFunc(enrolled, func(e *mfa.Enrollment) bool { return e.ID == id && e.Method == method })
		if i < 0 {
			return nil, mfa.ErrNotEnrolled
		}

		events, err := revokeEnrollments(ctx, store, userID, enrolled[i:i+1])
		if err != nil {
			return nil, err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled[i:i+1]); err != nil && !errors.Is(err, ErrNotSupported) {
			return nil, err
		}

		return append(events, sessionRevokedEvents(sessions)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, map[string]any{"method": method, "enrollment_id": id}, err)
	}

	op.adm.auth.DropFederatedHints(ctx, sessions)

	return nil
}

// RevokeMFA removes every enrollment of userID in method and revokes the sessions that passed MFA
// with them.
func (op *Operator) RevokeMFA(ctx context.Context, userID, method string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, map[string]any{"method": method}, ErrNotSupported)
	}

	var sessions []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		enrolled, err := mfa.Enrolled(ctx, store, userID, method)
		if err != nil {
			return nil, err
		}

		if len(enrolled) == 0 {
			return nil, mfa.ErrNotEnrolled
		}

		events, err := revokeEnrollments(ctx, store, userID, enrolled)
		if err != nil {
			return nil, err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled); err != nil && !errors.Is(err, ErrNotSupported) {
			return nil, err
		}

		return append(events, sessionRevokedEvents(sessions)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, map[string]any{"method": method}, err)
	}

	op.adm.auth.DropFederatedHints(ctx, sessions)

	return nil
}

// RevokeAllMFA removes every MFA enrollment of userID and revokes the sessions that passed MFA
// with them.
func (op *Operator) RevokeAllMFA(ctx context.Context, userID string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, nil, ErrNotSupported)
	}

	var sessions []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		enrolled, err := store.List(ctx, userID)
		if err != nil {
			return nil, err
		}

		if len(enrolled) == 0 {
			return nil, mfa.ErrNotEnrolled
		}

		events, err := revokeEnrollments(ctx, store, userID, enrolled)
		if err != nil {
			return nil, err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled); err != nil && !errors.Is(err, ErrNotSupported) {
			return nil, err
		}

		return append(events, sessionRevokedEvents(sessions)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeMFARevoked, userID, nil, err)
	}

	op.adm.auth.DropFederatedHints(ctx, sessions)

	return nil
}

// revokeEnrollments removes enrolled from userID's enrollments and returns an mfa.revoked event
// for each it removed, skipping those a concurrent request already removed.
func revokeEnrollments(ctx context.Context, store mfa.Store, userID string, enrolled []*mfa.Enrollment) ([]event.Event, error) {
	events := make([]event.Event, 0, len(enrolled))

	for _, e := range enrolled {
		err := store.Revoke(ctx, userID, e.ID)
		if errors.Is(err, mfa.ErrNotEnrolled) {
			continue
		}

		if err != nil {
			return nil, err
		}

		events = append(events, event.Event{Type: event.TypeMFARevoked, UserID: userID, Detail: map[string]any{"method": e.Method, "enrollment_id": e.ID}})
	}

	return events, nil
}

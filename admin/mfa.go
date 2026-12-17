package admin

import (
	"context"
	"errors"
	"slices"
	"time"

	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"
)

// MFAEnrollment describes one of a user's MFA enrollments, without its secret.
type MFAEnrollment struct {
	ID         string
	Method     string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// ListMFA returns userID's MFA enrollments.
func (op *Operator) ListMFA(ctx context.Context, userID string) ([]MFAEnrollment, error) {
	store := op.adm.auth.MFA()
	if store == nil {
		return nil, ErrNotSupported
	}

	enrolled, err := store.List(ctx, userID)
	if err != nil {
		return nil, err
	}

	out := make([]MFAEnrollment, 0, len(enrolled))
	for _, e := range enrolled {
		out = append(out, MFAEnrollment{ID: e.ID, Method: e.Method, Label: e.Label, CreatedAt: e.CreatedAt, LastUsedAt: e.LastUsedAt})
	}

	return out, nil
}

// RevokeMFAEnrollment removes one of userID's MFA enrollments and revokes the sessions that passed
// MFA with it.
func (op *Operator) RevokeMFAEnrollment(ctx context.Context, userID, id string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return ErrNotSupported
	}

	var revoked []*mfa.Enrollment

	var sessions []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		enrolled, err := store.List(ctx, userID)
		if err != nil {
			return err
		}

		i := slices.IndexFunc(enrolled, func(e *mfa.Enrollment) bool { return e.ID == id })
		if i < 0 {
			return mfa.ErrNotEnrolled
		}

		if revoked, err = revokeEnrollments(ctx, store, userID, enrolled[i:i+1]); err != nil {
			return err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled[i:i+1]); errors.Is(err, ErrNotSupported) {
			return nil
		}

		return err
	}); err != nil {
		return err
	}

	op.emitMFARevoked(ctx, userID, revoked)
	op.sessionsRevoked(ctx, sessions)

	return nil
}

// RevokeMFA removes every enrollment of userID in method and revokes the sessions that passed MFA
// with them.
func (op *Operator) RevokeMFA(ctx context.Context, userID, method string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return ErrNotSupported
	}

	var revoked []*mfa.Enrollment

	var sessions []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		enrolled, err := mfa.Enrolled(ctx, store, userID, method)
		if err != nil {
			return err
		}

		if len(enrolled) == 0 {
			return mfa.ErrNotEnrolled
		}

		if revoked, err = revokeEnrollments(ctx, store, userID, enrolled); err != nil {
			return err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled); errors.Is(err, ErrNotSupported) {
			return nil
		}

		return err
	}); err != nil {
		return err
	}

	op.emitMFARevoked(ctx, userID, revoked)
	op.sessionsRevoked(ctx, sessions)

	return nil
}

// RevokeAllMFA removes every MFA enrollment of userID and revokes the sessions that passed MFA
// with them.
func (op *Operator) RevokeAllMFA(ctx context.Context, userID string) error {
	store := op.adm.auth.MFA()
	if store == nil {
		return ErrNotSupported
	}

	var revoked []*mfa.Enrollment

	var sessions []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		enrolled, err := store.List(ctx, userID)
		if err != nil {
			return err
		}

		if len(enrolled) == 0 {
			return mfa.ErrNotEnrolled
		}

		if revoked, err = revokeEnrollments(ctx, store, userID, enrolled); err != nil {
			return err
		}

		if sessions, err = op.adm.auth.RevokeMFASessions(ctx, userID, "", enrolled); errors.Is(err, ErrNotSupported) {
			return nil
		}

		return err
	}); err != nil {
		return err
	}

	op.emitMFARevoked(ctx, userID, revoked)
	op.sessionsRevoked(ctx, sessions)

	return nil
}

// revokeEnrollments removes enrolled from userID's enrollments and returns the ones it removed,
// skipping those a concurrent request already removed.
func revokeEnrollments(ctx context.Context, store mfa.Store, userID string, enrolled []*mfa.Enrollment) ([]*mfa.Enrollment, error) {
	revoked := make([]*mfa.Enrollment, 0, len(enrolled))

	for _, e := range enrolled {
		err := store.Revoke(ctx, userID, e.ID)
		if errors.Is(err, mfa.ErrNotEnrolled) {
			continue
		}

		if err != nil {
			return nil, err
		}

		revoked = append(revoked, e)
	}

	return revoked, nil
}

// emitMFARevoked emits one mfa.revoked event per revoked enrollment.
func (op *Operator) emitMFARevoked(ctx context.Context, userID string, revoked []*mfa.Enrollment) {
	for _, e := range revoked {
		op.emit(ctx, event.Event{Type: event.TypeMFARevoked, UserID: userID, Detail: map[string]any{"method": e.Method, "enrollment_id": e.ID}})
	}
}

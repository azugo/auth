package admin

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
)

func newMFATestOperator(t *testing.T) (*Operator, *events) {
	t.Helper()

	store := mfa.NewMemoryStore()

	for _, e := range []*mfa.Enrollment{
		{ID: "e1", UserID: "alice", Method: "totp", Secret: []byte("s1")},
		{ID: "e2", UserID: "alice", Method: "totp", Secret: []byte("s2")},
		{ID: "e3", UserID: "alice", Method: "recovery", Secret: []byte("s3")},
		{ID: "e4", UserID: "bob", Method: "totp", Secret: []byte("s4")},
	} {
		qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), e)))
	}

	return newTestOperator(t, auth.MFAStore(store))
}

func TestListMFA(t *testing.T) {
	op, _ := newMFATestOperator(t)

	enrolled, err := op.ListMFA(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(enrolled, 3))
	qt.Check(t, qt.Equals(enrolled[0].Method, "totp"))
}

func TestRevokeMFAEnrollment(t *testing.T) {
	op, ev := newMFATestOperator(t)

	qt.Assert(t, qt.IsNil(op.RevokeMFAEnrollment(context.Background(), "alice", "totp", "e1")))

	enrolled, err := op.ListMFA(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(enrolled, 2))

	got := ev.ofType(event.TypeMFARevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["method"], any("totp")))
	qt.Check(t, qt.Equals(got[0].Detail["enrollment_id"], any("e1")))

	// Another user's enrollment is not found.
	err = op.RevokeMFAEnrollment(context.Background(), "alice", "totp", "e4")
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))

	// An enrollment of another method is not found.
	err = op.RevokeMFAEnrollment(context.Background(), "alice", "totp", "e3")
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))
}

func TestRevokeMFA(t *testing.T) {
	op, ev := newMFATestOperator(t)

	qt.Assert(t, qt.IsNil(op.RevokeMFA(context.Background(), "alice", "totp")))

	enrolled, err := op.ListMFA(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(enrolled, 1))
	qt.Check(t, qt.Equals(enrolled[0].Method, "recovery"))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 2))

	err = op.RevokeMFA(context.Background(), "alice", "totp")
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))
}

func TestRevokeAllMFA(t *testing.T) {
	op, ev := newMFATestOperator(t)

	qt.Assert(t, qt.IsNil(op.RevokeAllMFA(context.Background(), "alice")))

	enrolled, err := op.ListMFA(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(enrolled, 0))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 3))

	enrolled, err = op.ListMFA(context.Background(), "bob")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(enrolled, 1))

	err = op.RevokeAllMFA(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 3))
}

// createMFASession stores an active session of alice that passed MFA with method and enrollment id.
func createMFASession(t *testing.T, op *Operator, method, id string) string {
	t.Helper()

	s := &session.Session{UserID: "alice", ClientID: "spa", Status: session.StatusActive, MFAMethod: method, MFAEnrollmentID: id, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	qt.Assert(t, qt.IsNil(op.adm.auth.Sessions().Create(context.Background(), s)))

	return s.ID
}

func sessionValid(t *testing.T, op *Operator, id string) bool {
	t.Helper()

	s, err := op.adm.auth.Sessions().Get(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))

	return s.Valid()
}

func TestRevokeMFAEnrollmentRevokesSessions(t *testing.T) {
	op, ev := newMFATestOperator(t)

	used := createMFASession(t, op, "totp", "e1")
	other := createMFASession(t, op, "totp", "e2")
	plain := createMFASession(t, op, "", "")

	qt.Assert(t, qt.IsNil(op.RevokeMFAEnrollment(context.Background(), "alice", "totp", "e1")))

	qt.Check(t, qt.IsFalse(sessionValid(t, op, used)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, other)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, plain)))

	got := ev.ofType(event.TypeSessionRevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["session_id"], any(used)))
}

func TestRevokeMFARevokesSessionsByMethod(t *testing.T) {
	op, _ := newMFATestOperator(t)

	unreported := createMFASession(t, op, "totp", "")
	recovery := createMFASession(t, op, "recovery", "")

	qt.Assert(t, qt.IsNil(op.RevokeMFA(context.Background(), "alice", "totp")))

	qt.Check(t, qt.IsFalse(sessionValid(t, op, unreported)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, recovery)))

	qt.Assert(t, qt.IsNil(op.RevokeAllMFA(context.Background(), "alice")))
	qt.Check(t, qt.IsFalse(sessionValid(t, op, recovery)))
}

// racedMFA reports the enrollment gone as already removed by a concurrent request.
type racedMFA struct {
	mfa.Store

	gone string
}

func (r racedMFA) Revoke(ctx context.Context, userID, id string) error {
	err := r.Store.Revoke(ctx, userID, id)
	if err == nil && id == r.gone {
		return mfa.ErrNotEnrolled
	}

	return err
}

func newRacedMFATestOperator(t *testing.T, gone string) (*Operator, *events) {
	t.Helper()

	store := mfa.NewMemoryStore()

	for _, e := range []*mfa.Enrollment{
		{ID: "e1", UserID: "alice", Method: "totp"},
		{ID: "e2", UserID: "alice", Method: "totp"},
	} {
		qt.Assert(t, qt.IsNil(store.Enroll(context.Background(), e)))
	}

	return newTestOperator(t, auth.MFAStore(racedMFA{Store: store, gone: gone}))
}

func TestRevokeMFAEnrollmentConcurrentlyRemoved(t *testing.T) {
	op, ev := newRacedMFATestOperator(t, "e1")
	used := createMFASession(t, op, "totp", "e1")

	qt.Assert(t, qt.IsNil(op.RevokeMFAEnrollment(context.Background(), "alice", "totp", "e1")))

	qt.Check(t, qt.IsFalse(sessionValid(t, op, used)))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeMFARevoked), 0))
}

func TestRevokeMFAConcurrentlyRemoved(t *testing.T) {
	op, ev := newRacedMFATestOperator(t, "e1")
	used := createMFASession(t, op, "totp", "e1")

	qt.Assert(t, qt.IsNil(op.RevokeMFA(context.Background(), "alice", "totp")))

	qt.Check(t, qt.IsFalse(sessionValid(t, op, used)))

	got := ev.ofType(event.TypeMFARevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["enrollment_id"], any("e2")))
}

package webauthn

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth/contract"
	"azugo.io/auth/internal/passkeytest"
	"azugo.io/auth/mfa"

	"github.com/go-quicktest/qt"
)

func open(t *testing.T, store mfa.Store) mfa.Method {
	t.Helper()

	m, err := driver{}.Open(store, &contract.MFAMethodConfig{Name: "key", Driver: DriverName, Config: map[string]string{
		"rp_id": passkeytest.RPID, "origins": passkeytest.Origin,
	}})
	qt.Assert(t, qt.IsNil(err))

	return m
}

// enroll registers d for userID and stores the enrollment the way the library does.
func enroll(t *testing.T, m mfa.Method, store mfa.Store, d *passkeytest.Device, userID, id string) {
	t.Helper()

	ctx := context.Background()

	data, err := m.BeginEnroll(ctx, userID, contract.UserInfo{ID: userID, Name: "Alice"})
	qt.Assert(t, qt.IsNil(err))

	secret, err := m.FinishEnroll(ctx, userID, data.State, d.Create(t, data.Data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(store.Enroll(ctx, &mfa.Enrollment{ID: id, UserID: userID, Method: "key", Secret: secret, CreatedAt: time.Now()})))
}

func TestOpenValidatesConfig(t *testing.T) {
	for name, tt := range map[string]struct {
		config map[string]string
		want   string
	}{
		"no rp_id":     {map[string]string{"origins": passkeytest.Origin}, ".*rp_id is required.*"},
		"verification": {map[string]string{"rp_id": passkeytest.RPID, "origins": passkeytest.Origin, "user_verification": "sometimes"}, ".*invalid user_verification.*"},
		"no origins":   {map[string]string{"rp_id": passkeytest.RPID}, "webauthn: .*"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := driver{}.Open(mfa.NewMemoryStore(), &contract.MFAMethodConfig{Config: tt.config})
			qt.Check(t, qt.ErrorMatches(err, tt.want))
		})
	}
}

func TestEnrollAndVerify(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemoryStore()
	m := open(t, store)
	first := passkeytest.NewDevice(t)
	second := passkeytest.NewDevice(t)

	qt.Check(t, qt.Equals(mfa.MethodInteraction(m), "webauthn"))
	qt.Check(t, qt.DeepEquals(mfa.MethodAMR(m), []string{"key", "mfa"}))
	qt.Check(t, qt.IsTrue(mfa.MethodSilent(m)))

	_, _, err := m.BeginVerify(ctx, "user-1", time.Time{})
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))

	enroll(t, m, store, first, "user-1", "e1")
	enroll(t, m, store, second, "user-1", "e2")

	challenge, data, err := m.BeginVerify(ctx, "user-1", time.Time{})
	qt.Assert(t, qt.IsNil(err))

	publicKey, _ := data["publicKey"].(map[string]any)
	allowed, _ := publicKey["allowCredentials"].([]any)
	qt.Check(t, qt.HasLen(allowed, 2))
	qt.Check(t, qt.Equals(publicKey["userVerification"], any("discouraged")))

	// The enrollment that answered is named.
	v, err := m.Verify(ctx, "user-1", challenge, second.Get(t, data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(v, mfa.Verification{Result: mfa.VerifyApproved, EnrollmentID: "e2"}))

	// A counter that did not advance is refused as a copy.
	second.Count--

	v, err = m.Verify(ctx, "user-1", challenge, second.Get(t, data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(v, mfa.Verification{Result: mfa.VerifyDenied, EnrollmentID: "e2", Reason: "credential cloned"}))
}

func TestVerifyDenied(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemoryStore()
	m := open(t, store)
	d := passkeytest.NewDevice(t)
	stranger := passkeytest.NewDevice(t)

	enroll(t, m, store, d, "user-1", "e1")
	enroll(t, m, store, stranger, "user-2", "e2")

	challenge, data, err := m.BeginVerify(ctx, "user-1", time.Time{})
	qt.Assert(t, qt.IsNil(err))

	_, other, err := m.BeginVerify(ctx, "user-1", time.Time{})
	qt.Assert(t, qt.IsNil(err))

	for name, response := range map[string]map[string]any{
		"no response":         nil,
		"malformed":           {"code": "123456"},
		"other origin":        d.Get(t, data, "https://evil.example"),
		"other challenge":     d.Get(t, other, passkeytest.Origin),
		"other account's key": stranger.Get(t, data, passkeytest.Origin),
		"never enrolled":      passkeytest.NewDevice(t).Get(t, data, passkeytest.Origin),
	} {
		t.Run(name, func(t *testing.T) {
			v, err := m.Verify(ctx, "user-1", challenge, response)
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(v.Result, mfa.VerifyDenied))
		})
	}

	v, err := m.Verify(ctx, "user-1", "", d.Get(t, data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(v.Result, mfa.VerifyDenied))
}

func TestEnrollRejected(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemoryStore()
	m := open(t, store)
	d := passkeytest.NewDevice(t)

	enroll(t, m, store, d, "user-1", "e1")

	data, err := m.BeginEnroll(ctx, "user-1", contract.UserInfo{ID: "user-1"})
	qt.Assert(t, qt.IsNil(err))

	publicKey, _ := data.Data["publicKey"].(map[string]any)
	excluded, _ := publicKey["excludeCredentials"].([]any)
	qt.Check(t, qt.HasLen(excluded, 1))

	for name, tt := range map[string]struct {
		userID   string
		state    []byte
		response map[string]any
	}{
		"already enrolled": {"user-1", data.State, d.Create(t, data.Data, passkeytest.Origin)},
		"other origin":     {"user-1", data.State, passkeytest.NewDevice(t).Create(t, data.Data, "https://evil.example")},
		"other account":    {"user-2", data.State, passkeytest.NewDevice(t).Create(t, data.Data, passkeytest.Origin)},
		"no state":         {"user-1", nil, passkeytest.NewDevice(t).Create(t, data.Data, passkeytest.Origin)},
		"malformed":        {"user-1", data.State, map[string]any{"id": "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := m.FinishEnroll(ctx, tt.userID, tt.state, tt.response)
			qt.Check(t, qt.ErrorIs(err, mfa.ErrInvalidResponse))
		})
	}
}

func TestBeginVerifySkipsLaterEnrollments(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemoryStore()
	m := open(t, store)

	enroll(t, m, store, passkeytest.NewDevice(t), "user-1", "e1")

	cutoff := time.Now()

	enroll(t, m, store, passkeytest.NewDevice(t), "user-1", "e2")

	_, data, err := m.BeginVerify(ctx, "user-1", cutoff)
	qt.Assert(t, qt.IsNil(err))

	publicKey, _ := data["publicKey"].(map[string]any)
	allowed, _ := publicKey["allowCredentials"].([]any)
	qt.Check(t, qt.HasLen(allowed, 1))

	_, _, err = m.BeginVerify(ctx, "user-1", cutoff.Add(-time.Hour))
	qt.Check(t, qt.ErrorIs(err, mfa.ErrNotEnrolled))
}

func TestVerifyAfterAnotherKeyWasRemoved(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemoryStore()
	m := open(t, store)
	kept := passkeytest.NewDevice(t)
	later := passkeytest.NewDevice(t)

	enroll(t, m, store, passkeytest.NewDevice(t), "user-1", "e1")
	enroll(t, m, store, kept, "user-1", "e2")

	challenge, data, err := m.BeginVerify(ctx, "user-1", time.Time{})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(store.Revoke(ctx, "user-1", "e1")))

	v, err := m.Verify(ctx, "user-1", challenge, kept.Get(t, data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(v.Result, mfa.VerifyApproved))

	// With every offered key gone, one enrolled since does not answer in their place.
	qt.Assert(t, qt.IsNil(store.Revoke(ctx, "user-1", "e2")))
	enroll(t, m, store, later, "user-1", "e3")

	v, err = m.Verify(ctx, "user-1", challenge, later.Get(t, data, passkeytest.Origin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(v.Result, mfa.VerifyDenied))
}

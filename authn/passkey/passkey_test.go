package passkey

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"azugo.io/auth/authn"
	"azugo.io/auth/contract"
	"azugo.io/auth/internal/passkeytest"

	"github.com/go-quicktest/qt"
)

const (
	testRPID   = passkeytest.RPID
	testOrigin = passkeytest.Origin
)

func open(t *testing.T, store authn.Store, config map[string]string) authn.Authenticator {
	t.Helper()

	a, err := driver{}.Open(store, &contract.AuthenticatorConfig{Name: "passkey", Driver: DriverName, Config: config})
	qt.Assert(t, qt.IsNil(err))

	return a
}

// enroll registers d for userID and stores the credential the way the library does.
func enroll(t *testing.T, a authn.Authenticator, store authn.Store, d *passkeytest.Device, userID string) *authn.Credential {
	t.Helper()

	ctx := context.Background()
	e := &authn.Enrollment{Method: "passkey", User: contract.UserInfo{ID: userID, Name: "Alice"}}

	ch, err := a.(authn.Enroller).BeginEnroll(ctx, e)
	qt.Assert(t, qt.IsNil(err))

	cred, err := a.(authn.Enroller).FinishEnroll(ctx, e, ch.State, d.Create(t, ch.Data, testOrigin))
	qt.Assert(t, qt.IsNil(err))

	cred.UserID = userID
	cred.Method = "passkey"
	qt.Assert(t, qt.IsNil(store.Create(ctx, cred)))

	return cred
}

func TestOpenValidatesConfig(t *testing.T) {
	_, err := driver{}.Open(nil, &contract.AuthenticatorConfig{Config: map[string]string{"rp_id": testRPID, "origins": testOrigin}})
	qt.Check(t, qt.ErrorMatches(err, ".*AuthenticatorStore is required"))

	store := authn.NewMemoryStore()

	_, err = driver{}.Open(store, &contract.AuthenticatorConfig{Config: map[string]string{"origins": testOrigin}})
	qt.Check(t, qt.ErrorMatches(err, ".*rp_id is required"))

	_, err = driver{}.Open(store, &contract.AuthenticatorConfig{Config: map[string]string{"rp_id": testRPID}})
	qt.Check(t, qt.IsNotNil(err))

	_, err = driver{}.Open(store, &contract.AuthenticatorConfig{Config: map[string]string{"rp_id": testRPID, "origins": testOrigin, "user_verification": "sometimes"}})
	qt.Check(t, qt.ErrorMatches(err, ".*invalid user_verification.*"))
}

func TestEnrollAndSignIn(t *testing.T) {
	ctx := context.Background()
	store := authn.NewMemoryStore()
	a := open(t, store, map[string]string{"rp_id": testRPID, "origins": testOrigin + ", https://app.example.com"})
	d := passkeytest.NewDevice(t)

	qt.Check(t, qt.Equals(authn.MethodInteraction(a), Interaction))

	cred := enroll(t, a, store, d, "user-1")
	qt.Check(t, qt.Equals(cred.ID, passkeytest.B64(d.ID)))

	// A sign-in needs no identifier: the passkey names its credential.
	flow := &authn.Flow{ID: "flow-1", Method: "passkey"}

	ch, err := a.Begin(ctx, flow)
	qt.Assert(t, qt.IsNil(err))

	identity, err := a.Finish(ctx, flow, ch.State, d.Get(t, ch.Data, testOrigin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(identity.UserID, "user-1"))
	qt.Check(t, qt.Equals(identity.CredentialID, cred.ID))

	// The signature counter is stored, so replaying the same assertion fails as a copy.
	after, err := store.Get(ctx, "passkey", cred.ID)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.DeepEquals(after.Secret, cred.Secret)))

	ch, err = a.Begin(ctx, flow)
	qt.Assert(t, qt.IsNil(err))

	d.Count--

	_, err = a.Finish(ctx, flow, ch.State, d.Get(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	var cloned *authn.CloneError
	qt.Assert(t, qt.ErrorAs(err, &cloned))
	qt.Check(t, qt.Equals(cloned.UserID, "user-1"))
	qt.Check(t, qt.Equals(cloned.CredentialID, cred.ID))
}

func TestSignInRejected(t *testing.T) {
	ctx := context.Background()
	store := authn.NewMemoryStore()
	a := open(t, store, map[string]string{"rp_id": testRPID, "origins": testOrigin})
	d := passkeytest.NewDevice(t)
	flow := &authn.Flow{ID: "flow-1", Method: "passkey"}

	enroll(t, a, store, d, "user-1")

	ch, err := a.Begin(ctx, flow)
	qt.Assert(t, qt.IsNil(err))

	// An assertion for another origin.
	_, err = a.Finish(ctx, flow, ch.State, d.Get(t, ch.Data, "https://evil.example"))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// An answer to another challenge.
	other, err := a.Begin(ctx, flow)
	qt.Assert(t, qt.IsNil(err))

	_, err = a.Finish(ctx, flow, ch.State, d.Get(t, other.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// A passkey that was never enrolled.
	_, err = a.Finish(ctx, flow, ch.State, passkeytest.NewDevice(t).Get(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// A signature by another key under the enrolled credential ID.
	forged := passkeytest.NewDevice(t)
	forged.ID = d.ID
	forged.UserID = d.UserID

	_, err = a.Finish(ctx, flow, ch.State, forged.Get(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// A user handle of another account.
	d.UserID = []byte("user-2")

	_, err = a.Finish(ctx, flow, ch.State, d.Get(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// A malformed response or state.
	_, err = a.Finish(ctx, flow, ch.State, map[string]any{"id": "x"})
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	_, err = a.Finish(ctx, flow, nil, d.Get(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))
}

func TestEnrollRejected(t *testing.T) {
	ctx := context.Background()
	store := authn.NewMemoryStore()
	a := open(t, store, map[string]string{"rp_id": testRPID, "origins": testOrigin})
	e := &authn.Enrollment{Method: "passkey", User: contract.UserInfo{ID: "user-1"}}

	ch, err := a.(authn.Enroller).BeginEnroll(ctx, e)
	qt.Assert(t, qt.IsNil(err))

	// An attestation for another origin.
	_, err = a.(authn.Enroller).FinishEnroll(ctx, e, ch.State, passkeytest.NewDevice(t).Create(t, ch.Data, "https://evil.example"))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))

	// A challenge opened for another account.
	_, err = a.(authn.Enroller).FinishEnroll(ctx, &authn.Enrollment{Method: "passkey", User: contract.UserInfo{ID: "user-2"}}, ch.State, passkeytest.NewDevice(t).Create(t, ch.Data, testOrigin))
	qt.Check(t, qt.ErrorIs(err, authn.ErrVerificationFailed))
}

func TestEnrollExcludesEnrolledPasskeys(t *testing.T) {
	store := authn.NewMemoryStore()
	a := open(t, store, map[string]string{"rp_id": testRPID, "origins": testOrigin})
	d := passkeytest.NewDevice(t)

	enroll(t, a, store, d, "user-1")

	ch, err := a.(authn.Enroller).BeginEnroll(context.Background(), &authn.Enrollment{Method: "passkey", User: contract.UserInfo{ID: "user-1"}})
	qt.Assert(t, qt.IsNil(err))

	publicKey, _ := ch.Data["publicKey"].(map[string]any)
	excluded, _ := publicKey["excludeCredentials"].([]any)
	qt.Assert(t, qt.HasLen(excluded, 1))

	first, _ := excluded[0].(map[string]any)
	qt.Check(t, qt.Equals(first["id"], any(passkeytest.B64(d.ID))))

	// The account's passkeys must be discoverable and user-verified.
	selection, _ := publicKey["authenticatorSelection"].(map[string]any)
	qt.Check(t, qt.Equals(selection["residentKey"], any("required")))
	qt.Check(t, qt.Equals(selection["userVerification"], any("required")))
}

func TestUserHandleIsDigestOfUserID(t *testing.T) {
	ctx := context.Background()
	store := authn.NewMemoryStore()
	a := open(t, store, map[string]string{"rp_id": testRPID, "origins": testOrigin})
	d := passkeytest.NewDevice(t)

	// Longer than the 64 bytes a WebAuthn user handle may hold.
	userID := "urn:tenant:acme-production:user:" + strings.Repeat("3f2c9a1e", 8) + "@example.com"

	enroll(t, a, store, d, userID)

	// The passkey holds a fixed-size handle without the identifier in it.
	qt.Check(t, qt.HasLen(d.UserID, 32))
	qt.Check(t, qt.IsFalse(bytes.Contains(d.UserID, []byte("acme"))))

	flow := &authn.Flow{ID: "flow-1", Method: "passkey"}

	ch, err := a.Begin(ctx, flow)
	qt.Assert(t, qt.IsNil(err))

	identity, err := a.Finish(ctx, flow, ch.State, d.Get(t, ch.Data, testOrigin))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(identity.UserID, userID))
}

// Package webauthn is the built-in WebAuthn second-factor driver: a security key or platform
// authenticator confirms a sign-in made with another method.
//
// Import it for its side effect of registering the "webauthn" driver:
//
//	import _ "azugo.io/auth/mfa/webauthn"
package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"azugo.io/auth/contract"
	"azugo.io/auth/internal/relyingparty"
	"azugo.io/auth/mfa"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/goccy/go-json"
)

// DriverName is the registered driver name.
const DriverName = "webauthn"

// Interaction is the interaction hint of the method: the client answers with the WebAuthn API.
const Interaction = relyingparty.Interaction

func init() {
	mfa.Register(DriverName, driver{})
}

type driver struct{}

// Open creates the WebAuthn method. Config keys: rp_id (the relying party domain, required),
// origins (comma-separated origins of the pages that use it, required), rp_name (shown by the
// browser, default rp_id), user_verification (required|preferred|discouraged, default
// discouraged).
func (driver) Open(store mfa.Store, cfg *contract.MFAMethodConfig) (mfa.Method, error) {
	if cfg.Config["rp_id"] == "" {
		return nil, fmt.Errorf("webauthn: rp_id is required: %w", mfa.ErrNotConfigured)
	}

	web, err := relyingparty.New(cfg.Config, protocol.AuthenticatorSelection{
		RequireResidentKey: protocol.ResidentKeyNotRequired(),
		ResidentKey:        protocol.ResidentKeyRequirementDiscouraged,
		UserVerification:   protocol.VerificationDiscouraged,
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}

	return &method{web: web, store: store, name: cfg.Name}, nil
}

type method struct {
	web   *webauthn.WebAuthn
	store mfa.Store
	name  string
}

// account returns the WebAuthn user of userID and its enrollments made before enrolledBefore, or all
// when it is zero, in the order of its credentials.
func (m *method) account(ctx context.Context, userID string, enrolledBefore time.Time) (*relyingparty.User, []*mfa.Enrollment, error) {
	enrollments, err := mfa.Enrolled(ctx, m.store, userID, m.name)
	if err != nil {
		return nil, nil, err
	}

	if !enrolledBefore.IsZero() {
		enrollments = slices.DeleteFunc(enrollments, func(e *mfa.Enrollment) bool { return !e.CreatedAt.Before(enrolledBefore) })
	}

	// A passkey under the same handle would be replaced on the device, so this one differs from it.
	handle := sha256.Sum256([]byte("mfa:" + userID))
	u := &relyingparty.User{Handle: handle[:], Credentials: make([]webauthn.Credential, len(enrollments))}

	for i, e := range enrollments {
		if err := json.Unmarshal(e.Secret, &u.Credentials[i]); err != nil {
			return nil, nil, fmt.Errorf("webauthn: stored credential: %w", err)
		}
	}

	return u, enrollments, nil
}

// BeginEnroll opens a creation challenge excluding the enrolled authenticators.
func (m *method) BeginEnroll(ctx context.Context, userID string, info contract.UserInfo) (mfa.EnrollmentData, error) {
	u, _, err := m.account(ctx, userID, time.Time{})
	if err != nil {
		return mfa.EnrollmentData{}, err
	}

	u.Name = relyingparty.AccountName(userID, info)

	options, session, err := m.web.BeginRegistration(u, webauthn.WithExclusions(webauthn.Credentials(u.Credentials).CredentialDescriptors()))
	if err != nil {
		return mfa.EnrollmentData{}, err
	}

	data, err := relyingparty.ClientData(options)
	if err != nil {
		return mfa.EnrollmentData{}, err
	}

	state, err := json.Marshal(session)
	if err != nil {
		return mfa.EnrollmentData{}, err
	}

	return mfa.EnrollmentData{Data: data, State: state}, nil
}

// FinishEnroll verifies the attestation and returns the new credential.
func (m *method) FinishEnroll(ctx context.Context, userID string, state []byte, response map[string]any) ([]byte, error) {
	var session webauthn.SessionData
	if err := json.Unmarshal(state, &session); err != nil {
		return nil, mfa.ErrInvalidResponse
	}

	parsed, err := relyingparty.ParseAttestation(response)
	if err != nil {
		return nil, mfa.ErrInvalidResponse
	}

	u, _, err := m.account(ctx, userID, time.Time{})
	if err != nil {
		return nil, err
	}

	created, err := m.web.CreateCredential(u, session, parsed)
	if err != nil {
		return nil, mfa.ErrInvalidResponse
	}

	// The exclusion list binds only an honest client.
	for _, c := range u.Credentials {
		if bytes.Equal(c.ID, created.ID) {
			return nil, mfa.ErrInvalidResponse
		}
	}

	return json.Marshal(created)
}

// BeginVerify opens an assertion challenge for the user's enrolled authenticators; the handle is
// the ceremony state.
func (m *method) BeginVerify(ctx context.Context, userID string, enrolledBefore time.Time) (string, map[string]any, error) {
	u, enrollments, err := m.account(ctx, userID, enrolledBefore)
	if err != nil {
		return "", nil, err
	}

	if len(enrollments) == 0 {
		return "", nil, mfa.ErrNotEnrolled
	}

	options, session, err := m.web.BeginLogin(u)
	if err != nil {
		return "", nil, err
	}

	data, err := relyingparty.ClientData(options)
	if err != nil {
		return "", nil, err
	}

	state, err := json.Marshal(session)
	if err != nil {
		return "", nil, err
	}

	return string(state), data, nil
}

// Verify checks the assertion against the enrolled authenticator it names.
func (m *method) Verify(ctx context.Context, userID, challengeID string, response map[string]any) (mfa.Verification, error) {
	denied := mfa.Verification{Result: mfa.VerifyDenied}

	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challengeID), &session); err != nil {
		return denied, nil //nolint:nilerr
	}

	parsed, err := relyingparty.ParseAssertion(response)
	if err != nil {
		return denied, nil //nolint:nilerr
	}

	u, enrollments, err := m.account(ctx, userID, time.Time{})
	if err != nil {
		return denied, err
	}

	if len(enrollments) == 0 {
		return denied, mfa.ErrNotEnrolled
	}

	// A key removed since the challenge opened must not fail the others; an empty list would allow any.
	session.AllowedCredentialIDs = slices.DeleteFunc(session.AllowedCredentialIDs, func(id []byte) bool {
		return !slices.ContainsFunc(u.Credentials, func(c webauthn.Credential) bool { return bytes.Equal(c.ID, id) })
	})
	if len(session.AllowedCredentialIDs) == 0 {
		return denied, nil
	}

	verified, err := m.web.ValidateLogin(u, session, parsed)
	if err != nil {
		return denied, nil //nolint:nilerr
	}

	for i, e := range enrollments {
		if !bytes.Equal(u.Credentials[i].ID, verified.ID) {
			continue
		}

		// A signature counter that did not advance means the authenticator was copied.
		if verified.Authenticator.CloneWarning {
			return mfa.Verification{Result: mfa.VerifyDenied, EnrollmentID: e.ID, Reason: "credential cloned"}, nil
		}

		secret, err := json.Marshal(verified)
		if err != nil {
			return denied, err
		}

		// Losing the swap means the assertion raced another one or the enrollment is gone.
		if !bytes.Equal(secret, e.Secret) {
			swapped, err := m.store.CompareAndSwap(ctx, userID, e.ID, e.Secret, secret)
			if err != nil || !swapped {
				return denied, err
			}
		}

		return mfa.Verification{Result: mfa.VerifyApproved, EnrollmentID: e.ID}, nil
	}

	return denied, errors.New("webauthn: verified credential is not enrolled")
}

// Interaction implements mfa.Interactor.
func (m *method) Interaction() string {
	return Interaction
}

// Silent implements mfa.SilentMethod: a challenge is answered on the page and reaches nobody.
func (m *method) Silent() bool {
	return true
}

// AMR records the method name, as without attestation nothing vouches for the kind of key.
func (m *method) AMR() []string {
	return []string{m.name, "mfa"}
}

var _ interface {
	mfa.Method
	mfa.AMRProvider
	mfa.Interactor
	mfa.SilentMethod
} = (*method)(nil)

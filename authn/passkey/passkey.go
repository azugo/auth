// Package passkey is the WebAuthn passkey authenticator: a discoverable credential enrolled by
// a signed-in user signs them in without a password or an identifier.
package passkey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/contract"
	"azugo.io/auth/internal/relyingparty"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/goccy/go-json"
)

// DriverName is the registered driver name.
const DriverName = "passkey"

// Interaction is the interaction hint of a passkey: the client answers with the WebAuthn API.
const Interaction = relyingparty.Interaction

func init() {
	authn.Register(DriverName, driver{})
}

type driver struct{}

// Open creates the passkey authenticator. Config keys: rp_id (the relying party domain,
// required), origins (comma-separated origins of the pages that sign in, required), rp_name
// (shown by the browser, default rp_id), user_verification (required|preferred|discouraged,
// default required).
func (driver) Open(store authn.Store, cfg *contract.AuthenticatorConfig) (authn.Authenticator, error) {
	if store == nil {
		return nil, errors.New("passkey: an AuthenticatorStore is required")
	}

	web, err := relyingparty.New(cfg.Config, protocol.AuthenticatorSelection{
		RequireResidentKey: protocol.ResidentKeyRequired(),
		ResidentKey:        protocol.ResidentKeyRequirementRequired,
		UserVerification:   protocol.VerificationRequired,
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}

	return &authenticator{web: web, store: store}, nil
}

type authenticator struct {
	web   *webauthn.WebAuthn
	store authn.Store
}

// handle is the user handle kept on the passkey: a digest, so it fits the 64-byte limit and
// carries no identifier.
func handle(userID string) []byte {
	sum := sha256.Sum256([]byte(userID))

	return sum[:]
}

// challenge returns options as the client data and session as the kept state of a ceremony.
func challenge(options any, session *webauthn.SessionData) (authn.Challenge, error) {
	data, err := relyingparty.ClientData(options)
	if err != nil {
		return authn.Challenge{}, err
	}

	state, err := json.Marshal(session)
	if err != nil {
		return authn.Challenge{}, err
	}

	return authn.Challenge{Data: data, State: map[string]any{"session": string(state)}}, nil
}

// session decodes the ceremony state challenge kept.
func session(state map[string]any) (webauthn.SessionData, error) {
	var data webauthn.SessionData

	raw, _ := state["session"].(string)
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return webauthn.SessionData{}, authn.ErrVerificationFailed
	}

	return data, nil
}

// Interaction implements authn.Interactor.
func (a *authenticator) Interaction() string {
	return Interaction
}

// Begin opens an assertion challenge any enrolled passkey may answer, offering the browser only
// those of the flow's user when it is known.
func (a *authenticator) Begin(ctx context.Context, flow *authn.Flow) (authn.Challenge, error) {
	options, data, err := a.web.BeginDiscoverableLogin()
	if err != nil {
		return authn.Challenge{}, err
	}

	if flow.UserID != "" {
		if options.Response.AllowedCredentials, err = a.descriptors(ctx, flow.UserID, flow.Method, flow.EnrolledBefore); err != nil {
			return authn.Challenge{}, err
		}
	}

	return challenge(options, data)
}

// Finish verifies the assertion against the enrolled passkey it names.
func (a *authenticator) Finish(ctx context.Context, flow *authn.Flow, state, response map[string]any) (authn.Identity, error) {
	data, err := session(state)
	if err != nil {
		return authn.Identity{}, err
	}

	parsed, err := relyingparty.ParseAssertion(response)
	if err != nil {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	id := base64.RawURLEncoding.EncodeToString(parsed.RawID)

	stored, err := a.store.Get(ctx, flow.Method, id)
	if errors.Is(err, authn.ErrCredentialNotFound) {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	if err != nil {
		return authn.Identity{}, err
	}

	var enrolled webauthn.Credential
	if err := json.Unmarshal(stored.Secret, &enrolled); err != nil {
		return authn.Identity{}, fmt.Errorf("passkey: stored credential: %w", err)
	}

	owner := &relyingparty.User{Handle: handle(stored.UserID), Credentials: []webauthn.Credential{enrolled}}

	// The passkey named its owner, so the identifier-less ceremony is verified as theirs.
	data.UserID = owner.Handle

	verified, err := a.web.ValidateLogin(owner, data, parsed)
	if err != nil {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	// A signature counter that did not advance means the passkey was copied.
	if verified.Authenticator.CloneWarning {
		return authn.Identity{}, &authn.CloneError{UserID: stored.UserID, CredentialID: id}
	}

	secret, err := json.Marshal(verified)
	if err != nil {
		return authn.Identity{}, err
	}

	// A sign-in racing this one already advanced the counter.
	if !bytes.Equal(secret, stored.Secret) {
		if _, err := a.store.CompareAndSwap(ctx, flow.Method, id, stored.Secret, secret); err != nil {
			return authn.Identity{}, err
		}
	}

	return authn.Identity{UserID: stored.UserID, CredentialID: id}, nil
}

// descriptors lists the passkeys userID enrolled under method before enrolledBefore, or all when it
// is zero.
func (a *authenticator) descriptors(ctx context.Context, userID, method string, enrolledBefore time.Time) ([]protocol.CredentialDescriptor, error) {
	enrolled, err := authn.Enrolled(ctx, a.store, userID, method)
	if err != nil {
		return nil, err
	}

	out := make([]protocol.CredentialDescriptor, 0, len(enrolled))

	for _, c := range enrolled {
		if !enrolledBefore.IsZero() && !c.CreatedAt.Before(enrolledBefore) {
			continue
		}

		var cred webauthn.Credential
		if err := json.Unmarshal(c.Secret, &cred); err != nil {
			return nil, fmt.Errorf("passkey: stored credential: %w", err)
		}

		out = append(out, cred.Descriptor())
	}

	return out, nil
}

// BeginEnroll opens a creation challenge for the account, excluding its enrolled passkeys.
func (a *authenticator) BeginEnroll(ctx context.Context, e *authn.Enrollment) (authn.Challenge, error) {
	exclusions, err := a.descriptors(ctx, e.User.ID, e.Method, time.Time{})
	if err != nil {
		return authn.Challenge{}, err
	}

	options, data, err := a.web.BeginRegistration(account(e), webauthn.WithExclusions(exclusions))
	if err != nil {
		return authn.Challenge{}, err
	}

	return challenge(options, data)
}

// FinishEnroll verifies the attestation and returns the new passkey.
func (a *authenticator) FinishEnroll(_ context.Context, e *authn.Enrollment, state, response map[string]any) (*authn.Credential, error) {
	data, err := session(state)
	if err != nil {
		return nil, err
	}

	parsed, err := relyingparty.ParseAttestation(response)
	if err != nil {
		return nil, authn.ErrVerificationFailed
	}

	created, err := a.web.CreateCredential(account(e), data, parsed)
	if err != nil {
		return nil, authn.ErrVerificationFailed
	}

	secret, err := json.Marshal(created)
	if err != nil {
		return nil, err
	}

	return &authn.Credential{ID: base64.RawURLEncoding.EncodeToString(created.ID), Secret: secret}, nil
}

// account is the WebAuthn user of an enrollment.
func account(e *authn.Enrollment) *relyingparty.User {
	return &relyingparty.User{Handle: handle(e.User.ID), Name: relyingparty.AccountName(e.User.ID, e.User)}
}

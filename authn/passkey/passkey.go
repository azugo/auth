// Package passkey is the WebAuthn passkey authenticator: a discoverable credential enrolled by
// a signed-in user signs them in without a password or an identifier.
package passkey

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"azugo.io/auth/authn"
	"azugo.io/auth/contract"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/goccy/go-json"
)

// DriverName is the registered driver name.
const DriverName = "passkey"

// Interaction is the interaction hint of a passkey: the client answers with the WebAuthn API.
const Interaction = "webauthn"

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

	verification := protocol.UserVerificationRequirement(cmp.Or(cfg.Config["user_verification"], string(protocol.VerificationRequired)))

	switch verification {
	case protocol.VerificationRequired, protocol.VerificationPreferred, protocol.VerificationDiscouraged:
	default:
		return nil, fmt.Errorf("passkey: invalid user_verification %q", verification)
	}

	if cfg.Config["rp_id"] == "" {
		return nil, errors.New("passkey: rp_id is required")
	}

	var origins []string

	for origin := range strings.SplitSeq(cfg.Config["origins"], ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			origins = append(origins, origin)
		}
	}

	web, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.Config["rp_id"],
		RPDisplayName: cmp.Or(cfg.Config["rp_name"], cfg.Config["rp_id"]),
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   verification,
		},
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

// user is the account of one ceremony with the credentials it may use.
type user struct {
	id          string
	name        string
	credentials []webauthn.Credential
}

// WebAuthnID is the user handle kept on the passkey: a digest, so it fits the 64-byte limit and
// carries no identifier.
func (u *user) WebAuthnID() []byte {
	sum := sha256.Sum256([]byte(u.id))

	return sum[:]
}

func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// challenge returns options as the client data and session as the kept state of a ceremony.
func challenge(options any, session *webauthn.SessionData) (authn.Challenge, error) {
	raw, err := json.Marshal(options)
	if err != nil {
		return authn.Challenge{}, err
	}

	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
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

// Begin opens an assertion challenge any enrolled passkey may answer.
func (a *authenticator) Begin(context.Context, *authn.Flow) (authn.Challenge, error) {
	options, data, err := a.web.BeginDiscoverableLogin()
	if err != nil {
		return authn.Challenge{}, err
	}

	return challenge(options, data)
}

// Finish verifies the assertion against the enrolled passkey it names.
func (a *authenticator) Finish(ctx context.Context, flow *authn.Flow, state, response map[string]any) (authn.Identity, error) {
	data, err := session(state)
	if err != nil {
		return authn.Identity{}, err
	}

	raw, err := json.Marshal(response)
	if err != nil {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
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

	owner := &user{id: stored.UserID, credentials: []webauthn.Credential{enrolled}}

	// The passkey named its owner, so the identifier-less ceremony is verified as theirs.
	data.UserID = owner.WebAuthnID()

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

// BeginEnroll opens a creation challenge for the account, excluding its enrolled passkeys.
func (a *authenticator) BeginEnroll(ctx context.Context, e *authn.Enrollment) (authn.Challenge, error) {
	enrolled, err := authn.Enrolled(ctx, a.store, e.User.ID, e.Method)
	if err != nil {
		return authn.Challenge{}, err
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(enrolled))

	for _, c := range enrolled {
		var cred webauthn.Credential
		if err := json.Unmarshal(c.Secret, &cred); err != nil {
			return authn.Challenge{}, fmt.Errorf("passkey: stored credential: %w", err)
		}

		exclusions = append(exclusions, cred.Descriptor())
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

	raw, err := json.Marshal(response)
	if err != nil {
		return nil, authn.ErrVerificationFailed
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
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

// account is the WebAuthn user of an enrollment, named by its email address when it has one.
func account(e *authn.Enrollment) *user {
	name := cmp.Or(e.User.Name, e.User.ID)
	if c, ok := e.User.PreferredContact(contract.ChannelEmail); ok {
		name = c.Address
	}

	return &user{id: e.User.ID, name: name}
}

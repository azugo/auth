// Package relyingparty holds the WebAuthn relying party plumbing shared by the passkey
// authenticator and the webauthn MFA method.
package relyingparty

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"azugo.io/auth/contract"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/goccy/go-json"
)

// Interaction is the interaction hint of a WebAuthn method: the client answers with the WebAuthn API.
const Interaction = "webauthn"

// New creates the relying party from the driver config keys rp_id, origins, rp_name and
// user_verification, which overrides the one in selection.
func New(config map[string]string, selection protocol.AuthenticatorSelection) (*webauthn.WebAuthn, error) {
	selection.UserVerification = protocol.UserVerificationRequirement(cmp.Or(config["user_verification"], string(selection.UserVerification)))

	switch selection.UserVerification {
	case protocol.VerificationRequired, protocol.VerificationPreferred, protocol.VerificationDiscouraged:
	default:
		return nil, fmt.Errorf("invalid user_verification %q", selection.UserVerification)
	}

	if config["rp_id"] == "" {
		return nil, errors.New("rp_id is required")
	}

	var origins []string

	for origin := range strings.SplitSeq(config["origins"], ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			origins = append(origins, origin)
		}
	}

	return webauthn.New(&webauthn.Config{
		RPID:                   config["rp_id"],
		RPDisplayName:          cmp.Or(config["rp_name"], config["rp_id"]),
		RPOrigins:              origins,
		AuthenticatorSelection: selection,
	})
}

// User is the account of one ceremony with the credentials it may use.
type User struct {
	// Handle is the user handle kept on the device, at most 64 bytes.
	Handle      []byte
	Name        string
	Credentials []webauthn.Credential
}

// WebAuthnID implements webauthn.User.
func (u *User) WebAuthnID() []byte { return u.Handle }

// WebAuthnName implements webauthn.User.
func (u *User) WebAuthnName() string { return u.Name }

// WebAuthnDisplayName implements webauthn.User.
func (u *User) WebAuthnDisplayName() string { return u.Name }

// WebAuthnCredentials implements webauthn.User.
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// AccountName names the account on the device: its email address when it has one.
func AccountName(userID string, info contract.UserInfo) string {
	if c, ok := info.PreferredContact(contract.ChannelEmail); ok {
		return c.Address
	}

	return cmp.Or(info.Name, userID)
}

// ClientData converts ceremony options to the data returned to the client.
func ClientData(options any) (map[string]any, error) {
	raw, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}

	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}

	return data, nil
}

// ParseAssertion parses the client's answer to request options.
func ParseAssertion(response map[string]any) (*protocol.ParsedCredentialAssertionData, error) {
	raw, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}

	return protocol.ParseCredentialRequestResponseBytes(raw)
}

// ParseAttestation parses the client's answer to creation options.
func ParseAttestation(response map[string]any) (*protocol.ParsedCredentialCreationData, error) {
	raw, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}

	return protocol.ParseCredentialCreationResponseBytes(raw)
}

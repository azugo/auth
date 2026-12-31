// Package authn defines the passwordless primary sign-in methods - a mailed link, a passkey, an
// ID card - and the registry that resolves them per request.
package authn

import (
	"context"
	"errors"
	"time"

	"azugo.io/auth/contract"
)

var (
	// ErrUnknownMethod is returned when no available authenticator matches the name.
	ErrUnknownMethod = errors.New("unknown authenticator")
	// ErrInvalidHint is returned by Authenticator.Begin for a hint the method cannot use.
	ErrInvalidHint = errors.New("invalid authenticator hint")
	// ErrVerificationFailed is returned by Authenticator.Finish when the response does not prove
	// the identity; it counts as a failed sign-in attempt.
	ErrVerificationFailed = errors.New("authenticator verification failed")
)

// CloneError is returned by Authenticator.Finish for a credential that appears to have been copied;
// it matches ErrVerificationFailed.
type CloneError struct {
	UserID       string
	CredentialID string
}

func (*CloneError) Error() string {
	return "authenticator credential cloned"
}

// Is reports a clone as a failed verification.
func (*CloneError) Is(target error) bool {
	return target == ErrVerificationFailed
}

// Interaction hints surfaced to the caller for a method.
const (
	// InteractionLink delivers a link out of band that completes the sign-in when followed.
	InteractionLink = "link"
	// InteractionChallenge answers a challenge in the client, e.g. WebAuthn or an ID card signature.
	InteractionChallenge = "challenge"
)

// Flow is one sign-in in progress, owned by the library.
type Flow struct {
	// ID is the opaque, single-use state the caller echoes to finish the sign-in.
	ID string
	// Method is the authenticator name the flow uses.
	Method string
	// Hint is the identifier the caller offered, e.g. an email address; "" when none.
	Hint string
	// UserID is the signed-in account re-authenticating; "" at sign-in.
	UserID string
	// EnrolledBefore is set with UserID: a credential enrolled at or after it is refused.
	EnrolledBefore time.Time
	// FinishURL is the absolute GET endpoint that completes a link flow given state and the
	// response fields as query parameters.
	FinishURL string
}

// Challenge is a challenge opened by Authenticator.Begin.
type Challenge struct {
	// Data is returned to the caller, e.g. WebAuthn request options.
	Data map[string]any
	// State is kept on the server and handed back to Finish.
	State map[string]any
	// Delivery sends the challenge once the flow is stored; nil when nothing is sent.
	Delivery Delivery
}

// Delivery sends an opened challenge to the user.
type Delivery interface {
	// Send hands the challenge over; the library calls it in the background after the request ended.
	Send(ctx context.Context, origin contract.DeliveryOrigin) error
}

// Identity is the identity an Authenticator proved.
type Identity struct {
	// UserID is the local user, set when the method resolved a stored credential.
	UserID string
	// CredentialID is the stored credential that signed in, when UserID is set.
	CredentialID string
	// Claims are the verified raw attributes mapped to a UserInfo when UserID is empty.
	Claims map[string]any
}

// Authenticator is one passwordless way for a user to sign in.
type Authenticator interface {
	// Begin opens a challenge for flow without sending it.
	Begin(ctx context.Context, flow *Flow) (Challenge, error)
	// Finish verifies response against the challenge state Begin kept, returning
	// ErrVerificationFailed when it does not prove the identity.
	Finish(ctx context.Context, flow *Flow, state, response map[string]any) (Identity, error)
}

// Interactor is an optional Authenticator extension declaring its interaction.
type Interactor interface {
	Interaction() string
}

// MethodInteraction returns the caller interaction hint for a.
func MethodInteraction(a Authenticator) string {
	if i, ok := a.(Interactor); ok {
		return i.Interaction()
	}

	return InteractionChallenge
}

// Referencer is an optional Authenticator extension naming the amr values a sign-in with it records.
type Referencer interface {
	AMR() []string
}

// MethodAMR returns the amr values a sign-in with a under name records.
func MethodAMR(name string, a Authenticator) []string {
	if r, ok := a.(Referencer); ok {
		return r.AMR()
	}

	return []string{name}
}

// Addresser is an optional Authenticator extension whose hint is a contact address on the
// returned channel, normalized with the app's AddressNormalizer before Begin.
type Addresser interface {
	HintChannel() string
}

// Driver is implemented by an authenticator package and registered via Register.
type Driver interface {
	// Open creates an Authenticator from the configuration entry over the shared credential
	// store, nil when none is configured.
	Open(store Store, cfg *contract.AuthenticatorConfig) (Authenticator, error)
}

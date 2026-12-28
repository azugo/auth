package authn

import (
	"context"
	"errors"
	"slices"
	"time"

	"azugo.io/auth/contract"
)

var (
	// ErrCredentialNotFound is returned when no matching credential is enrolled.
	ErrCredentialNotFound = errors.New("credential not found")
	// ErrCredentialExists is returned by Store.Create for a credential ID the method already holds.
	ErrCredentialExists = errors.New("credential already enrolled")
)

// Credential is one enrolled passwordless credential: a passkey, an ID card. A user may hold
// several per method.
type Credential struct {
	// ID identifies the credential within its method, e.g. the WebAuthn credential ID.
	ID     string
	UserID string
	Method string
	// Label is the user-facing name of the device.
	Label string
	// Secret is the driver-specific verification data; never surfaced to clients.
	Secret     []byte
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// Store persists passwordless credentials.
type Store interface {
	// Get returns the credential id of method, or ErrCredentialNotFound.
	Get(ctx context.Context, method, id string) (*Credential, error)
	// List returns userID's credentials across methods, oldest first.
	List(ctx context.Context, userID string) ([]*Credential, error)
	// Create persists c, or returns ErrCredentialExists when its method already holds the ID
	// for any user.
	Create(ctx context.Context, c *Credential) error
	// CompareAndSwap replaces the secret of credential id of method only when its current value
	// equals expected, reporting whether it did.
	CompareAndSwap(ctx context.Context, method, id string, expected, replacement []byte) (bool, error)
	// Touch records that credential id of method signed in at at, or ErrCredentialNotFound.
	Touch(ctx context.Context, method, id string, at time.Time) error
	// Rename labels userID's credential id of method, or ErrCredentialNotFound.
	Rename(ctx context.Context, userID, method, id, label string) error
	// Delete removes userID's credential id of method, or ErrCredentialNotFound.
	Delete(ctx context.Context, userID, method, id string) error
}

// Enrolled returns userID's credentials in method, oldest first.
func Enrolled(ctx context.Context, s Store, userID, method string) ([]*Credential, error) {
	all, err := s.List(ctx, userID)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(all, func(c *Credential) bool { return c.Method != method }), nil
}

// Enrollment is one credential enrollment in progress for a signed-in user.
type Enrollment struct {
	// Method is the authenticator name the credential is enrolled under.
	Method string
	// User is the account the credential is added to.
	User contract.UserInfo
}

// Enroller is an optional Authenticator extension for methods that sign in with a credential
// enrolled beforehand, e.g. a passkey.
type Enroller interface {
	// BeginEnroll opens an enrollment challenge.
	BeginEnroll(ctx context.Context, e *Enrollment) (Challenge, error)
	// FinishEnroll verifies response against the challenge state BeginEnroll kept and returns
	// the credential's ID and Secret for the library to store, or ErrVerificationFailed.
	FinishEnroll(ctx context.Context, e *Enrollment, state, response map[string]any) (*Credential, error)
}

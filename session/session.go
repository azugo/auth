// Package session defines the server-side session model and the Store interface that
// persists it.
package session

import (
	"context"
	"errors"
	"time"

	"azugo.io/core/paginator"
)

// ErrNotFound is returned when no session matches the given ID.
var ErrNotFound = errors.New("session not found")

// Status is the lifecycle/step state of a session.
type Status string

const (
	// StatusActive is fully authenticated; access tokens may be issued.
	StatusActive Status = "active"
	// StatusPendingPasswordChange requires the user to change their password before
	// the session is promoted to active.
	StatusPendingPasswordChange Status = "pending_password_change"
	// StatusPendingMFASetup requires the user to enrol in an MFA method.
	StatusPendingMFASetup Status = "pending_mfa_setup"
	// StatusPendingMFA requires MFA verification before the session is active.
	StatusPendingMFA Status = "pending_mfa"
	// StatusPendingStep is an application-defined gate that has not yet been satisfied
	// (e.g. tenant/role selection, consent, accepting the portal usage agreement).
	StatusPendingStep Status = "pending_step"
)

// CredentialRef names an enrolled credential of a passwordless authenticator.
type CredentialRef struct {
	Method string
	ID     string
}

// Session is the server-side record for an authenticated (or pending) login.
type Session struct {
	ID        string
	UserID    string
	ClientID  string
	Scope     string
	Status    Status
	Step      string // name of the unresolved login step when Status == pending_step ("" otherwise)
	MFAMethod string // name of the MFA method used to verify (empty until MFA passed)
	// MFAEnrollmentID is the enrollment that satisfied MFA, when the method reported one.
	MFAEnrollmentID string
	// AuthProvider is the external provider name that authenticated this session ("" = local
	// login); used as id_token_hint source for RP-initiated federated logout.
	AuthProvider string
	// Authenticator is the passwordless authenticator that signed the user in ("" = none).
	Authenticator string
	// CredentialID is the enrolled credential of Authenticator that signed the user in ("" = none).
	CredentialID string
	// ReauthEnrollmentIDs are the MFA enrollments that re-authenticated the session.
	ReauthEnrollmentIDs []string
	// ReauthCredentials are the enrolled passwordless credentials that re-authenticated the session.
	ReauthCredentials []CredentialRef
	ACR               string   // satisfied authentication context class (trust level)
	AMR               []string // authentication methods references actually used, e.g. ["pwd","otp"]
	// AuthTime is when the user last authenticated, at login or re-authentication.
	AuthTime time.Time
	// LoggedInAt is when the login completed with all its steps (zero = still pending, or a session
	// stored before it was recorded).
	LoggedInAt time.Time
	// AuthMethods are the amr values of that last authentication.
	AuthMethods []string
	// AuthACR is the authentication context class that last authentication reached on its own.
	AuthACR string
	// AuthMFA reports that the last authentication passed a second factor.
	AuthMFA bool
	// DPoPJKT is the DPoP key thumbprint the session's access tokens are bound to ("" = unbound).
	DPoPJKT string
	// Context carries application-defined selections bound to the session - the active tenant,
	// the selected role(s), an accepted agreement version, etc.
	Context   map[string]any
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
	// IdleExpiresAt ends the session early unless activity moves it on (zero = no idle limit).
	IdleExpiresAt time.Time
	RevokedAt     *time.Time
}

// Deadline returns when the session expires: ExpiresAt, or IdleExpiresAt when that comes first.
func (s *Session) Deadline() time.Time {
	if !s.IdleExpiresAt.IsZero() && s.IdleExpiresAt.Before(s.ExpiresAt) {
		return s.IdleExpiresAt
	}

	return s.ExpiresAt
}

// Valid returns true when the session is still alive, not revoked and not expired.
func (s *Session) Valid() bool {
	return s.RevokedAt == nil && time.Now().Before(s.Deadline())
}

// AuthenticatedAt returns when the user last authenticated.
func (s *Session) AuthenticatedAt() time.Time {
	if s.AuthTime.IsZero() {
		return s.CreatedAt
	}

	return s.AuthTime
}

// AuthenticatedACR returns the level the latest authentication reached on its own, or ACR for a
// session stored before it was recorded.
func (s *Session) AuthenticatedACR() string {
	if s.AuthTime.IsZero() {
		return s.ACR
	}

	return s.AuthACR
}

// AuthenticatedMethods returns the latest authentication's methods, or AMR for a session stored
// before they were recorded.
func (s *Session) AuthenticatedMethods() []string {
	if s.AuthTime.IsZero() {
		return s.AMR
	}

	return s.AuthMethods
}

// AuthenticatedMFA reports whether the latest authentication passed a second factor, or whether
// the session holds one when it was stored before that was recorded.
func (s *Session) AuthenticatedMFA() bool {
	if s.AuthTime.IsZero() {
		return s.MFAMethod != ""
	}

	return s.AuthMFA
}

// Active returns true when the session is valid and in the active status.
func (s *Session) Active() bool {
	return s.Valid() && s.Status == StatusActive
}

// Pending returns true when the session is valid but has unresolved steps.
func (s *Session) Pending() bool {
	return s.Valid() && s.Status != StatusActive
}

// Store persists server-side sessions by ID. These are the operations any backend can support,
// including a plain key-value store (e.g. a cache).
type Store interface {
	// Create a new session.
	Create(ctx context.Context, s *Session) error
	// Get session by ID.
	Get(ctx context.Context, id string) (*Session, error)
	// Update persists the current state of an existing session (status, MFA/ACR fields, expiry), or
	// returns ErrNotFound when it is missing or already revoked, checked atomically with the write.
	Update(ctx context.Context, s *Session) error
	// Touch records activity on an active session: LastSeen becomes now and IdleExpiresAt
	// idleExpiresAt.
	Touch(ctx context.Context, id string, idleExpiresAt time.Time) error
	// Revoke session and invalidate it.
	Revoke(ctx context.Context, id string) error
}

// Filter narrows which of a user's sessions to return.
type Filter struct {
	// ActiveOnly returns only active sessions.
	ActiveOnly bool
}

// Lister is an optional Store capability for listing of a user's sessions ordered by LastSeen
// descending, narrowed by an optional filter and paging.
type Lister interface {
	// List returns userID's sessions matching filter ordered by LastSeen descending; a nil page
	// returns every matching session.
	List(ctx context.Context, userID string, filter *Filter, page *paginator.Paginator) (sessions []*Session, pages *paginator.Paginator, err error)
}

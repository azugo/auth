// Package event defines the audit event sink for security-relevant auth events.
package event

import (
	"context"
	"strings"
	"time"
)

// Well-known event types.
const (
	TypeLoginSuccess     = "login.success"
	TypeLoginFailure     = "login.failure"
	TypeLockout          = "lockout"
	TypeLoginUnlocked    = "login.unlocked"
	TypeTokenIssued      = "token.issued"
	TypeTokenRevoked     = "token.revoked"
	TypeSessionRevoked   = "session.revoked"
	TypeIdentityLinked   = "identity.linked"
	TypeIdentityUnlinked = "identity.unlinked"
	TypeMFASuccess       = "mfa.success"
	TypeMFAFailure       = "mfa.failure"
	TypeMFAEnrolled      = "mfa.enrolled"
	TypeMFARevoked       = "mfa.revoked"
	TypeAuthnEnrolled    = "authn.enrolled"
	TypeAuthnRevoked     = "authn.revoked"
	TypeUserRegistered   = "user.registered"
	TypeUserDisabled     = "user.disabled"
	TypeUserEnabled      = "user.enabled"
	// TypePasswordChangeRequired is emitted when an administrator forces a password change.
	TypePasswordChangeRequired = "password.change_required"
	TypePasswordChanged        = "password.changed"
	// TypePasswordResetRequested is emitted for every reset request, found or not.
	TypePasswordResetRequested = "password.reset_requested"
	TypePasswordResetFailure   = "password.reset_failure"
	TypePasswordReset          = "password.reset"
	TypeStepCompleted          = "step.completed"
	TypeStepFailure            = "step.failure"
	TypeSessionSwitched        = "session.switched"
	TypeContactVerified        = "contact.verified"
	TypeContactRemoved         = "contact.removed"
	TypeContactPrimary         = "contact.primary"
	TypeSessionReauthenticated = "session.reauthenticated"
	TypeAPIKeyCreated          = "apikey.created"
	TypeAPIKeyRevoked          = "apikey.revoked"
	TypeAPIKeyRotated          = "apikey.rotated"
	TypeConsentGranted         = "consent.granted"
	// TypeAdminDenied is emitted when the admin authorizer refuses a request.
	TypeAdminDenied = "admin.denied"
	// TypeAdminFailure is emitted when an administrator's change fails.
	TypeAdminFailure = "admin.failure"
	// TypeAdminRead is emitted for an administrator's read when read auditing is enabled.
	TypeAdminRead = "admin.read"
)

// Event is one security-relevant occurrence for audit/SIEM.
type Event struct {
	Type     string
	UserID   string
	ClientID string
	IP       string
	At       time.Time
	// RequestID, UserAgent, TraceID and SpanID identify the HTTP request the event happened in;
	// empty outside a request, and TraceID and SpanID also when the request is not traced.
	RequestID string
	UserAgent string
	TraceID   string
	SpanID    string
	Detail    map[string]any
}

// Sink receives security-relevant events. Implementations must be non-blocking or buffer
// internally; Emit is called inline on request paths.
type Sink interface {
	Emit(ctx context.Context, e Event)
}

// TxSink is an optional Sink extension receiving the events of a unit of work inside its
// transaction, before commit, e.g. to write them to an outbox table through the transaction in
// ctx; an error rolls the change back. Those events are not passed to Emit.
type TxSink interface {
	EmitTx(ctx context.Context, events []Event) error
}

// SinkFunc adapts a plain function to the Sink interface.
type SinkFunc func(ctx context.Context, e Event)

// Emit implements Sink.
func (f SinkFunc) Emit(ctx context.Context, e Event) {
	f(ctx, e)
}

// Discard returns a Sink that drops every event.
func Discard() Sink {
	return SinkFunc(func(context.Context, Event) {})
}

// Clone copies e so it outlives the request whose reused buffers its strings may view; non-string
// Detail values are copied by reference.
func (e Event) Clone() Event {
	e.Type = strings.Clone(e.Type)
	e.UserID = strings.Clone(e.UserID)
	e.ClientID = strings.Clone(e.ClientID)
	e.IP = strings.Clone(e.IP)
	e.RequestID = strings.Clone(e.RequestID)
	e.UserAgent = strings.Clone(e.UserAgent)
	e.TraceID = strings.Clone(e.TraceID)
	e.SpanID = strings.Clone(e.SpanID)

	if e.Detail != nil {
		detail := make(map[string]any, len(e.Detail))

		for k, v := range e.Detail {
			if s, ok := v.(string); ok {
				v = strings.Clone(s)
			}

			detail[strings.Clone(k)] = v
		}

		e.Detail = detail
	}

	return e
}

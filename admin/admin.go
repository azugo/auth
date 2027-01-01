// Package admin is the optional operator surface for managing other users' sessions, accounts,
// MFA enrollments, passwordless credentials, linked identities, API keys and clients.
package admin

import (
	"context"
	"errors"
	"slices"

	"azugo.io/auth"
	"azugo.io/auth/apikey"
	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/provider"
	"azugo.io/auth/reset"
	"azugo.io/auth/session"

	"go.uber.org/zap"
)

// ErrNotSupported is auth.ErrNotSupported: the configured stores or user provider lack the
// capability.
var ErrNotSupported = auth.ErrNotSupported

// Actor identifies the administrator performing a change.
type Actor struct {
	// ID is the administrator's user ID.
	ID string
	IP string
}

// ErrNoActor is returned by As for an Actor without an ID.
var ErrNoActor = errors.New("admin: actor is required")

// Admin holds the stores and capabilities of an *auth.Auth for the Operators made by As.
type Admin struct {
	auth      *auth.Auth
	directory UserDirectory
	state     UserStateDirectory
	locker    UserLocker
	forcer    PasswordResetForcer
	clients   client.Lister
	// auditReads emits admin.read for every successful read.
	auditReads bool
}

// Option configures New.
type Option interface {
	apply(adm *Admin)
}

// AuditReads emits an admin.read event for every successful read, e.g. to record access to
// personal data.
func AuditReads() Option {
	return auditReadsOption{}
}

type auditReadsOption struct{}

func (auditReadsOption) apply(adm *Admin) {
	adm.auditReads = true
}

// New builds the admin surface from an already constructed *auth.Auth.
func New(a *auth.Auth, opts ...Option) (*Admin, error) {
	if a == nil {
		return nil, errors.New("auth is required")
	}

	adm := &Admin{auth: a}
	for _, opt := range opts {
		opt.apply(adm)
	}

	adm.directory, _ = a.Users().(UserDirectory)
	adm.state, _ = a.Users().(UserStateDirectory)
	adm.locker, _ = a.Users().(UserLocker)
	adm.forcer, _ = a.Users().(PasswordResetForcer)
	adm.clients, _ = a.Clients().(client.Lister)

	return adm, nil
}

// Operator manages other users through an Admin on behalf of one administrator.
type Operator struct {
	adm   *Admin
	actor Actor
}

// As returns an Operator acting as actor, or ErrNoActor when actor has no ID.
func (adm *Admin) As(actor Actor) (*Operator, error) {
	if actor.ID == "" {
		return nil, ErrNoActor
	}

	return &Operator{adm: adm, actor: actor}, nil
}

// attribute marks e as done by the operator's actor.
func (op *Operator) attribute(e *event.Event) {
	if e.Detail == nil {
		e.Detail = make(map[string]any, 1)
	}

	e.Detail["actor"] = op.actor.ID
	e.IP = op.actor.IP
}

// emit sends e to the audit event sink on behalf of the operator's actor.
func (op *Operator) emit(ctx context.Context, e event.Event) {
	op.attribute(&e)
	op.adm.auth.Emit(ctx, e)
}

// audited runs fn as one unit of work whose returned events are recorded on behalf of the
// operator's actor, see auth.Auth.RunAudited.
func (op *Operator) audited(ctx context.Context, fn func(ctx context.Context) ([]event.Event, error)) error {
	return op.adm.auth.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		events, err := fn(ctx)
		for i := range events {
			op.attribute(&events[i])
		}

		return events, err
	})
}

// failureSentinels are the errors whose own message admin.failure records.
var failureSentinels = []error{
	ErrNotSupported, auth.ErrUserNotFound, session.ErrNotFound, client.ErrNotFound, apikey.ErrNotFound,
	provider.ErrLinkNotFound, mfa.ErrNotEnrolled, authn.ErrCredentialNotFound, reset.ErrUnavailable,
}

// failed emits admin.failure for action on userID and returns err. The event records only
// library-defined wording; any other cause, e.g. a store error, is logged instead.
func (op *Operator) failed(ctx context.Context, action, userID string, detail map[string]any, err error) error {
	msg := "internal error"

	if i := slices.IndexFunc(failureSentinels, func(s error) bool { return errors.Is(err, s) }); i >= 0 {
		msg = failureSentinels[i].Error()
	} else if oe, ok := errors.AsType[*auth.OAuthError](err); ok && oe.Code != auth.ErrCodeServerError {
		msg = oe.Description
	} else {
		op.adm.auth.Log(ctx).Error("admin change failed", zap.String("action", action), zap.String("user.id", userID), zap.Error(err))
	}

	if detail == nil {
		detail = make(map[string]any, 3)
	}

	detail["action"] = action
	detail["error"] = msg
	op.emit(ctx, event.Event{Type: event.TypeAdminFailure, UserID: userID, Detail: detail})

	return err
}

// read emits admin.read for resource of userID when read auditing is enabled.
func (op *Operator) read(ctx context.Context, resource, userID string, detail map[string]any) {
	if !op.adm.auditReads {
		return
	}

	if detail == nil {
		detail = make(map[string]any, 2)
	}

	detail["resource"] = resource
	op.emit(ctx, event.Event{Type: event.TypeAdminRead, UserID: userID, Detail: detail})
}

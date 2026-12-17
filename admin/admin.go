// Package admin is the optional operator surface for managing other users' sessions, accounts,
// MFA enrollments, linked identities, API keys and clients.
package admin

import (
	"context"
	"errors"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/event"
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
	clients   ClientLister
}

// New builds the admin surface from an already constructed *auth.Auth.
func New(a *auth.Auth) (*Admin, error) {
	if a == nil {
		return nil, errors.New("auth is required")
	}

	adm := &Admin{auth: a}
	adm.directory, _ = a.Users().(UserDirectory)
	adm.state, _ = a.Users().(UserStateDirectory)
	adm.locker, _ = a.Users().(UserLocker)
	adm.forcer, _ = a.Users().(PasswordResetForcer)
	adm.clients, _ = a.Clients().(ClientLister)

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

// emit sends e to the audit event sink on behalf of the operator's actor.
func (op *Operator) emit(ctx context.Context, e event.Event) {
	sink := op.adm.auth.Events()
	if sink == nil {
		return
	}

	if e.Detail == nil {
		e.Detail = make(map[string]any, 1)
	}

	e.Detail["actor"] = op.actor.ID
	e.IP = op.actor.IP
	e.At = time.Now()
	sink.Emit(ctx, e)
}

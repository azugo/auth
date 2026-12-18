package admin

import (
	"context"
	"errors"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core/paginator"
)

// User is an account as an administrator sees it.
type User struct {
	ID   string
	Name string
	// Contacts maps a channel to the user's addresses on it.
	Contacts               map[string][]auth.Contact
	Scope                  string
	Claims                 map[string]any
	RequiresPasswordChange bool
	Disabled               bool
	CreatedAt              time.Time
	// MFAEnabled is set by Operator.User or a UserStateDirectory when the user is enrolled in an MFA
	// method.
	MFAEnabled bool
	// LastAuthenticatedAt is set by Operator.User or a UserStateDirectory to the latest
	// authentication among the stored sessions that completed login.
	LastAuthenticatedAt *time.Time
}

// UserDetail is an account with its state held by the auth stores.
type UserDetail struct {
	User
	// MFAMethods are the MFA methods the user is enrolled in; nil when MFA is disabled.
	MFAMethods []string
	// ActiveSessions counts the user's active sessions; nil when the session store cannot list
	// them.
	ActiveSessions *int
}

// UserDirectory is an optional UserProvider extension for listing and looking up users,
// disabled accounts included.
type UserDirectory interface {
	// ListUsers returns the users matching q; a nil page returns every match.
	ListUsers(ctx context.Context, q UserQuery, page *paginator.Paginator) (users []User, pages *paginator.Paginator, err error)
	// LookupUser returns userID's account, or auth.ErrUserNotFound.
	LookupUser(ctx context.Context, userID string) (User, error)
}

// UserStateDirectory is an optional UserProvider extension whose listing also sets MFAEnabled and
// LastAuthenticatedAt and applies the UserQuery state filters, e.g. by joining the MFA and
// session tables.
type UserStateDirectory interface {
	// ListUsersWithState returns the users matching q; a nil page returns every match.
	ListUsersWithState(ctx context.Context, q UserQuery, page *paginator.Paginator) (users []User, pages *paginator.Paginator, err error)
}

// UserQuery narrows a user listing; its search semantics are implementation-defined.
type UserQuery struct {
	Search string
	// MFAEnabled, when set, keeps only the users whose MFA enrollment matches it.
	MFAEnabled *bool
	// AuthenticatedBefore, when set, keeps only the users not authenticated since it, including
	// the users who never authenticated.
	AuthenticatedBefore *time.Time
}

// UserLocker is an optional UserProvider extension for disabling and re-enabling accounts. A
// disabled account must fail Authenticate and GetUser.
type UserLocker interface {
	SetUserEnabled(ctx context.Context, userID string, enabled bool) error
}

// PasswordResetForcer is an optional UserProvider extension for requiring a password change on
// the next login, surfaced as auth.UserInfo.RequiresPasswordChange.
type PasswordResetForcer interface {
	RequirePasswordChange(ctx context.Context, userID string) error
}

// ListUsers returns the users matching q, with their MFA and last authentication state only from
// a UserStateDirectory; the state filters of q need one.
func (op *Operator) ListUsers(ctx context.Context, q UserQuery, page *paginator.Paginator) ([]User, *paginator.Paginator, error) {
	var (
		users []User
		pages *paginator.Paginator
		err   error
	)

	switch {
	case op.adm.state != nil:
		users, pages, err = op.adm.state.ListUsersWithState(ctx, q, page)
	case op.adm.directory == nil || q.MFAEnabled != nil || q.AuthenticatedBefore != nil:
		return nil, nil, ErrNotSupported
	default:
		users, pages, err = op.adm.directory.ListUsers(ctx, q, page)
	}

	if err != nil {
		return nil, nil, err
	}

	op.read(ctx, "users", "", map[string]any{"search": q.Search})

	return users, pages, nil
}

// lookupUser returns userID's account from the UserDirectory, else from GetUser, which does not
// find a disabled account.
func (op *Operator) lookupUser(ctx context.Context, userID string) (User, error) {
	if op.adm.directory != nil {
		return op.adm.directory.LookupUser(ctx, userID)
	}

	info, err := op.adm.auth.Users().GetUser(ctx, userID)
	if err != nil {
		return User{}, err
	}

	return User{
		ID:                     info.ID,
		Name:                   info.Name,
		Contacts:               info.Contacts,
		Scope:                  info.Scope,
		Claims:                 info.Claims,
		RequiresPasswordChange: info.RequiresPasswordChange,
	}, nil
}

// User returns userID's account with its MFA and session state; without a UserDirectory a
// disabled account is not found.
func (op *Operator) User(ctx context.Context, userID string) (UserDetail, error) {
	u, err := op.lookupUser(ctx, userID)
	if err != nil {
		return UserDetail{}, err
	}

	detail := UserDetail{User: u}

	methods, err := op.adm.auth.EnrolledMFA(ctx, userID)
	if err != nil {
		return UserDetail{}, err
	}

	detail.MFAMethods = methods
	detail.MFAEnabled = len(methods) > 0

	lister, ok := op.adm.auth.Sessions().(session.Lister)
	if !ok {
		op.read(ctx, "user", userID, nil)

		return detail, nil
	}

	sessions, _, err := lister.List(ctx, userID, nil, nil)
	if err != nil {
		return UserDetail{}, err
	}

	active := 0

	for _, s := range sessions {
		if s.Status != session.StatusActive {
			continue
		}

		if s.Valid() {
			active++
		}

		if at := s.AuthenticatedAt(); detail.LastAuthenticatedAt == nil || at.After(*detail.LastAuthenticatedAt) {
			detail.LastAuthenticatedAt = &at
		}
	}

	detail.ActiveSessions = &active

	op.read(ctx, "user", userID, nil)

	return detail, nil
}

// DisableUser disables userID's account and revokes all of its sessions when the store can list
// them; a disabled account fails introspection and refresh either way.
func (op *Operator) DisableUser(ctx context.Context, userID string) error {
	if op.adm.locker == nil {
		return op.failed(ctx, event.TypeUserDisabled, userID, nil, ErrNotSupported)
	}

	var revoked []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := op.adm.locker.SetUserEnabled(ctx, userID, false); err != nil {
			return nil, err
		}

		var err error

		if revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, ""); err != nil && !errors.Is(err, ErrNotSupported) {
			return nil, err
		}

		return append([]event.Event{{Type: event.TypeUserDisabled, UserID: userID}}, sessionRevokedEvents(revoked)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypeUserDisabled, userID, nil, err)
	}

	op.adm.auth.DropFederatedHints(ctx, revoked)

	return nil
}

// EnableUser re-enables userID's disabled account and clears its password-login lockout.
func (op *Operator) EnableUser(ctx context.Context, userID string) error {
	if op.adm.locker == nil {
		return op.failed(ctx, event.TypeUserEnabled, userID, nil, ErrNotSupported)
	}

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := op.adm.auth.UnlockLogin(ctx, userID); err != nil {
			return nil, err
		}

		if err := op.adm.locker.SetUserEnabled(ctx, userID, true); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeUserEnabled, UserID: userID}}, nil
	}); err != nil {
		return op.failed(ctx, event.TypeUserEnabled, userID, nil, err)
	}

	return nil
}

// UnlockLogin clears the password-login attempt counter and lockout of userID's account.
func (op *Operator) UnlockLogin(ctx context.Context, userID string) error {
	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := op.adm.auth.UnlockLogin(ctx, userID); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeLoginUnlocked, UserID: userID}}, nil
	}); err != nil {
		return op.failed(ctx, event.TypeLoginUnlocked, userID, nil, err)
	}

	return nil
}

// RequirePasswordChange requires userID to change the password on the next login, revoking all
// of the account's sessions when revokeSessions is set;
// ErrNotSupported, before any change, when revocation is requested but the store cannot list
// sessions.
func (op *Operator) RequirePasswordChange(ctx context.Context, userID string, revokeSessions bool) error {
	if op.adm.forcer == nil {
		return op.failed(ctx, event.TypePasswordChangeRequired, userID, map[string]any{"revoke_sessions": revokeSessions}, ErrNotSupported)
	}

	if _, ok := op.adm.auth.Sessions().(session.Lister); revokeSessions && !ok {
		return op.failed(ctx, event.TypePasswordChangeRequired, userID, map[string]any{"revoke_sessions": revokeSessions}, ErrNotSupported)
	}

	var revoked []*session.Session

	if err := op.audited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := op.adm.forcer.RequirePasswordChange(ctx, userID); err != nil {
			return nil, err
		}

		required := event.Event{Type: event.TypePasswordChangeRequired, UserID: userID}

		if !revokeSessions {
			return []event.Event{required}, nil
		}

		var err error

		if revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, ""); err != nil {
			return nil, err
		}

		return append([]event.Event{required}, sessionRevokedEvents(revoked)...), nil
	}); err != nil {
		return op.failed(ctx, event.TypePasswordChangeRequired, userID, map[string]any{"revoke_sessions": revokeSessions}, err)
	}

	op.adm.auth.DropFederatedHints(ctx, revoked)

	return nil
}

// Security returns userID's credentials across the configured stores; without a UserDirectory a
// disabled account is not found.
func (op *Operator) Security(ctx context.Context, userID string) (auth.AccountSecurity, error) {
	if _, err := op.lookupUser(ctx, userID); err != nil {
		return auth.AccountSecurity{}, err
	}

	sec, err := op.adm.auth.AccountSecurity(ctx, userID)
	if err != nil {
		return auth.AccountSecurity{}, err
	}

	op.read(ctx, "security", userID, nil)

	return sec, nil
}

// SendPasswordReset delivers a password reset link to userID for completion with clientID,
// never exposing the reset to the operator, and returns the reset method used; an empty method
// selects the first link method that reaches the account.
func (op *Operator) SendPasswordReset(ctx context.Context, userID, clientID, method string) (string, error) {
	used, err := op.adm.auth.DeliverPasswordReset(ctx, auth.PasswordResetDelivery{
		UserID:   userID,
		ClientID: clientID,
		Method:   method,
		IP:       op.actor.IP,
		Detail:   map[string]any{"actor": op.actor.ID},
	})
	if err != nil {
		return "", op.failed(ctx, event.TypePasswordResetRequested, userID, map[string]any{"client_id": clientID, "method": method}, err)
	}

	return used, nil
}

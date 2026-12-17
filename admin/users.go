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
	if op.adm.state != nil {
		return op.adm.state.ListUsersWithState(ctx, q, page)
	}

	if op.adm.directory == nil || q.MFAEnabled != nil || q.AuthenticatedBefore != nil {
		return nil, nil, ErrNotSupported
	}

	return op.adm.directory.ListUsers(ctx, q, page)
}

// User returns userID's account with its MFA and session state; without a UserDirectory a
// disabled account is not found.
func (op *Operator) User(ctx context.Context, userID string) (UserDetail, error) {
	var detail UserDetail

	if op.adm.directory != nil {
		u, err := op.adm.directory.LookupUser(ctx, userID)
		if err != nil {
			return UserDetail{}, err
		}

		detail.User = u
	} else {
		info, err := op.adm.auth.Users().GetUser(ctx, userID)
		if err != nil {
			return UserDetail{}, err
		}

		detail.User = User{
			ID:                     info.ID,
			Name:                   info.Name,
			Contacts:               info.Contacts,
			Scope:                  info.Scope,
			Claims:                 info.Claims,
			RequiresPasswordChange: info.RequiresPasswordChange,
		}
	}

	methods, err := op.adm.auth.EnrolledMFA(ctx, userID)
	if err != nil {
		return UserDetail{}, err
	}

	detail.MFAMethods = methods
	detail.MFAEnabled = len(methods) > 0

	lister, ok := op.adm.auth.Sessions().(session.Lister)
	if !ok {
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

	return detail, nil
}

// DisableUser disables userID's account and revokes all of its sessions when the store can list
// them; a disabled account fails introspection and refresh either way.
func (op *Operator) DisableUser(ctx context.Context, userID string) error {
	if op.adm.locker == nil {
		return ErrNotSupported
	}

	var revoked []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		if err := op.adm.locker.SetUserEnabled(ctx, userID, false); err != nil {
			return err
		}

		var err error

		revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, "")
		if errors.Is(err, ErrNotSupported) {
			return nil
		}

		return err
	}); err != nil {
		return err
	}

	op.emit(ctx, event.Event{Type: event.TypeUserDisabled, UserID: userID})
	op.sessionsRevoked(ctx, revoked)

	return nil
}

// EnableUser re-enables userID's disabled account and clears its password-login lockout.
func (op *Operator) EnableUser(ctx context.Context, userID string) error {
	if op.adm.locker == nil {
		return ErrNotSupported
	}

	if err := op.adm.auth.UnlockLogin(ctx, userID); err != nil {
		return err
	}

	if err := op.adm.locker.SetUserEnabled(ctx, userID, true); err != nil {
		return err
	}

	op.emit(ctx, event.Event{Type: event.TypeUserEnabled, UserID: userID})

	return nil
}

// UnlockLogin clears the password-login attempt counter and lockout of userID's account.
func (op *Operator) UnlockLogin(ctx context.Context, userID string) error {
	if err := op.adm.auth.UnlockLogin(ctx, userID); err != nil {
		return err
	}

	op.emit(ctx, event.Event{Type: event.TypeLoginUnlocked, UserID: userID})

	return nil
}

// RequirePasswordChange requires userID to change the password on the next login, revoking all
// of the account's sessions when revokeSessions is set;
// ErrNotSupported, before any change, when revocation is requested but the store cannot list
// sessions.
func (op *Operator) RequirePasswordChange(ctx context.Context, userID string, revokeSessions bool) error {
	if op.adm.forcer == nil {
		return ErrNotSupported
	}

	if _, ok := op.adm.auth.Sessions().(session.Lister); revokeSessions && !ok {
		return ErrNotSupported
	}

	var revoked []*session.Session

	if err := op.adm.auth.Transaction.Run(ctx, func(ctx context.Context) error {
		if err := op.adm.forcer.RequirePasswordChange(ctx, userID); err != nil {
			return err
		}

		if !revokeSessions {
			return nil
		}

		var err error

		revoked, err = op.adm.auth.RevokeUserSessions(ctx, userID, "")

		return err
	}); err != nil {
		return err
	}

	op.emit(ctx, event.Event{Type: event.TypePasswordChangeRequired, UserID: userID})
	op.sessionsRevoked(ctx, revoked)

	return nil
}

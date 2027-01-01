// Package consent defines the grant a user gives a third-party client and the Store interface that
// persists it.
package consent

import (
	"context"
	"errors"
	"slices"
	"time"

	"azugo.io/core/paginator"
)

// ErrNotFound is returned when the user has no matching grant for the client.
var ErrNotFound = errors.New("consent grant not found")

// ErrConflict is returned when the grant changed since it was looked up.
var ErrConflict = errors.New("consent grant changed")

// Grant is a user's authorization of a client for a set of scopes.
type Grant struct {
	// ID names the consent in the tokens issued under it; consenting after a revocation or expiry
	// gets a new one.
	ID string
	// Version counts the changes of the stored grant; zero means not stored yet.
	Version  int
	UserID   string
	ClientID string
	// Scopes are the scopes the user approved.
	Scopes []string
	// ContextClaims are the session context values the user let the client receive.
	ContextClaims []string
	GrantedAt     time.Time
	// ExpiresAt is nil when the grant never expires.
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

// Live reports whether the grant is neither revoked nor expired.
func (g *Grant) Live() bool {
	return g.RevokedAt == nil && (g.ExpiresAt == nil || time.Now().Before(*g.ExpiresAt))
}

// Covers reports whether the grant is live and includes every one of scopes and contextClaims.
func (g *Grant) Covers(scopes, contextClaims []string) bool {
	return g.Live() && includes(g.Scopes, scopes) && includes(g.ContextClaims, contextClaims)
}

func includes(all, some []string) bool {
	return !slices.ContainsFunc(some, func(s string) bool { return !slices.Contains(all, s) })
}

// Filter narrows which of a user's grants to return.
type Filter struct {
	// ActiveOnly returns only live grants.
	ActiveOnly bool
}

// Store persists consent grants, one per user and client.
type Store interface {
	// Lookup returns the user's grant for the client, a revoked or expired one included, or ErrNotFound.
	Lookup(ctx context.Context, userID, clientID string) (*Grant, error)
	// Grant stores g with the next Version in place of the earlier grant of its user for its client. It
	// atomically compares g.Version with the stored one, zero without one, and returns ErrConflict if
	// they differ.
	Grant(ctx context.Context, g *Grant) error
	// Revoke marks the grant as revoked and advances its Version, or returns ErrNotFound for a missing or already revoked grant.
	Revoke(ctx context.Context, userID, clientID string) error
	// List returns userID's grants matching filter ordered by GrantedAt descending; a nil page
	// returns every matching grant.
	List(ctx context.Context, userID string, filter *Filter, page *paginator.Paginator) (grants []*Grant, pages *paginator.Paginator, err error)
}

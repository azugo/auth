package auth

import (
	"context"
	"time"

	"azugo.io/auth/provider"
)

// MFAEnrollment describes one of a user's MFA enrollments, without its secret.
type MFAEnrollment struct {
	ID         string
	Method     string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// AccountSecurity is a user's credentials across the configured stores; a section is nil when
// its backing capability is not configured.
type AccountSecurity struct {
	// Password reports whether the account has a password; nil unless the user provider is a
	// PasswordHolder.
	Password *bool
	// MFA lists the MFA enrollments when an MFA store is configured.
	MFA []MFAEnrollment
	// Identities lists the linked external identities when an identity store is configured.
	Identities []*provider.IdentityLink
}

// AccountSecurity aggregates userID's credentials; it does not check that the account exists.
func (a *Auth) AccountSecurity(ctx context.Context, userID string) (AccountSecurity, error) {
	var out AccountSecurity

	if holder, ok := a.users.(PasswordHolder); ok {
		has, err := holder.HasPassword(ctx, userID)
		if err != nil {
			return AccountSecurity{}, NewOAuthErrorFrom(err)
		}

		out.Password = &has
	}

	if a.mfaStore != nil {
		enrolled, err := a.mfaStore.List(ctx, userID)
		if err != nil {
			return AccountSecurity{}, NewOAuthErrorFrom(err)
		}

		out.MFA = make([]MFAEnrollment, 0, len(enrolled))
		for _, e := range enrolled {
			out.MFA = append(out.MFA, MFAEnrollment{ID: e.ID, Method: e.Method, Label: e.Label, CreatedAt: e.CreatedAt, LastUsedAt: e.LastUsedAt})
		}
	}

	if a.identities != nil {
		links, _, err := a.identities.List(ctx, userID, "", nil)
		if err != nil {
			return AccountSecurity{}, NewOAuthErrorFrom(err)
		}

		out.Identities = append(make([]*provider.IdentityLink, 0, len(links)), links...)
	}

	return out, nil
}

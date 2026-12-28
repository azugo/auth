package auth

import (
	"context"
	"slices"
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
	// Passwordless lists the enrolled passwordless credentials when a credential store is
	// configured.
	Passwordless []PasswordlessCredential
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

	if a.authnStore != nil {
		creds, err := a.PasswordlessCredentials(ctx, userID, "")
		if err != nil {
			return AccountSecurity{}, err
		}

		out.Passwordless = creds
	}

	return out, nil
}

// OwnAccountSecurity returns the AccountSecurity of the caller behind tok. A session that has
// not passed MFA learns only which methods are enrolled: each MFA entry then carries only its
// Method, one per method.
func (a *Auth) OwnAccountSecurity(ctx context.Context, tok string) (AccountSecurity, error) {
	info, sess, err := a.IntrospectFirstParty(ctx, tok)
	if err != nil {
		return AccountSecurity{}, err
	}

	sec, err := a.AccountSecurity(ctx, info.ID)
	if err != nil {
		return AccountSecurity{}, err
	}

	// A password-only caller learns nothing about the devices it has to get past.
	if sec.MFA != nil && !a.mfaVerified(sess) {
		methods := make([]MFAEnrollment, 0, len(sec.MFA))

		for _, e := range sec.MFA {
			if !slices.ContainsFunc(methods, func(m MFAEnrollment) bool { return m.Method == e.Method }) {
				methods = append(methods, MFAEnrollment{Method: e.Method})
			}
		}

		sec.MFA = methods
	}

	return sec, nil
}

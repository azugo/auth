package auth

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/consent"
	"azugo.io/auth/event"
	"azugo.io/auth/token"

	"azugo.io/core/cache"
	"azugo.io/core/http"
)

// consentState is an authorization request waiting for the user's consent, cached under its handle.
type consentState struct {
	UserID    string
	SessionID string
	Request   AuthorizeRequest
	// ContextClaims are the session context values the user is asked about.
	ContextClaims []string
}

// consentApproval is the user's answer an authorization request resumes with.
type consentApproval struct {
	// Requested is the scope the user was asked for, of which the request keeps the approved part.
	Requested     string
	ContextClaims []string
	Remember      bool
	IP            string
}

// ConsentPrompt describes what a third-party client asks the user for.
type ConsentPrompt struct {
	ClientID    string
	ClientName  string
	RedirectURI string
	Scopes      []ConsentScope
	// ContextClaims name the values of the session's context the client also receives, now or once set.
	ContextClaims []string
}

// ConsentScope is one scope a client asks for.
type ConsentScope struct {
	Name string
	// Claims are the user's OIDC claims the scope releases; empty for an application scope.
	Claims []string
}

// ConsentDecision is the user's answer to a ConsentPrompt.
type ConsentDecision struct {
	// SessionToken is the session cookie of the user deciding.
	SessionToken string
	// Consent is the handle the consent page was opened with.
	Consent string
	// Approve false denies the client everything.
	Approve bool
	// Scopes are the approved scopes, all or some of the requested ones.
	Scopes []string
	// Remember stores the approval, so later requests within it do not ask again.
	Remember bool
	IP       string
}

// beginConsent keeps in until the user decides and redirects to the consent page.
func (a *Auth) beginConsent(ctx context.Context, in AuthorizeRequest, cl *client.Client, userID, sessionID, scope string) (AuthorizeResult, error) {
	handle, err := newJTI()
	if err != nil {
		return AuthorizeResult{}, NewOAuthErrorFrom(err)
	}

	in.Scope = scope
	in.SessionToken = ""
	// Already met; the time spent on the consent page must not ask for another login.
	in.Prompt = ""
	in.MaxAge = ""

	st := consentState{UserID: userID, SessionID: sessionID, Request: in, ContextClaims: consentClaims(cl)}
	if err := setSynced(ctx, a.consentRequests, handle, st, cache.TTL[consentState](a.config.PendingTTL)); err != nil {
		return AuthorizeResult{}, NewOAuthErrorFrom(err)
	}

	return AuthorizeResult{
		Redirect: appendQuery(a.config.ConsentURI, url.Values{"consent": {handle}}),
		Local:    strings.HasPrefix(a.config.ConsentURI, "/") && !strings.HasPrefix(a.config.ConsentURI, "//"),
	}, nil
}

// consentClaims returns the session context values cl may receive, which the user is asked about.
func consentClaims(cl *client.Client) []string {
	return slices.DeleteFunc(slices.Clone(cl.ContextClaims), token.ReservedClaim)
}

// pendingConsent resolves the consent request handle names, which must be of the session behind tok.
func (a *Auth) pendingConsent(ctx context.Context, tok, handle string) (consentState, error) {
	if a.consents == nil {
		return consentState{}, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "consent is not enabled")
	}

	if tok == "" {
		return consentState{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	_, sess, claims, err := a.introspect(ctx, tok)
	if err != nil {
		return consentState{}, err
	}

	if claims.Type != token.TypeSessionCookie {
		return consentState{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	st, err := a.consentRequests.Get(ctx, handle)
	if err != nil {
		if _, ok := errors.AsType[cache.KeyNotFoundError](err); !ok {
			return consentState{}, NewOAuthErrorFrom(err)
		}
	}

	if st.SessionID == "" || st.SessionID != sess.ID || st.UserID != sess.UserID {
		return consentState{}, errNoConsentRequest()
	}

	return st, nil
}

func errNoConsentRequest() error {
	return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no such consent request")
}

// withContextClaims returns cl receiving only those of its session context values that approved lists.
func withContextClaims(cl *client.Client, approved []string) *client.Client {
	c := *cl
	c.ContextClaims = slices.DeleteFunc(slices.Clone(cl.ContextClaims), func(name string) bool { return !slices.Contains(approved, name) })

	return &c
}

// PendingConsent returns what the client behind the consent request handle asks the user of the
// session cookie sessionToken for.
func (a *Auth) PendingConsent(ctx context.Context, sessionToken, handle string) (ConsentPrompt, error) {
	st, err := a.pendingConsent(ctx, sessionToken, handle)
	if err != nil {
		return ConsentPrompt{}, err
	}

	cl, err := a.clients.GetClient(ctx, st.Request.ClientID)
	if err != nil {
		return ConsentPrompt{}, NewOAuthErrorFrom(err)
	}

	out := ConsentPrompt{ClientID: cl.ID, ClientName: cl.Name, RedirectURI: st.Request.RedirectURI, Scopes: make([]ConsentScope, 0), ContextClaims: st.ContextClaims}

	for name := range strings.FieldsSeq(st.Request.Scope) {
		out.Scopes = append(out.Scopes, ConsentScope{Name: name, Claims: slices.Clone(scopeClaims[name])})
	}

	return out, nil
}

// ResolveConsent applies the user's decision and returns the redirect back to the client, with an
// authorization code for the approved scopes or access_denied.
func (a *Auth) ResolveConsent(ctx context.Context, in ConsentDecision) (AuthorizeResult, error) {
	st, err := a.pendingConsent(ctx, in.SessionToken, in.Consent)
	if err != nil {
		return AuthorizeResult{}, err
	}

	requested := st.Request.Scope

	var approved string

	if in.Approve {
		scopes := strings.TrimSpace(strings.Join(in.Scopes, " "))
		if scopes == "" && requested != "" {
			return AuthorizeResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidScope, "approve at least one scope or deny the request")
		}

		if scopes != "" {
			// The client learns the user's identifier either way, so openid cannot be left out.
			if scopeContains(requested, ScopeOpenID) {
				scopes += " " + ScopeOpenID
			}

			var ok bool
			if approved, ok = grantedScope(scopes, requested); !ok {
				return AuthorizeResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidScope, "approved scope exceeds the requested scope")
			}
		}
	}

	// Only one answer counts.
	if _, err := a.consentRequests.Pop(ctx, in.Consent); err != nil {
		if _, ok := errors.AsType[cache.KeyNotFoundError](err); !ok {
			return AuthorizeResult{}, NewOAuthErrorFrom(err)
		}

		return AuthorizeResult{}, errNoConsentRequest()
	}

	if !in.Approve {
		return authorizeErrorRedirect(st.Request, ErrCodeAccessDenied, "the user denied the request"), nil
	}

	req := st.Request
	req.SessionToken = in.SessionToken
	req.Scope = approved

	return a.authorize(ctx, req, &consentApproval{Requested: requested, ContextClaims: st.ContextClaims, Remember: in.Remember, IP: in.IP})
}

// oneTimeConsent starts the ID of a consent that was not remembered, followed by the ID of the
// remembered one it was given beside, if any.
const oneTimeConsent = "once:"

// recordConsent audits the approval of scope, stores it when it is to be remembered, and returns its ID.
func (a *Auth) recordConsent(ctx context.Context, userID, clientID, scope string, approval *consentApproval) (string, error) {
	id, err := newJTI()
	if err != nil {
		return "", err
	}

	var consentID string

	err = a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		grant := &consent.Grant{ID: id, UserID: userID, ClientID: clientID, Scopes: strings.Fields(scope), ContextClaims: approval.ContextClaims, GrantedAt: time.Now()}

		earlier, err := a.consents.Lookup(ctx, userID, clientID)
		if err != nil && !errors.Is(err, consent.ErrNotFound) {
			return nil, err
		}

		live := err == nil && earlier.Live()

		switch {
		case approval.Remember:
			if err == nil {
				grant.Version = earlier.Version
			}

			// Scopes granted before stay, for no longer than they were granted, except those the user was
			// asked for again and left out.
			if live {
				grant.ID = cmp.Or(earlier.ID, id)

				for _, s := range earlier.Scopes {
					if !scopeContains(approval.Requested, s) {
						grant.Scopes = append(grant.Scopes, s)
						grant.ExpiresAt = earlier.ExpiresAt
					}
				}
			}

			if err := a.consents.Grant(ctx, grant); err != nil {
				return nil, err
			}

			consentID = grant.ID
		case live:
			consentID = oneTimeConsent + earlier.ID
		default:
			consentID = oneTimeConsent
		}

		return []event.Event{{Type: event.TypeConsentGranted, UserID: userID, ClientID: clientID, IP: approval.IP, Detail: map[string]any{"scope": scope, "remembered": approval.Remember}}}, nil
	})

	return consentID, err
}

// checkConsent refuses a code for scope of a third-party client issued without the user's consent, or
// whose consent was withdrawn since.
func (a *Auth) checkConsent(ctx context.Context, cl *client.Client, userID, scope, consentID string) error {
	if consentID == "" {
		return NewOAuthErrorFrom(ErrThirdPartyClient)
	}

	if err := a.checkThirdParty(cl); err != nil {
		return NewOAuthErrorFrom(err)
	}

	ok, err := a.consentStands(ctx, cl.ID, userID, scope, consentID)
	if err != nil {
		return NewOAuthErrorFrom(err)
	}

	if !ok {
		return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "the user withdrew the consent")
	}

	return nil
}

// consentStands reports whether the consent consentID still allows the client scope: it was not
// revoked, did not run out and was not narrowed. One given once stands unless the remembered consent
// it was given beside was withdrawn.
func (a *Auth) consentStands(ctx context.Context, clientID, userID, scope, consentID string) (bool, error) {
	if a.consents == nil {
		return false, nil
	}

	id, once := strings.CutPrefix(consentID, oneTimeConsent)
	if once && id == "" {
		return true, nil
	}

	grant, err := a.consents.Lookup(ctx, userID, clientID)
	if errors.Is(err, consent.ErrNotFound) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return grant.ID == id && grant.Live() && (once || grant.Covers(strings.Fields(scope), nil)), nil
}

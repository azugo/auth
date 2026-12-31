package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core/cache"
	"azugo.io/core/http"
)

// maxCredentialLabel bounds the label of a passwordless credential, in bytes.
const maxCredentialLabel = 128

// authnEnrollment is one credential enrollment in progress, keyed by its state.
type authnEnrollment struct {
	Method string
	// SessionID is the session that began the enrollment under its step-up.
	SessionID string
	// State is the authenticator's server-side challenge state.
	State map[string]any
}

// PasswordlessCredential describes one enrolled passwordless credential, without its secret.
type PasswordlessCredential struct {
	ID         string
	Method     string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// PasswordlessEnrollRequest begins or finishes enrolling a passwordless credential.
type PasswordlessEnrollRequest struct {
	// Token is the caller's active first-party session token.
	Token  string
	Method string
	// State, Label and Response complete the enrollment.
	State    string
	Label    string
	Response map[string]any
	IP       string
}

// PasswordlessEnrollResult is returned by BeginPasswordlessEnroll.
type PasswordlessEnrollResult struct {
	// State is the enrollment handle to echo to FinishPasswordlessEnroll.
	State string
	// Data is the authenticator's challenge for the client, e.g. WebAuthn creation options.
	Data map[string]any
}

// credentialSession resolves tok to an active first-party session and its client.
func (a *Auth) credentialSession(ctx context.Context, tok string) (UserInfo, *session.Session, *client.Client, error) {
	if a.authnStore == nil {
		return UserInfo{}, nil, nil, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "passwordless credentials are not enabled")
	}

	info, sess, err := a.IntrospectFirstParty(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, nil, err
	}

	cl, err := a.clients.GetClient(ctx, sess.ClientID)
	if err != nil {
		return UserInfo{}, nil, nil, NewOAuthErrorFrom(err)
	}

	return info, sess, cl, nil
}

// credentialEnrollSession resolves tok to an active first-party session whose client may use method.
func (a *Auth) credentialEnrollSession(ctx context.Context, tok, method string) (UserInfo, *session.Session, *client.Client, error) {
	info, sess, cl, err := a.credentialSession(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, nil, err
	}

	if method == "" || !cl.AuthMethodAllowed(method) {
		return UserInfo{}, nil, nil, NewOAuthErrorFrom(authn.ErrUnknownMethod)
	}

	return info, sess, cl, nil
}

// enroller resolves method to an authenticator that enrolls credentials.
func (a *Auth) enroller(ctx context.Context, method string) (authn.Enroller, error) {
	authenticator, _, err := a.authenticators.Get(ctx, method)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	enroller, ok := authenticator.(authn.Enroller)
	if !ok {
		return nil, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "authenticator does not enroll credentials")
	}

	return enroller, nil
}

// BeginPasswordlessEnroll opens the challenge to enroll a credential of method for the caller.
func (a *Auth) BeginPasswordlessEnroll(ctx context.Context, in PasswordlessEnrollRequest) (PasswordlessEnrollResult, error) {
	info, sess, cl, err := a.credentialEnrollSession(ctx, in.Token, in.Method)
	if err != nil {
		return PasswordlessEnrollResult{}, err
	}

	enroller, err := a.enroller(ctx, in.Method)
	if err != nil {
		return PasswordlessEnrollResult{}, err
	}

	if err := a.checkStepUp(ctx, sess, ActionEnrollAuthenticator); err != nil {
		return PasswordlessEnrollResult{}, err
	}

	enrolled, err := a.authnStore.List(ctx, info.ID)
	if err != nil {
		return PasswordlessEnrollResult{}, NewOAuthErrorFrom(err)
	}

	if len(enrolled) >= a.config.AuthenticatorCredentialMax {
		return PasswordlessEnrollResult{}, NewOAuthError(http.StatusConflict, ErrCodeInvalidRequest, "too many credentials enrolled")
	}

	keys := []string{"authn-enroll:" + info.ID}

	if err := a.checkThrottle(ctx, keys, cl.ID, in.IP); err != nil {
		return PasswordlessEnrollResult{}, err
	}

	// The enrollment outlives the request through its state.
	method := strings.Clone(in.Method)

	ch, err := enroller.BeginEnroll(ctx, &authn.Enrollment{Method: method, User: info})
	if err != nil {
		a.refundThrottle(ctx, keys)

		return PasswordlessEnrollResult{}, NewOAuthErrorFrom(err)
	}

	id, err := newJTI()
	if err != nil {
		a.refundThrottle(ctx, keys)

		return PasswordlessEnrollResult{}, NewOAuthErrorFrom(err)
	}

	if err := setSynced(ctx, a.authnenrolls, id, authnEnrollment{Method: method, SessionID: sess.ID, State: ch.State}, cache.TTL[authnEnrollment](a.config.AuthenticatorStateTTL)); err != nil {
		a.refundThrottle(ctx, keys)

		return PasswordlessEnrollResult{}, NewOAuthErrorFrom(err)
	}

	// Every opened enrollment counts, so a session cannot ask for challenges without end.
	a.failThrottle(ctx, keys)

	return PasswordlessEnrollResult{State: id, Data: ch.Data}, nil
}

// FinishPasswordlessEnroll verifies the response to an enrollment the caller's session began and
// stores the credential. The enrollment is single use once the response reaches the
// authenticator, whatever the outcome.
func (a *Auth) FinishPasswordlessEnroll(ctx context.Context, in PasswordlessEnrollRequest) (PasswordlessCredential, error) {
	info, sess, cl, err := a.credentialEnrollSession(ctx, in.Token, in.Method)
	if err != nil {
		return PasswordlessCredential{}, err
	}

	enroller, err := a.enroller(ctx, in.Method)
	if err != nil {
		return PasswordlessCredential{}, err
	}

	if len(in.Label) > maxCredentialLabel {
		return PasswordlessCredential{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "label is too long")
	}

	// Only the session that began the enrollment, under its step-up, may finish it.
	st, err := a.authnenrolls.Get(ctx, in.State)
	if err != nil {
		return PasswordlessCredential{}, NewOAuthErrorFrom(err)
	}

	if in.State == "" || st.SessionID != sess.ID || st.Method != in.Method {
		return PasswordlessCredential{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no credential enrollment in progress")
	}

	st, err = a.authnenrolls.Pop(ctx, in.State)
	if _, missing := errors.AsType[cache.KeyNotFoundError](err); err != nil && !missing {
		return PasswordlessCredential{}, NewOAuthErrorFrom(err)
	}

	if err != nil || st.SessionID != sess.ID {
		return PasswordlessCredential{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no credential enrollment in progress")
	}

	cred, err := enroller.FinishEnroll(ctx, &authn.Enrollment{Method: st.Method, User: info}, st.State, in.Response)
	if err != nil {
		if errors.Is(err, authn.ErrVerificationFailed) {
			return PasswordlessCredential{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "credential verification failed")
		}

		return PasswordlessCredential{}, NewOAuthErrorFrom(err)
	}

	if cred == nil || cred.ID == "" {
		return PasswordlessCredential{}, NewOAuthErrorFrom(errors.New("authenticator enrolled a credential without an ID"))
	}

	// Request strings may alias a transport buffer; the credential outlives the request.
	cred.UserID = info.ID
	cred.Method = st.Method
	cred.Label = strings.Clone(in.Label)
	cred.CreatedAt = time.Now()
	cred.LastUsedAt = nil

	if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		// The cap is checked again with the write, as enrollments may finish side by side.
		enrolled, err := a.authnStore.List(ctx, info.ID)
		if err != nil {
			return nil, err
		}

		if len(enrolled) >= a.config.AuthenticatorCredentialMax {
			return nil, NewOAuthError(http.StatusConflict, ErrCodeInvalidRequest, "too many credentials enrolled")
		}

		if err := a.authnStore.Create(ctx, cred); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeAuthnEnrolled, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": cred.Method, "credential_id": cred.ID}}}, nil
	}); err != nil {
		return PasswordlessCredential{}, NewOAuthErrorFrom(err)
	}

	return PasswordlessCredential{ID: cred.ID, Method: cred.Method, Label: cred.Label, CreatedAt: cred.CreatedAt}, nil
}

// PasswordlessCredentials returns userID's enrolled credentials without their secrets, or nil
// when no credential store is configured; an empty method lists every method.
func (a *Auth) PasswordlessCredentials(ctx context.Context, userID, method string) ([]PasswordlessCredential, error) {
	if a.authnStore == nil {
		return nil, nil
	}

	enrolled, err := a.authnStore.List(ctx, userID)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	out := make([]PasswordlessCredential, 0, len(enrolled))

	for _, c := range enrolled {
		if method == "" || c.Method == method {
			out = append(out, PasswordlessCredential{ID: c.ID, Method: c.Method, Label: c.Label, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt})
		}
	}

	return out, nil
}

// OwnPasswordlessCredentials returns the enrolled credentials of the caller behind tok; an empty
// method lists every method.
func (a *Auth) OwnPasswordlessCredentials(ctx context.Context, tok, method string) ([]PasswordlessCredential, error) {
	info, _, _, err := a.credentialSession(ctx, tok)
	if err != nil {
		return nil, err
	}

	return a.PasswordlessCredentials(ctx, info.ID, method)
}

// RenamePasswordlessCredential labels the caller's credential id of method.
func (a *Auth) RenamePasswordlessCredential(ctx context.Context, tok, method, id, label string) error {
	info, _, _, err := a.credentialSession(ctx, tok)
	if err != nil {
		return err
	}

	if len(label) > maxCredentialLabel {
		return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "label is too long")
	}

	if err := a.authnStore.Rename(ctx, info.ID, method, id, label); err != nil {
		return NewOAuthErrorFrom(err)
	}

	return nil
}

// RevokePasswordlessCredential removes the caller's credential id of method and revokes the
// caller's other sessions that signed in or last re-authenticated with it.
func (a *Auth) RevokePasswordlessCredential(ctx context.Context, tok, method, id string) error {
	info, sess, _, err := a.credentialSession(ctx, tok)
	if err != nil {
		return err
	}

	if err := a.checkStepUp(ctx, sess, ActionRevokeAuthenticator); err != nil {
		return err
	}

	var sessions []*session.Session

	if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		var events []event.Event

		events, sessions, err = a.RevokeCredential(ctx, info.ID, sess.ID, method, id)

		for i := range events {
			events[i].ClientID = sess.ClientID
		}

		return events, err
	}); err != nil {
		return NewOAuthErrorFrom(err)
	}

	a.DropFederatedHints(ctx, sessions)

	return nil
}

// RevokeCredential removes userID's credential id of method and revokes the valid sessions but
// keepSessionID that signed in or last re-authenticated with it, inside the caller's transaction
// unit. It returns the authn.revoked event and the revoked sessions, which the caller passes to
// DropFederatedHints once the unit has succeeded; authn.ErrCredentialNotFound when nothing matched.
func (a *Auth) RevokeCredential(ctx context.Context, userID, keepSessionID, method, id string) ([]event.Event, []*session.Session, error) {
	if a.authnStore == nil {
		return nil, nil, ErrNotSupported
	}

	if method == "" || id == "" {
		return nil, nil, authn.ErrCredentialNotFound
	}

	enrolled, err := a.authnStore.List(ctx, userID)
	if err != nil {
		return nil, nil, err
	}

	enrolled = slices.DeleteFunc(enrolled, func(c *authn.Credential) bool { return c.ID != id || c.Method != method })

	return a.revokeCredentials(ctx, userID, keepSessionID, enrolled)
}

// RevokeAllCredentials removes every credential of userID as RevokeCredential removes one.
func (a *Auth) RevokeAllCredentials(ctx context.Context, userID, keepSessionID string) ([]event.Event, []*session.Session, error) {
	if a.authnStore == nil {
		return nil, nil, ErrNotSupported
	}

	enrolled, err := a.authnStore.List(ctx, userID)
	if err != nil {
		return nil, nil, err
	}

	return a.revokeCredentials(ctx, userID, keepSessionID, enrolled)
}

// revokeCredentials removes the listed credentials of userID and revokes their sessions.
func (a *Auth) revokeCredentials(ctx context.Context, userID, keepSessionID string, enrolled []*authn.Credential) ([]event.Event, []*session.Session, error) {
	lister, ok := a.sessions.(session.Lister)
	if !ok {
		return nil, nil, ErrNotSupported
	}

	events, removed, err := a.deleteCredentials(ctx, userID, enrolled)
	if err != nil {
		return nil, nil, err
	}

	all, _, err := lister.List(ctx, userID, nil, nil)
	if err != nil {
		return nil, nil, err
	}

	var revoked []*session.Session

	for _, s := range all {
		if s.ID == keepSessionID || !s.Valid() || !slices.ContainsFunc(removed, func(c *authn.Credential) bool {
			return (c.ID == s.CredentialID && c.Method == s.Authenticator) || slices.Contains(s.ReauthCredentials, session.CredentialRef{Method: c.Method, ID: c.ID})
		}) {
			continue
		}

		if err := a.sessions.Revoke(ctx, s.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
			return nil, nil, err
		}

		revoked = append(revoked, s)
	}

	return events, revoked, nil
}

// deleteCredentials removes the listed credentials of userID and returns their authn.revoked
// events with the ones removed, or authn.ErrCredentialNotFound when there was none.
func (a *Auth) deleteCredentials(ctx context.Context, userID string, enrolled []*authn.Credential) ([]event.Event, []*authn.Credential, error) {
	events := make([]event.Event, 0, len(enrolled))
	removed := make([]*authn.Credential, 0, len(enrolled))

	for _, c := range enrolled {
		err := a.authnStore.Delete(ctx, userID, c.Method, c.ID)
		// A concurrent request already removed it.
		if errors.Is(err, authn.ErrCredentialNotFound) {
			continue
		}

		if err != nil {
			return nil, nil, err
		}

		removed = append(removed, c)
		events = append(events, event.Event{Type: event.TypeAuthnRevoked, UserID: userID, Detail: map[string]any{"authenticator": c.Method, "credential_id": c.ID}})
	}

	if len(removed) == 0 {
		return nil, nil, authn.ErrCredentialNotFound
	}

	return events, removed, nil
}

// purgeCredentials removes every credential of userID after a password change, ending their
// sessions but keepSessionID when the session store can list.
func (a *Auth) purgeCredentials(ctx context.Context, userID, keepSessionID string) ([]event.Event, []*session.Session, error) {
	if a.authnStore == nil {
		return nil, nil, nil
	}

	enrolled, err := a.authnStore.List(ctx, userID)
	if err != nil {
		return nil, nil, err
	}

	var (
		events []event.Event
		ended  []*session.Session
	)

	if _, ok := a.sessions.(session.Lister); ok {
		events, ended, err = a.revokeCredentials(ctx, userID, keepSessionID, enrolled)
	} else {
		events, _, err = a.deleteCredentials(ctx, userID, enrolled)
	}

	if err != nil && !errors.Is(err, authn.ErrCredentialNotFound) {
		return nil, nil, err
	}

	return events, ended, nil
}

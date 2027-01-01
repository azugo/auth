package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"azugo.io/core/paginator"
)

// CookieDirective describes how to set or clear a cookie.
//
// A negative MaxAge deletes the cookie.
type CookieDirective struct {
	Name     string
	Value    string
	Path     string
	MaxAge   int
	SameSite azugo.CookieSameSite
}

// LoginResult is returned by Login and Refresh based on client mode and configuration.
type LoginResult struct {
	Status      session.Status
	Cookie      *CookieDirective
	AccessToken string
	// TokenType is the token_type of AccessToken: DPoP when bound to the session's DPoP key.
	TokenType string
	// DPoPNonce is the server nonce for the client's next DPoP proof, sent as the DPoP-Nonce header.
	DPoPNonce string
	// IDToken is set only for a client.ResponseModeJSON client whose granted scope contains
	// "openid".
	IDToken   string
	ExpiresIn int
	// ReturnTo is the local redirect target for a client.ResponseModeRedirect client.
	ReturnTo string
	// StepToken is set while a step is pending; feed it to the step endpoints.
	StepToken string
	// Step names the pending login step of a pending_step session.
	Step string
	// Available and Selected describe the pending_mfa prompt; Interaction and Data the
	// pending_mfa or pending_step prompt.
	Available   []string
	Selected    string
	Interaction string
	Data        map[string]any
	// ACR and AMR are the session's satisfied authentication context and methods.
	ACR string
	AMR []string
}

// LoginRequest carries the password-grant credentials and the request-derived values.
type LoginRequest struct {
	Credentials ClientCredentials
	Username    string
	Password    string
	// ACRValues is the space-separated voluntary acr_values request.
	ACRValues string
	// Claims is the raw OIDC claims parameter; its id_token.acr entry may be essential.
	Claims string
	// DPoP is the proof binding the session's access tokens to the client's key.
	DPoP      *DPoPProof
	ReturnTo  string
	BaseURL   string
	MountPath string
	// IP is the caller's remote address.
	IP string
}

// RefreshRequest carries the presented refresh token and the request-derived values.
type RefreshRequest struct {
	Token string
	// Credentials authenticate a confidential client, which gets tokens only with them.
	Credentials ClientCredentials
	// DPoP is the proof by the key the session is bound to, or binding an unbound session to it.
	DPoP      *DPoPProof
	ReturnTo  string
	BaseURL   string
	MountPath string
}

// LogoutRequest carries the presented token and the request-derived values.
type LogoutRequest struct {
	Token     string
	BasePath  string
	MountPath string
}

// LogoutResult is returned by Logout.
type LogoutResult struct {
	ClearCookie *CookieDirective
}

// holdsCredential reports whether cl has a secret or key to prove, so an ambiguous configuration
// that Confidential does not classify still fails closed.
func holdsCredential(cl *client.Client) bool {
	return cl.Confidential() || cl.SecretHash != "" || cl.PublicKey != ""
}

// cookieOnly answers a JSON-mode client that holds credentials like a cookie-mode one where the
// client never proved them, so its tokens come only from an authenticated flow.
func cookieOnly(cl *client.Client) *client.Client {
	if !holdsCredential(cl) || cl.ResponseMode != client.ResponseModeJSON {
		return cl
	}

	session := *cl
	session.ResponseMode = client.ResponseModeCookie

	return &session
}

// Login authenticates a password-grant request, creates an active session and returns the
// directives the caller should apply.
func (a *Auth) Login(ctx context.Context, in LoginRequest) (LoginResult, error) {
	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return LoginResult{}, err
	}

	if !cl.GrantTypeAllowed(client.GrantTypePassword) || !cl.SignInAllowed(client.AuthMethodPassword) {
		return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use the password grant")
	}

	passwords, ok := a.users.(PasswordAuthenticator)
	if !ok {
		return LoginResult{}, NewOAuthErrorFrom(ErrUnsupportedGrantType)
	}

	// Throttle keys combine the stable identity with the IP so neither a single account nor
	// a single source can be brute-forced.
	var identity string
	if in.Username != "" {
		identity = throttleIdentity("pwd:", in.Username)

		userID, err := passwords.LookupLogin(ctx, in.Username)
		switch {
		case err == nil:
			identity = loginLockoutKey(userID)
		case !errors.Is(err, ErrUserNotFound):
			return LoginResult{}, NewOAuthErrorFrom(err)
		}
	}

	keys := throttleKeys(identity, in.IP)

	if err := a.checkThrottle(ctx, keys, cl.ID, in.IP); err != nil {
		return LoginResult{}, err
	}

	// The proof is checked under the throttle; a failing one is no guess.
	jkt, err := a.verifyDPoP(ctx, cl, in.DPoP)
	if err != nil {
		a.refundThrottle(ctx, keys)

		return LoginResult{}, err
	}

	info, err := passwords.Authenticate(ctx, in.Username, in.Password)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			a.failThrottle(ctx, keys)
		} else {
			a.refundThrottle(ctx, keys)
		}

		a.Emit(ctx, event.Event{Type: event.TypeLoginFailure, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"username": in.Username}})

		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	a.passThrottle(ctx, keys, identity)

	a.Emit(ctx, event.Event{Type: event.TypeLoginSuccess, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"username": in.Username}})

	sess := &session.Session{
		UserID:   info.ID,
		ClientID: cl.ID,
		Scope:    clientScope(cl, info.Scope),
		AMR:      mergeAMR([]string{amrPassword}, info.AMR),
	}

	return a.startSession(ctx, sess, cl, true, jkt, parseACRRequest(in.ACRValues, in.Claims), in.ReturnTo, in.BaseURL, in.MountPath)
}

// Refresh performs the portal's silent re-authentication.
func (a *Auth) Refresh(ctx context.Context, in RefreshRequest) (LoginResult, error) {
	if in.Token == "" {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	claims, err := a.codec.DecodeSessionCookie(in.Token)
	if err != nil {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	if time.Now().Unix() >= claims.ExpiresAt {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	sess, err := a.sessions.Get(ctx, claims.SessionID)
	if err != nil || !sess.Active() {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	// A disabled or deleted account cannot refresh, whether or not the store lists its sessions.
	if _, err := a.users.GetUser(ctx, sess.UserID); err != nil {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	cl, err := a.clients.GetClient(ctx, sess.ClientID)
	if err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	if cl.ThirdParty() {
		return LoginResult{}, NewOAuthErrorFrom(ErrThirdPartyClient)
	}

	// A client that holds credentials proves itself before its session yields tokens.
	if holdsCredential(cl) && cl.ResponseMode == client.ResponseModeJSON {
		if in.Credentials.ClientID != cl.ID {
			return LoginResult{}, NewOAuthError(http.StatusUnauthorized, ErrCodeInvalidClient, "invalid client")
		}

		if _, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath); err != nil {
			return LoginResult{}, err
		}
	}

	// A bound session refreshes only with a proof by its key.
	jkt, err := a.verifyDPoP(ctx, cl, in.DPoP)
	if err != nil {
		return LoginResult{}, err
	}

	if sess.DPoPJKT != "" && jkt != sess.DPoPJKT {
		return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidDPoPProof, "DPoP proof key does not match the session")
	}

	jti, err := newJTI()
	if err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	expiresAt := time.Now().Add(a.config.SessionTTL)
	if expiresAt.After(sess.ExpiresAt) {
		expiresAt = sess.ExpiresAt
	}

	rotated, err := a.jti.Rotate(ctx, claims.TokenID, jti, sess.ID, time.Until(expiresAt))
	if err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	if !rotated {
		return LoginResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	// Only a client that requires DPoP has its unbound session bound by the first proof; for any
	// other the proof binds just the access token, so a proof-less refresh keeps working.
	if sess.DPoPJKT == "" && jkt != "" && cl.DPoPRequired() {
		sess.DPoPJKT = jkt

		if err := a.sessions.Update(ctx, sess); err != nil {
			return LoginResult{}, NewOAuthErrorFrom(err)
		}
	}

	_ = a.sessions.Touch(ctx, sess.ID, a.idleExpiresAt(time.Now()))

	cookie, err := a.codec.Encrypt(token.AccessClaims{
		Type:      token.TypeSessionCookie,
		SessionID: sess.ID,
		TokenID:   jti,
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	return a.buildLoginResult(ctx, sess, cl, cmp.Or(sess.DPoPJKT, jkt), in.ReturnTo, cookie, in.BaseURL, in.MountPath)
}

// Logout is the authoritative server-side logout.
func (a *Auth) Logout(ctx context.Context, in LogoutRequest) (LogoutResult, error) {
	clearCookie := &CookieDirective{
		Name:     a.config.CookieName,
		Path:     a.Cookie.Path(in.BasePath, in.MountPath),
		MaxAge:   -1,
		SameSite: a.Cookie.SameSite(),
	}

	if a.config.LogoutKeepsCookie || in.Token == "" {
		return LogoutResult{ClearCookie: clearCookie}, nil
	}

	claims, err := a.codec.DecodeAccess(in.Token)
	if err != nil {
		return LogoutResult{ClearCookie: clearCookie}, nil //nolint:nilerr
	}

	live, err := a.live(ctx, claims)
	if err != nil {
		return LogoutResult{}, NewOAuthErrorFrom(err)
	}

	if !live {
		return LogoutResult{ClearCookie: clearCookie}, nil
	}

	sess, err := a.sessions.Get(ctx, claims.SessionID)

	switch {
	case errors.Is(err, session.ErrNotFound), err == nil && !firstParty(claims, sess):
		// Missing session needs no revocation
		return LogoutResult{ClearCookie: clearCookie}, nil
	case err != nil:
		return LogoutResult{}, NewOAuthErrorFrom(err)
	}

	if err := a.Transaction.Run(ctx, func(ctx context.Context) error {
		if err := a.sessions.Revoke(ctx, sess.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
			return err
		}

		return a.jti.Revoke(ctx, claims.TokenID)
	}); err != nil {
		return LogoutResult{}, NewOAuthErrorFrom(err)
	}

	_ = deleteSynced(ctx, a.fedIDTokens, sess.ID)

	return LogoutResult{ClearCookie: clearCookie}, nil
}

// IntrospectToken validates a Bearer access token or session-cookie token
// and returns the resolved user and session.
func (a *Auth) IntrospectToken(ctx context.Context, tok string) (UserInfo, *session.Session, error) {
	info, sess, _, err := a.introspect(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, err
	}

	return info, sess, nil
}

// IntrospectFirstParty validates a token like IntrospectToken but additionally requires it to
// be the session's own credential and its client not to be a third party.
func (a *Auth) IntrospectFirstParty(ctx context.Context, tok string) (UserInfo, *session.Session, error) {
	info, sess, err := a.ownSession(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, err
	}

	if err := a.refuseThirdParty(ctx, sess.ClientID); err != nil {
		return UserInfo{}, nil, err
	}

	return info, sess, nil
}

// ownSession resolves the active session tok is the own credential of, whatever its client.
func (a *Auth) ownSession(ctx context.Context, tok string) (UserInfo, *session.Session, error) {
	info, sess, claims, err := a.introspect(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, err
	}

	if !firstParty(claims, sess) {
		return UserInfo{}, nil, NewOAuthErrorFrom(ErrFirstPartyRequired)
	}

	return info, sess, nil
}

func (a *Auth) introspect(ctx context.Context, tok string) (UserInfo, *session.Session, *token.AccessClaims, error) {
	if tok == "" {
		return UserInfo{}, nil, nil, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	claims, err := a.codec.DecodeAccess(tok)
	if err != nil {
		return UserInfo{}, nil, nil, NewOAuthErrorFrom(err)
	}

	return a.introspectClaims(ctx, claims)
}

// introspectClaims resolves the active session and user behind decoded access claims. The session
// is returned along with the error when only the user could not be loaded.
func (a *Auth) introspectClaims(ctx context.Context, claims *token.AccessClaims) (UserInfo, *session.Session, *token.AccessClaims, error) {
	sess, err := a.liveSession(ctx, claims)
	if err != nil {
		return UserInfo{}, nil, nil, err
	}

	info, err := a.users.GetUser(ctx, sess.UserID)
	if err != nil {
		return UserInfo{}, sess, nil, NewOAuthErrorFrom(err)
	}

	info.Scope = allowedScope(info.Scope, strings.FieldsSeq(sess.Scope))
	if claims.Scope != "" {
		info.Scope = claims.Scope
	}

	info.ACR = sess.AuthenticatedACR()
	info.AMR = sess.AuthenticatedMethods()
	info.ClientID = cmp.Or(claims.ClientID, sess.ClientID)
	info.Context = sess.Context

	return info, sess, claims, nil
}

// live reports whether claims still name a usable and not expired credential.
func (a *Auth) live(ctx context.Context, claims *token.AccessClaims) (bool, error) {
	if time.Now().Unix() >= claims.ExpiresAt {
		return false, nil
	}

	return a.jti.Validate(ctx, claims.TokenID, claims.SessionID)
}

// liveSession resolves the active session behind decoded access claims that are still live.
func (a *Auth) liveSession(ctx context.Context, claims *token.AccessClaims) (*session.Session, error) {
	live, err := a.live(ctx, claims)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	if !live {
		return nil, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	return a.activeSession(ctx, claims.SessionID)
}

// activeSession loads sessionID, refusing a session that is not active.
func (a *Auth) activeSession(ctx context.Context, sessionID string) (*session.Session, error) {
	sess, err := a.sessions.Get(ctx, sessionID)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	if !sess.Active() {
		return nil, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	return sess, nil
}

// firstParty reports whether claims are session's own credential.
func firstParty(claims *token.AccessClaims, sess *session.Session) bool {
	return claims.Type != token.TypeAccessToken || claims.ClientID == sess.ClientID
}

// UserInfoClaims resolves the OIDC UserInfo claims a token's granted scope permits.
func (a *Auth) UserInfoClaims(ctx context.Context, tok string) (UserInfo, error) {
	var (
		info   UserInfo
		sess   *session.Session
		claims token.AccessTokenClaims
		err    error
	)

	if tok == "" || strings.HasPrefix(tok, pasetoPrefix) {
		info, sess, err = a.IntrospectToken(ctx, tok)
	} else {
		info, sess, claims, err = a.jwtSession(ctx, tok)
	}

	if err != nil {
		return UserInfo{}, err
	}

	if !scopeContains(info.Scope, ScopeOpenID) {
		return UserInfo{}, NewOAuthError(http.StatusForbidden, ErrCodeInsufficientScope, "openid scope is required")
	}

	cl, err := a.clients.GetClient(ctx, info.ClientID)
	if err != nil {
		return UserInfo{}, NewOAuthErrorFrom(err)
	}

	if cl.ThirdParty() {
		// A token without a consent is from before the client became a third party.
		if claims.ConsentID == "" {
			return UserInfo{}, NewOAuthErrorFrom(ErrThirdPartyClient)
		}

		if !strings.HasPrefix(claims.ConsentID, oneTimeConsent) {
			grant, err := a.consents.Lookup(ctx, info.ID, cl.ID)
			if err != nil {
				return UserInfo{}, NewOAuthErrorFrom(err)
			}

			cl = withContextClaims(cl, grant.ContextClaims)
		}
	}

	info.Context = releasedContext(sess, cl)

	if !claimReleased(info.Scope, "name") {
		info.Name = ""
	}

	// A contact is released only under its OIDC scope.
	contacts := make(map[string][]Contact, 2)

	if c, ok := info.Contacts[ChannelEmail]; ok && claimReleased(info.Scope, "email") {
		contacts[ChannelEmail] = c
	}

	if c, ok := info.Contacts[ChannelPhone]; ok && claimReleased(info.Scope, "phone_number") {
		contacts[ChannelPhone] = c
	}

	info.Contacts = contacts

	return info, nil
}

// ListSessions returns userID's sessions, ordered by LastSeen descending.
func (a *Auth) ListSessions(ctx context.Context, userID string, filter *session.Filter, page *paginator.Paginator) ([]*session.Session, *paginator.Paginator, error) {
	lister, ok := a.sessions.(session.Lister)
	if !ok {
		return nil, nil, ErrNotSupported
	}

	return lister.List(ctx, userID, filter, page)
}

// RevokeSession revokes sessionID after verifying it belongs to userID, records session.revoked,
// and returns it, or nil when it was already revoked, expired or gone.
func (a *Auth) RevokeSession(ctx context.Context, userID, sessionID string) (*session.Session, error) {
	var sess *session.Session

	if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		var err error

		if sess, err = a.RevokeUserSession(ctx, userID, sessionID); err != nil || sess == nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeSessionRevoked, UserID: sess.UserID, ClientID: sess.ClientID, Detail: map[string]any{"session_id": sess.ID}}}, nil
	}); err != nil {
		return nil, err
	}

	_ = deleteSynced(ctx, a.fedIDTokens, sessionID)

	return sess, nil
}

// RevokeUserSession revokes sessionID after verifying it belongs to userID inside the caller's
// transaction unit and returns it, or nil when it was already revoked, expired or gone; the caller
// passes it to DropFederatedHints once the unit has succeeded.
func (a *Auth) RevokeUserSession(ctx context.Context, userID, sessionID string) (*session.Session, error) {
	sess, err := a.sessions.Get(ctx, sessionID)

	switch {
	case errors.Is(err, session.ErrNotFound):
		sess = nil
	case err != nil:
		return nil, NewOAuthErrorFrom(err)
	case sess.UserID != userID:
		return nil, NewOAuthErrorFrom(session.ErrNotFound)
	case !sess.Valid():
		sess = nil
	default:
		if err := a.sessions.Revoke(ctx, sessionID); errors.Is(err, session.ErrNotFound) {
			sess = nil
		} else if err != nil {
			return nil, NewOAuthErrorFrom(err)
		}
	}

	return sess, nil
}

// RevokeUserSessions revokes every valid session of userID but keepSessionID inside the caller's
// transaction unit and returns them; the caller passes them to DropFederatedHints once the unit
// has succeeded. ErrNotSupported when the session store cannot list.
func (a *Auth) RevokeUserSessions(ctx context.Context, userID, keepSessionID string) ([]*session.Session, error) {
	lister, ok := a.sessions.(session.Lister)
	if !ok {
		return nil, ErrNotSupported
	}

	sessions, _, err := lister.List(ctx, userID, nil, nil)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	revoked := make([]*session.Session, 0, len(sessions))

	for _, s := range sessions {
		if s.ID == keepSessionID || !s.Valid() {
			continue
		}

		if err := a.sessions.Revoke(ctx, s.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
			return nil, NewOAuthErrorFrom(err)
		}

		revoked = append(revoked, s)
	}

	return revoked, nil
}

// RevokeMFASessions revokes userID's valid sessions but keepSessionID whose MFA was satisfied by
// one of enrolled, matched by enrollment ID or, when the method reported none, by method, inside
// the caller's transaction unit and returns them; the caller passes them to DropFederatedHints
// once the unit has succeeded. ErrNotSupported when the session store cannot list.
func (a *Auth) RevokeMFASessions(ctx context.Context, userID, keepSessionID string, enrolled []*mfa.Enrollment) ([]*session.Session, error) {
	lister, ok := a.sessions.(session.Lister)
	if !ok {
		return nil, ErrNotSupported
	}

	sessions, _, err := lister.List(ctx, userID, nil, nil)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	var revoked []*session.Session

	for _, s := range sessions {
		if s.ID == keepSessionID || !s.Valid() || !slices.ContainsFunc(enrolled, func(e *mfa.Enrollment) bool {
			if slices.Contains(s.ReauthEnrollmentIDs, e.ID) {
				return true
			}

			if s.MFAEnrollmentID == "" {
				return s.MFAMethod != "" && e.Method == s.MFAMethod
			}

			return e.ID == s.MFAEnrollmentID
		}) {
			continue
		}

		if err := a.sessions.Revoke(ctx, s.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
			return nil, NewOAuthErrorFrom(err)
		}

		revoked = append(revoked, s)
	}

	return revoked, nil
}

// DropFederatedHints forgets the IdP id_tokens kept for the federated logout of revoked sessions.
func (a *Auth) DropFederatedHints(ctx context.Context, sessions []*session.Session) {
	for _, s := range sessions {
		_ = deleteSynced(ctx, a.fedIDTokens, s.ID)
	}
}

// abandonSession revokes sess, whose authentication did not hold up after it was stored.
func (a *Auth) abandonSession(ctx context.Context, sess *session.Session) error {
	if err := a.sessions.Revoke(ctx, sess.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
		return NewOAuthErrorFrom(err)
	}

	a.DropFederatedHints(ctx, []*session.Session{sess})

	return nil
}

// issueSessionCookie mints and registers a fresh session-cookie JTI for sess and returns the
// encrypted PASETO cookie value with its jti.
func (a *Auth) issueSessionCookie(ctx context.Context, sess *session.Session, issuedAt, expiresAt time.Time) (string, string, error) {
	jti, err := newJTI()
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	if err := a.jti.Issue(ctx, jti, sess.ID, time.Until(expiresAt)); err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	cookie, err := a.codec.Encrypt(token.AccessClaims{
		Type:      token.TypeSessionCookie,
		SessionID: sess.ID,
		TokenID:   jti,
		IssuedAt:  issuedAt.Unix(),
		ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	return cookie, jti, nil
}

// cookieDirective builds the session-cookie directive for value.
func (a *Auth) cookieDirective(value string, maxAge time.Duration, baseURL, mountPath string) *CookieDirective {
	return &CookieDirective{
		Name:     a.config.CookieName,
		Value:    value,
		Path:     a.Cookie.Path(baseURL, mountPath),
		MaxAge:   int(maxAge.Seconds()),
		SameSite: a.Cookie.SameSite(),
	}
}

// buildLoginResult assembles the session-cookie directive based on client mode and configuration,
// with the access token bound to the DPoP key thumbprint jkt when set.
func (a *Auth) buildLoginResult(ctx context.Context, sess *session.Session, cl *client.Client, jkt, returnTo, cookie string, baseURL, mountPath string) (LoginResult, error) {
	res := LoginResult{
		Status:    sess.Status,
		Cookie:    a.cookieDirective(cookie, a.config.SessionTTL, baseURL, mountPath),
		ACR:       sess.ACR,
		AMR:       sess.AMR,
		DPoPNonce: a.clientDPoPNonce(cl),
	}

	switch cl.ResponseMode {
	case client.ResponseModeJSON:
		// A session not bound yet gets its tokens from a refresh with a proof.
		if cl.DPoPRequired() && jkt == "" {
			break
		}

		at, _, err := a.issueAccessToken(ctx, sess, cl, sess.Scope, "", jkt, "", baseURL, mountPath)
		if err != nil {
			return LoginResult{}, err
		}

		res.AccessToken = at
		res.TokenType = tokenType(jkt)
		res.ExpiresIn = int(a.config.AccessTokenTTL.Seconds())

		if a.keys != nil && scopeContains(sess.Scope, ScopeOpenID) {
			idToken, err := a.issueIDToken(ctx, sess, cl, baseURL, mountPath, "")
			if err != nil {
				return LoginResult{}, NewOAuthErrorFrom(err)
			}

			res.IDToken = idToken
		}
	case client.ResponseModeRedirect:
		res.ReturnTo = safeLocalRedirect(returnTo)
	case client.ResponseModeCookie:
		// nothing else to do
	}

	return res, nil
}

// issueIDToken issues a signed ID Token for session using client configuration.
func (a *Auth) issueIDToken(ctx context.Context, sess *session.Session, cl *client.Client, baseURL, mountPath, nonce string) (string, error) {
	keys, err := a.keys.KeySet(ctx)
	if err != nil {
		return "", err
	}

	signer, ok := keys.SignerFor(cl.IDTokenSignedResponseAlg)
	if !ok {
		return "", fmt.Errorf("client %q: no signing key for id_token algorithm %q", cl.ID, cl.IDTokenSignedResponseAlg)
	}

	now := time.Now()

	return token.SignIDToken(signer, token.IDTokenClaims{
		Issuer:    a.Issuer.URL(baseURL, mountPath),
		Subject:   sess.UserID,
		Audience:  cl.ID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(a.config.AccessTokenTTL).Unix(),
		Nonce:     nonce,
		// The level and methods are those of the authentication auth_time names.
		AuthTime: sess.AuthenticatedAt().Unix(),
		ACR:      sess.AuthenticatedACR(),
		AMR:      sess.AuthenticatedMethods(),
		Extra:    releasedContext(sess, cl),
	})
}

// releasedContext returns the part of sessions context released to client: all of it to the session's
// own first-party client, otherwise only the keys cl.ContextClaims lists.
func releasedContext(sess *session.Session, cl *client.Client) map[string]any {
	if cl.ID == sess.ClientID && !cl.ThirdParty() {
		return sess.Context
	}

	out := make(map[string]any, len(cl.ContextClaims))

	for _, name := range cl.ContextClaims {
		if v, ok := sess.Context[name]; ok {
			out[name] = v
		}
	}

	return out
}

// safeLocalRedirect validates returnTo as a local absolute path, falling back to "/".
func safeLocalRedirect(returnTo string) string {
	u, err := url.Parse(returnTo)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(u.Path, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/\\") {
		return "/"
	}

	return (&url.URL{Path: u.Path, RawQuery: u.RawQuery}).String()
}

// newJTI generates a fresh random JTI value for a session cookie or access token.
func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

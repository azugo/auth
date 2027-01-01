package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/code"
	"azugo.io/auth/consent"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/core/http"
	"go.uber.org/zap"
)

// tokenTypeBearer is the RFC 6750 token_type value.
const tokenTypeBearer = "Bearer"

// Values of the OIDC prompt parameter.
const (
	promptNone          = "none"
	promptLogin         = "login"
	promptConsent       = "consent"
	promptSelectAccount = "select_account"
)

// promptLoginWindow is how long after a login the return to GET /authorize meets prompt=login.
const promptLoginWindow = time.Minute

// AuthorizeRequest carries an OIDC authorization request (GET /authorize, response_type=code).
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	ACRValues           string
	Claims              string
	CodeChallenge       string
	CodeChallengeMethod string
	// MaxAge is the raw max_age parameter: the most seconds since the user last authenticated.
	MaxAge string
	// Prompt is the space-delimited prompt parameter.
	Prompt string
	// Request and RequestURI are the request object parameters, refused as unsupported.
	Request    string
	RequestURI string
	// DPoPJKT is the dpop_jkt parameter binding the code to a DPoP key (RFC 9449 §10).
	DPoPJKT string
	// SessionToken is the presented session cookie establishing the user's identity.
	SessionToken string
}

// AuthorizeResult carries the redirect the caller should perform.
type AuthorizeResult struct {
	Redirect string
	// Local marks Redirect as a path of the app, without its base path.
	Local bool
}

// Authorize handles the authorization-code flow: it validates the request, establishes the
// user from the session cookie, mints a single-use code and returns the redirect.
//
// A third-party client the user has not consented to is sent to Configuration.ConsentURI first.
func (a *Auth) Authorize(ctx context.Context, in AuthorizeRequest) (AuthorizeResult, error) {
	return a.authorize(ctx, in, nil)
}

// authorize handles in, resumed with the user's approval unless nil.
func (a *Auth) authorize(ctx context.Context, in AuthorizeRequest, approval *consentApproval) (AuthorizeResult, error) {
	cl, err := a.clients.GetClient(ctx, in.ClientID)
	if err != nil {
		return AuthorizeResult{}, NewOAuthErrorFrom(err)
	}

	if in.RedirectURI == "" || !slices.Contains(cl.RedirectURIs, in.RedirectURI) {
		return AuthorizeResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "redirect_uri is not registered for the client")
	}

	// The redirect_uri is validated - protocol errors from here on redirect back to it.
	if in.Request != "" {
		return authorizeErrorRedirect(in, ErrCodeRequestNotSupported, "request objects are not supported"), nil
	}

	if in.RequestURI != "" {
		return authorizeErrorRedirect(in, ErrCodeRequestURINotSupported, "request objects are not supported"), nil
	}

	if in.ResponseType != "code" {
		return authorizeErrorRedirect(in, ErrCodeUnsupportedResponseType, "only response_type=code is supported"), nil
	}

	if !cl.GrantTypeAllowed(client.GrantTypeAuthorizationCode) {
		return authorizeErrorRedirect(in, ErrCodeUnauthorizedClient, "client is not allowed to use the authorization_code grant"), nil
	}

	if cl.RequirePKCE || !cl.Confidential() {
		if in.CodeChallenge == "" {
			return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "code_challenge is required"), nil
		}
	}

	if in.CodeChallenge != "" && in.CodeChallengeMethod != "S256" {
		return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "only code_challenge_method=S256 is supported"), nil
	}

	if in.CodeChallenge != "" && !validPKCEValue(in.CodeChallenge) {
		return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "code_challenge must be 43-128 unreserved characters"), nil
	}

	if in.DPoPJKT != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(in.DPoPJKT); err != nil || len(raw) != sha256.Size {
			return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "dpop_jkt must be a SHA-256 JWK thumbprint"), nil //nolint:nilerr
		}
	}

	var maxAge int64

	if in.MaxAge != "" {
		if maxAge, err = strconv.ParseInt(in.MaxAge, 10, 32); err != nil || maxAge < 0 {
			return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "max_age must be a non-negative integer"), nil //nolint:nilerr
		}
	}

	prompts := strings.Fields(in.Prompt)
	silent := slices.Contains(prompts, promptNone)

	if slices.ContainsFunc(prompts, func(p string) bool {
		return !slices.Contains([]string{promptNone, promptLogin, promptConsent, promptSelectAccount}, p)
	}) {
		return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "unsupported prompt value"), nil
	}

	if silent && len(prompts) > 1 {
		return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "prompt=none cannot be combined with other values"), nil
	}

	if silent && !cl.AllowNoPrompt {
		return authorizeErrorRedirect(in, ErrCodeInvalidRequest, "client is not allowed to use prompt=none"), nil
	}

	// A registry that cannot list its clients, or changed since the start, is caught here.
	if err := a.checkThirdParty(cl); err != nil {
		a.Log(ctx).Error("client is misconfigured", zap.Error(err))

		return authorizeErrorRedirect(in, ErrCodeServerError, "the request could not be processed"), nil
	}

	info, sess, claims, err := a.introspect(ctx, in.SessionToken)

	// A session that could not be looked up is not a signed-out user, but one whose user could not
	// be loaded may still sign in as another.
	if oe, ok := errors.AsType[*OAuthError](err); err != nil && (!ok || oe.StatusCode() != http.StatusUnauthorized) {
		if silent || sess == nil {
			return a.authorizeFailure(ctx, in, silent, err)
		}

		a.Log(ctx).Error("failed to load the user of a session", zap.String("user.id", sess.UserID), zap.Error(err))
	}

	authenticated := err == nil && claims.Type == token.TypeSessionCookie

	// A session a client created before it became a third party is not proof of the user being there.
	if authenticated {
		own, err := a.clients.GetClient(ctx, sess.ClientID)
		if err != nil && !errors.Is(err, client.ErrNotFound) {
			return a.authorizeFailure(ctx, in, silent, err)
		}

		authenticated = err == nil && !own.ThirdParty()
	}

	// An authentication older than max_age needs a fresh login, with ClockSkew covering the login itself.
	if authenticated && in.MaxAge != "" && time.Since(sess.AuthenticatedAt()) > time.Duration(maxAge)*time.Second+a.config.ClockSkew {
		authenticated = false
	}

	// A forced login is met by one just completed, steps included; picking an account takes a login too.
	if authenticated && (slices.Contains(prompts, promptLogin) || slices.Contains(prompts, promptSelectAccount)) && time.Since(sess.AuthenticatedAt()) > promptLoginWindow && time.Since(sess.LoggedInAt) > promptLoginWindow {
		authenticated = false
	}

	if !authenticated {
		if silent {
			return authorizeErrorRedirect(in, ErrCodeLoginRequired, "the user must sign in"), nil
		}

		return AuthorizeResult{}, NewOAuthErrorFrom(ErrLoginRequired)
	}

	// The session must meet this client's own policies
	if !cl.AuthMethodAllowed(primaryMethod(sess)) {
		return authorizeErrorRedirect(in, ErrCodeUnmetAuthenticationRequirements, "session was not established with an authentication method the client allows"), nil
	}

	if (cl.MFAPolicy == client.MFAPolicyRequired || cl.MFAPolicy == client.MFAPolicyOptional) && !sess.AuthenticatedMFA() {
		_, available, err := a.mfaMethodSets(ctx, sess.UserID, cl, nil)
		if err != nil {
			return a.authorizeFailure(ctx, in, silent, err)
		}

		if cl.MFAPolicy == client.MFAPolicyRequired || len(available) > 0 {
			return authorizeErrorRedirect(in, ErrCodeUnmetAuthenticationRequirements, "session did not pass the second factor the client requires"), nil
		}
	}

	// The session is already established, so a level is reachable only if it is satisfied.
	acr := parseACRRequest(in.ACRValues, in.Claims)
	if _, err := a.resolveTargetACR(cl, acr, func(lvl *contract.ACRLevelConfig) bool { return a.ACRSatisfies(sess.AuthenticatedACR(), lvl.Value) }); err != nil {
		return authorizeErrorRedirect(in, ErrCodeUnmetAuthenticationRequirements, "session does not meet the requested authentication context"), nil //nolint:nilerr
	}

	scope, ok := grantedScope(in.Scope, clientScope(cl, sess.Scope))
	if !ok {
		return authorizeErrorRedirect(in, ErrCodeInvalidScope, "requested scope exceeds the granted scope"), nil
	}

	// An empty approval is not a request for everything.
	if approval != nil {
		scope = in.Scope
	}

	var consentID string

	if cl.ThirdParty() {
		switch {
		case approval != nil && !(&consent.Grant{ContextClaims: approval.ContextClaims}).Covers(nil, consentClaims(cl)):
			// The client was allowed more while the user was deciding.
			return a.beginConsent(ctx, in, cl, info.ID, sess.ID, approval.Requested)
		case approval != nil:
			consentID, err = a.recordConsent(ctx, info.ID, cl.ID, scope, approval)
			if errors.Is(err, consent.ErrConflict) {
				// Revoked or answered elsewhere meanwhile.
				return a.beginConsent(ctx, in, cl, info.ID, sess.ID, approval.Requested)
			}

			if err != nil {
				return AuthorizeResult{}, NewOAuthErrorFrom(err)
			}
		default:
			grant, err := a.consents.Lookup(ctx, info.ID, cl.ID)
			if err != nil && !errors.Is(err, consent.ErrNotFound) {
				return a.authorizeFailure(ctx, in, silent, err)
			}

			if err != nil || grant.ID == "" || !grant.Covers(strings.Fields(scope), consentClaims(cl)) || slices.Contains(prompts, promptConsent) {
				if silent {
					return authorizeErrorRedirect(in, ErrCodeConsentRequired, "the user has not consented to the client"), nil
				}

				return a.beginConsent(ctx, in, cl, info.ID, sess.ID, scope)
			}

			consentID = grant.ID
		}
	}

	val, err := newJTI()
	if err != nil {
		return a.authorizeFailure(ctx, in, silent, err)
	}

	rec := &code.AuthorizationCode{
		Code:                val,
		ClientID:            cl.ID,
		UserID:              info.ID,
		SessionID:           sess.ID,
		RedirectURI:         in.RedirectURI,
		Scope:               scope,
		Nonce:               in.Nonce,
		ACRValues:           acr.Values,
		ACREssential:        acr.Essential,
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: in.CodeChallengeMethod,
		DPoPJKT:             in.DPoPJKT,
		ConsentID:           consentID,
		ContextClaims:       consentClaims(cl),
		ExpiresAt:           time.Now().Add(a.config.CodeTTL),
	}

	if err := a.codes.Save(ctx, rec); err != nil {
		return a.authorizeFailure(ctx, in, silent, err)
	}

	return AuthorizeResult{
		Redirect: appendQuery(in.RedirectURI, url.Values{
			"code":  {val},
			"state": {in.State},
		}),
	}, nil
}

// authorizeFailure answers a failed backend: a silent request has no page to show it on, so its
// client is told instead.
func (a *Auth) authorizeFailure(ctx context.Context, in AuthorizeRequest, silent bool, err error) (AuthorizeResult, error) {
	if !silent {
		return AuthorizeResult{}, NewOAuthErrorFrom(err)
	}

	a.Log(ctx).Error("silent authorization failed", zap.Error(err))

	return authorizeErrorRedirect(in, ErrCodeServerError, "the request could not be processed"), nil
}

// TokenResult is the RFC 6749 §5.1 access token response for the authorization_code and
// client_credentials grants.
type TokenResult struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	Scope       string `json:"scope,omitempty"`
	// DPoPNonce is the server nonce for the client's next DPoP proof, sent as the DPoP-Nonce header.
	DPoPNonce string `json:"-"`
}

// AuthorizationCodeGrantRequest carries an authorization_code redemption.
type AuthorizationCodeGrantRequest struct {
	Credentials  ClientCredentials
	Code         string
	RedirectURI  string
	CodeVerifier string
	// DPoP is the proof binding the issued access token to the client's key.
	DPoP      *DPoPProof
	BaseURL   string
	MountPath string
	IP        string
}

// AuthorizationCodeGrant redeems a single-use authorization code for tokens. A replayed code
// revokes the token it issued.
func (a *Auth) AuthorizationCodeGrant(ctx context.Context, in AuthorizationCodeGrantRequest) (TokenResult, error) {
	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return TokenResult{}, err
	}

	if !cl.GrantTypeAllowed(client.GrantTypeAuthorizationCode) {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use the authorization_code grant")
	}

	// Checked before the code is consumed, so a client asked for a nonce can retry with it.
	jkt, err := a.verifyDPoP(ctx, cl, in.DPoP)
	if err != nil {
		return TokenResult{}, err
	}

	rec, err := a.codes.Consume(ctx, in.Code)

	switch {
	case errors.Is(err, code.ErrReplayed) && rec != nil:
		// RFC 6749 §4.1.2: revoke the tokens issued from the replayed code
		if rec.ClientID == cl.ID && rec.IssuedTokenID != "" {
			if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
				var err error
				if cl.AccessTokenType == client.AccessTokenTypeJWT {
					err = a.denied.Deny(ctx, rec.IssuedTokenID, time.Until(rec.IssuedTokenExpiresAt))
				} else {
					err = a.jti.Revoke(ctx, rec.IssuedTokenID)
				}

				if err != nil {
					return nil, err
				}

				return []event.Event{{Type: event.TypeTokenRevoked, UserID: rec.UserID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"reason": "authorization code replayed"}}}, nil
			}); err != nil {
				return TokenResult{}, NewOAuthErrorFrom(err)
			}
		}

		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid authorization code")
	case err != nil:
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid authorization code")
	}

	if rec.ClientID != cl.ID {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid authorization code")
	}

	if cl.ThirdParty() {
		if err := a.checkConsent(ctx, cl, rec.UserID, rec.Scope, rec.ConsentID); err != nil {
			return TokenResult{}, err
		}

		cl = withContextClaims(cl, rec.ContextClaims)
	}

	if in.RedirectURI != rec.RedirectURI {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "redirect_uri does not match the authorization request")
	}

	if rec.DPoPJKT != "" && jkt != rec.DPoPJKT {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "DPoP proof key does not match dpop_jkt")
	}

	if rec.CodeChallenge != "" {
		if in.CodeVerifier == "" {
			return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "code_verifier is required")
		}

		if !validPKCEValue(in.CodeVerifier) {
			return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "code_verifier must be 43-128 unreserved characters")
		}

		// PKCE: BASE64URL(SHA256(code_verifier)) must match the bound challenge
		if subtle.ConstantTimeCompare([]byte(s256(in.CodeVerifier)), []byte(rec.CodeChallenge)) != 1 {
			return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "code_verifier does not match the challenge")
		}
	}

	sess, err := a.sessions.Get(ctx, rec.SessionID)
	if err != nil || !sess.Active() {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "session is no longer active")
	}

	if !a.ACRSatisfies(sess.AuthenticatedACR(), cl.MinACR) || (rec.ACREssential && !slices.ContainsFunc(rec.ACRValues, func(v string) bool { return a.ACRSatisfies(sess.AuthenticatedACR(), v) })) {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "session does not meet the required authentication context")
	}

	at, atID, err := a.issueAccessToken(ctx, sess, cl, rec.Scope, client.GrantTypeAuthorizationCode, jkt, rec.ConsentID, in.BaseURL, in.MountPath)
	if err != nil {
		return TokenResult{}, err
	}

	if err := a.codes.BindIssuedToken(ctx, in.Code, atID, time.Now().Add(a.config.AccessTokenTTL)); err != nil {
		return TokenResult{}, NewOAuthErrorFrom(err)
	}

	res := TokenResult{
		AccessToken: at,
		TokenType:   tokenType(jkt),
		ExpiresIn:   int(a.config.AccessTokenTTL.Seconds()),
		Scope:       rec.Scope,
		DPoPNonce:   a.clientDPoPNonce(cl),
	}

	if a.keys != nil && scopeContains(rec.Scope, ScopeOpenID) {
		idToken, err := a.issueIDToken(ctx, sess, cl, in.BaseURL, in.MountPath, rec.Nonce)
		if err != nil {
			return TokenResult{}, NewOAuthErrorFrom(err)
		}

		res.IDToken = idToken
	}

	a.Emit(ctx, event.Event{Type: event.TypeTokenIssued, UserID: sess.UserID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"grant_type": client.GrantTypeAuthorizationCode}})

	return res, nil
}

// ClientCredentialsGrantRequest carries a client_credentials request.
type ClientCredentialsGrantRequest struct {
	Credentials ClientCredentials
	Scope       string
	// DPoP is the proof binding the issued access token to the client's key.
	DPoP      *DPoPProof
	BaseURL   string
	MountPath string
	IP        string
}

// ClientCredentialsGrant issues a JWT access token to a confidential client without a user or
// session.
func (a *Auth) ClientCredentialsGrant(ctx context.Context, in ClientCredentialsGrantRequest) (TokenResult, error) {
	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return TokenResult{}, err
	}

	if !cl.GrantTypeAllowed(client.GrantTypeClientCredentials) {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use the client_credentials grant")
	}

	if !cl.Confidential() {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client_credentials requires a confidential client")
	}

	if cl.AccessTokenType != client.AccessTokenTypeJWT {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "client_credentials requires jwt access tokens")
	}

	if a.keys == nil {
		return TokenResult{}, NewOAuthError(http.StatusInternalServerError, ErrCodeServerError, "no key provider configured")
	}

	scope, ok := grantedScope(in.Scope, strings.Join(cl.Scopes, " "))
	if !ok {
		return TokenResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidScope, "requested scope exceeds the registered scope")
	}

	jkt, err := a.verifyDPoP(ctx, cl, in.DPoP)
	if err != nil {
		return TokenResult{}, err
	}

	at, _, err := a.signAccessToken(ctx, cl,
		token.AccessTokenClaims{
			Subject:   cl.ID,
			Scope:     scope,
			GrantType: client.GrantTypeClientCredentials,
			JKT:       jkt,
		},
		in.BaseURL, in.MountPath)
	if err != nil {
		return TokenResult{}, err
	}

	a.Emit(ctx, event.Event{Type: event.TypeTokenIssued, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"grant_type": client.GrantTypeClientCredentials}})

	return TokenResult{
		AccessToken: at,
		TokenType:   tokenType(jkt),
		ExpiresIn:   int(a.config.AccessTokenTTL.Seconds()),
		Scope:       scope,
		DPoPNonce:   a.clientDPoPNonce(cl),
	}, nil
}

// issueAccessToken mints the access token for session, bound to the DPoP key jkt when set,
// returning the token and its JTI.
func (a *Auth) issueAccessToken(ctx context.Context, sess *session.Session, cl *client.Client, scope, grantType, jkt, consentID, baseURL, mountPath string) (string, string, error) {
	if cl.AccessTokenType == client.AccessTokenTypeJWT {
		if a.keys == nil {
			return "", "", NewOAuthError(http.StatusInternalServerError, ErrCodeServerError, "no key provider configured")
		}

		return a.signAccessToken(ctx, cl,
			token.AccessTokenClaims{
				Subject:   sess.UserID,
				Scope:     scope,
				ACR:       sess.AuthenticatedACR(),
				AMR:       sess.AuthenticatedMethods(),
				GrantType: grantType,
				JKT:       jkt,
				SessionID: sess.ID,
				ConsentID: consentID,
			},
			baseURL, mountPath)
	}

	now := time.Now()

	atJTI, err := newJTI()
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	if err := a.jti.Issue(ctx, atJTI, sess.ID, a.config.AccessTokenTTL); err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	at, err := a.codec.Encrypt(token.AccessClaims{
		Type:         token.TypeAccessToken,
		SessionID:    sess.ID,
		TokenID:      atJTI,
		ClientID:     cl.ID,
		Scope:        scope,
		IssuedAt:     now.Unix(),
		ExpiresAt:    now.Add(a.config.AccessTokenTTL).Unix(),
		Confirmation: confirmation(jkt),
	})
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	return at, atJTI, nil
}

// signAccessToken mints a signed JWT access token with the primary signing key.
func (a *Auth) signAccessToken(ctx context.Context, cl *client.Client, claims token.AccessTokenClaims, baseURL, mountPath string) (string, string, error) {
	keys, err := a.keys.KeySet(ctx)
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	jtiVal, err := newJTI()
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	now := time.Now()

	claims.Issuer = a.Issuer.URL(baseURL, mountPath)
	claims.ClientID = cl.ID
	claims.TokenID = jtiVal
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(a.config.AccessTokenTTL).Unix()

	at, err := token.SignAccessToken(keys.Primary, claims)
	if err != nil {
		return "", "", NewOAuthErrorFrom(err)
	}

	return at, jtiVal, nil
}

// authorizeErrorRedirect builds the RFC 6749 §4.1.2.1 error redirect for a validated
// redirect_uri.
func authorizeErrorRedirect(in AuthorizeRequest, errCode ErrorCode, description string) AuthorizeResult {
	return AuthorizeResult{
		Redirect: appendQuery(in.RedirectURI, url.Values{
			"error":             {string(errCode)},
			"error_description": {description},
			"state":             {in.State},
		}),
	}
}

// appendQuery appends params to uri, dropping empty values.
func appendQuery(uri string, params url.Values) string {
	for k, vs := range params {
		if len(vs) == 0 || vs[0] == "" {
			delete(params, k)
		}
	}

	sep := "?"
	if strings.Contains(uri, "?") {
		sep = "&"
	}

	return uri + sep + params.Encode()
}

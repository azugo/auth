package auth

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/mfa"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/core/cache"
	"azugo.io/core/http"
)

// Sensitive account actions the library asks a StepUpPolicy about.
// ActionEnrollMFA, ActionRevokeMFA, ActionEnrollAuthenticator, the contact actions, ActionCreateAPIKey and ActionRotateAPIKey default to a second
// factor within the last 5 minutes when the account had a factor before the session; otherwise,
// except for ActionRevokeMFA, to any authentication within the last 5 minutes.
const (
	ActionAddContact          = "contact.add"
	ActionRemoveContact       = "contact.remove"
	ActionPrimaryContact      = "contact.primary"
	ActionChangePassword      = "password.change"
	ActionEnrollMFA           = "mfa.enroll"
	ActionRevokeMFA           = "mfa.revoke"
	ActionUnlinkIdentity      = "identity.unlink"
	ActionRevokeSession       = "session.revoke"
	ActionUpdateProfile       = "profile.update"
	ActionSwitchSession       = "session.switch"
	ActionCreateAPIKey        = "apikey.create"
	ActionRevokeAPIKey        = "apikey.revoke"
	ActionRotateAPIKey        = "apikey.rotate"
	ActionEnrollAuthenticator = "authn.enroll"
	ActionRevokeAuthenticator = "authn.revoke"
)

// reauthPassword is the re-authentication method name of the password.
const reauthPassword = "password"

// StepUpRequirement is the authentication a sensitive action requires.
type StepUpRequirement struct {
	// MaxAge is how long ago the session may last have authenticated; 0 = no limit.
	MaxAge time.Duration
	// ACR is the minimum authentication context class; "" = any.
	ACR string
	// Methods are the amr values the last authentication must have used, e.g. ["otp"]; empty =
	// any.
	Methods []string
	// MFA requires the last authentication to have passed a second factor.
	MFA bool
}

// NoStepUp lets any active session perform an action, overriding a library default.
var NoStepUp = StepUpRequirement{}

// StepUpPolicy decides the authentication a session needs for a sensitive account action.
type StepUpPolicy interface {
	// Required returns the authentication sess must have for action; ok false leaves the library
	// default for action, if any, and NoStepUp with ok true requires nothing.
	Required(ctx context.Context, sess *session.Session, action string) (req StepUpRequirement, ok bool)
}

// StepUpPolicyFunc adapts a plain function to the StepUpPolicy interface.
type StepUpPolicyFunc func(ctx context.Context, sess *session.Session, action string) (StepUpRequirement, bool)

// Required implements StepUpPolicy.
func (f StepUpPolicyFunc) Required(ctx context.Context, sess *session.Session, action string) (StepUpRequirement, bool) {
	return f(ctx, sess, action)
}

// StepUp requires the authentication policy decides before sensitive account actions.
func StepUp(policy StepUpPolicy) Option {
	return func(a *Auth) { a.stepUp = policy }
}

// ReauthRequest starts re-authenticating the active session behind Token.
type ReauthRequest struct {
	Token string
	// Action is the sensitive action to re-authenticate for; it selects the acceptable methods.
	Action string
	// Method is the method to use; empty = the first acceptable one.
	Method string
	IP     string
}

// ReauthResult describes a re-authentication in progress, like a pending MFA prompt.
type ReauthResult struct {
	Available   []string
	Selected    string
	Interaction string
	Data        map[string]any
	// Password asks for the password together with the selected factor's proof.
	Password bool
}

// ReauthVerifyRequest carries the proof for the re-authentication in progress.
type ReauthVerifyRequest struct {
	Token string
	// Password is the proof of the password method.
	Password string
	// Response is the proof of an MFA method, e.g. {"code":"123456"}, or of an enrolled
	// passwordless credential; nil polls an asynchronous MFA method.
	Response map[string]any
	IP       string
}

// reauthState is the re-authentication in progress of a session, cached under its ID.
type reauthState struct {
	Action        string
	Method        string
	ChallengeID   string
	ChallengeData map[string]any
	// WithPassword requires the password together with the factor.
	WithPassword   bool
	PasswordProven bool
	// Passwordless marks Method as an authenticator; FlowID and State belong to its challenge.
	Passwordless bool
	FlowID       string
	State        map[string]any
}

// StepUpPolicy returns the configured step-up policy, or nil when none is set.
func (a *Auth) StepUpPolicy() StepUpPolicy {
	return a.stepUp
}

// StepUpEnabled reports whether any action may require step-up: a policy is configured, or MFA,
// contact management or API keys are enabled and their library defaults apply.
func (a *Auth) StepUpEnabled() bool {
	_, contacts := a.users.(ContactManager)

	return a.stepUp != nil || a.mfaStore != nil || len(a.contacts) > 0 || contacts || a.apiKeys != nil || a.authnStore != nil
}

// defaultStepUpActions are the actions the library guards when the policy leaves them.
var defaultStepUpActions = []string{ActionEnrollMFA, ActionRevokeMFA, ActionAddContact, ActionRemoveContact, ActionPrimaryContact, ActionCreateAPIKey, ActionRotateAPIKey, ActionEnrollAuthenticator}

// stepUpNeeded resolves what action needs from sess, the app's policy else the library default
// judged on the account's enrollments, and reports whether sessions latest authentication falls
// short of it.
func (a *Auth) stepUpNeeded(ctx context.Context, sess *session.Session, action string, enrollments []*mfa.Enrollment) (StepUpRequirement, bool) {
	var (
		req StepUpRequirement
		ok  bool
	)

	if a.stepUp != nil {
		req, ok = a.stepUp.Required(ctx, sess, action)
	}

	if !ok && slices.Contains(defaultStepUpActions, action) {
		switch {
		// Changing the factors or contacts of an account that had a factor before this session
		// needs a fresh second factor.
		case slices.ContainsFunc(enrollments, func(e *mfa.Enrollment) bool { return e.CreatedAt.Before(sess.CreatedAt) }):
			req = StepUpRequirement{MFA: true, MaxAge: 5 * time.Minute}
			ok = true
		// Only factors enrolled through this session are left to revoke.
		case action != ActionRevokeMFA:
			req = StepUpRequirement{MaxAge: 5 * time.Minute}
			ok = true
		}
	}

	if !ok {
		return req, false
	}

	met := (req.MaxAge <= 0 || time.Since(sess.AuthenticatedAt()) <= req.MaxAge) &&
		(len(req.Methods) == 0 || intersects(sess.AuthenticatedMethods(), req.Methods)) &&
		(!req.MFA || sess.AuthenticatedMFA()) &&
		a.ACRSatisfies(sess.AuthenticatedACR(), req.ACR)

	return req, !met
}

// RequireStepUp resolves the active first-party session behind token and checks it against the
// step-up policy for action. A session of a third-party client may only revoke sessions and API keys.
func (a *Auth) RequireStepUp(ctx context.Context, tok, action string) (UserInfo, error) {
	var (
		info UserInfo
		sess *session.Session
		err  error
	)

	if tok == "" || strings.HasPrefix(tok, pasetoPrefix) {
		info, sess, err = a.ownSession(ctx, tok)
	} else {
		info, sess, _, err = a.jwtSession(ctx, tok)
	}

	if err != nil {
		return UserInfo{}, err
	}

	if info.ClientID != sess.ClientID {
		return UserInfo{}, NewOAuthErrorFrom(ErrFirstPartyRequired)
	}

	if action != ActionRevokeSession && action != ActionRevokeAPIKey {
		if err := a.refuseThirdParty(ctx, sess.ClientID); err != nil {
			return UserInfo{}, err
		}
	}

	if err := a.checkStepUp(ctx, sess, action); err != nil {
		return UserInfo{}, err
	}

	return info, nil
}

// jwtSession resolves the user and active session a JWT access token of any client was issued from.
func (a *Auth) jwtSession(ctx context.Context, tok string) (UserInfo, *session.Session, token.AccessTokenClaims, error) {
	claims, err := a.verifyJWTAccessToken(ctx, tok)
	if err != nil {
		return UserInfo{}, nil, token.AccessTokenClaims{}, err
	}

	if claims.SessionID == "" {
		return UserInfo{}, nil, token.AccessTokenClaims{}, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	sess, err := a.activeSession(ctx, claims.SessionID)
	if err != nil {
		return UserInfo{}, nil, token.AccessTokenClaims{}, err
	}

	info, err := a.users.GetUser(ctx, sess.UserID)
	if err != nil {
		return UserInfo{}, nil, token.AccessTokenClaims{}, NewOAuthErrorFrom(err)
	}

	info.Scope = claims.Scope
	info.ACR = sess.AuthenticatedACR()
	info.AMR = sess.AuthenticatedMethods()
	info.ClientID = claims.ClientID
	info.Context = sess.Context

	return info, sess, claims, nil
}

// RequireCredentialStepUp checks the session behind any credential - a session cookie, or an
// opaque or JWT access token of any client - against the step-up policy for action; a
// client_credentials token has no user sign-in to step up and passes.
func (a *Auth) RequireCredentialStepUp(ctx context.Context, tok, action string) error {
	var sess *session.Session

	if tok == "" || strings.HasPrefix(tok, pasetoPrefix) {
		_, s, _, err := a.introspect(ctx, tok)
		if err != nil {
			return err
		}

		sess = s
	} else {
		claims, err := a.verifyJWTAccessToken(ctx, tok)
		if err != nil {
			return err
		}

		if claims.SessionID == "" {
			return nil
		}

		if sess, err = a.activeSession(ctx, claims.SessionID); err != nil {
			return err
		}
	}

	return a.checkStepUp(ctx, sess, action)
}

// checkStepUp refuses action unless sess meets what the policy requires for it.
func (a *Auth) checkStepUp(ctx context.Context, sess *session.Session, action string) error {
	var enrollments []*mfa.Enrollment

	if a.mfaStore != nil && slices.Contains(defaultStepUpActions, action) {
		var err error

		if enrollments, err = a.configuredEnrollments(ctx, sess.UserID); err != nil {
			return NewOAuthErrorFrom(err)
		}
	}

	req, needed := a.stepUpNeeded(ctx, sess, action, enrollments)
	if !needed {
		return nil
	}

	return &OAuthError{
		Code:        ErrCodeInsufficientUserAuthentication,
		Description: "re-authentication required",
		status:      http.StatusUnauthorized,
		acrValues:   req.ACR,
		maxAge:      int(req.MaxAge.Seconds()),
	}
}

// authACR returns the level an authentication proving primary (empty when it proved none), with
// amr and mfaMethod, reaches on its own.
func (a *Auth) authACR(primary string, amr []string, mfaMethod string) string {
	if best := a.highestLevel(primary, amr, mfaMethod); best != nil {
		return best.Value
	}

	return ""
}

// reauthOptions are the methods that can re-authenticate a session.
type reauthOptions struct {
	available []string
	// withPassword are the factors that reach the required level only together with the password.
	withPassword []string
	// passwordless are the authenticators among available.
	passwordless []string
}

// reauthMethods returns the methods that can re-authenticate sc for req: the password, and the MFA
// factors among enrollments and passwordless credentials enrolled before the session was created.
func (a *Auth) reauthMethods(ctx context.Context, sc *stepContext, req StepUpRequirement, enrollments []*mfa.Enrollment) (reauthOptions, error) {
	var (
		out       reauthOptions
		permitted []string
	)

	_, passwords := a.users.(PasswordAuthenticator)

	// The password is offered alone only when it reaches the required level on its own.
	if passwords && !req.MFA && (len(req.Methods) == 0 || slices.Contains(req.Methods, amrPassword)) && a.ACRSatisfies(a.authACR(client.AuthMethodPassword, []string{amrPassword}, ""), req.ACR) {
		out.available = append(out.available, reauthPassword)
	}

	if a.mfaStore != nil {
		names, err := a.mfaMethods.Names(ctx)
		if err != nil {
			return reauthOptions{}, err
		}

		permitted = filterMethods(names, sc.client, a.acrLevel(req.ACR))
	}

	for _, e := range enrollments {
		name := e.Method

		// A factor enrolled through this session proves nothing about who holds it, and a method
		// configured under the password's name could not be told apart from it.
		if !e.CreatedAt.Before(sc.sess.CreatedAt) || name == reauthPassword || slices.Contains(out.available, name) || !slices.Contains(permitted, name) {
			continue
		}

		m, err := a.mfaMethods.Get(ctx, name)
		if err != nil {
			return reauthOptions{}, err
		}

		amr := mfa.MethodAMR(m)
		if len(req.Methods) > 0 && !intersects(amr, req.Methods) {
			continue
		}

		mfaMethod := name
		if mfa.MethodBackup(m) {
			mfaMethod = ""
		}

		switch {
		case a.ACRSatisfies(a.authACR("", amr, mfaMethod), req.ACR):
			out.available = append(out.available, name)
		case passwords && a.ACRSatisfies(a.authACR(client.AuthMethodPassword, mergeAMR([]string{amrPassword}, amr), mfaMethod), req.ACR):
			out.available = append(out.available, name)
			out.withPassword = append(out.withPassword, name)
		}
	}

	if a.authnStore == nil {
		return out, nil
	}

	credentials, err := a.authnStore.List(ctx, sc.sess.UserID)
	if err != nil {
		return reauthOptions{}, err
	}

	for _, c := range credentials {
		name := c.Method

		// Like a factor, a credential enrolled through this session proves nothing.
		if !c.CreatedAt.Before(sc.sess.CreatedAt) || name == reauthPassword || slices.Contains(out.available, name) || !sc.client.AuthMethodAllowed(name) {
			continue
		}

		// Credentials outlive the configuration entry of their method.
		authenticator, _, err := a.authenticators.Get(ctx, name)
		if err != nil {
			continue
		}

		// A followed link can only finish a sign-in.
		if authn.MethodInteraction(authenticator) == authn.InteractionLink {
			continue
		}

		amr := authn.MethodAMR(name, authenticator)
		acr := a.authACR(name, amr, "")

		if len(req.Methods) > 0 && !intersects(amr, req.Methods) || req.MFA && !a.amrSatisfiesMFA(acr, amr) || !a.ACRSatisfies(acr, req.ACR) {
			continue
		}

		out.available = append(out.available, name)
		out.passwordless = append(out.passwordless, name)
	}

	return out, nil
}

// BeginReauth starts re-authenticating an active session for action, opening the challenge of
// the selected MFA method or passwordless authenticator.
func (a *Auth) BeginReauth(ctx context.Context, in ReauthRequest) (ReauthResult, error) {
	if !a.StepUpEnabled() {
		return ReauthResult{}, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "re-authentication is not enabled")
	}

	sc, err := a.stepSession(ctx, in.Token, session.StatusActive)
	if err != nil {
		return ReauthResult{}, err
	}

	// The requirement and the methods judge one listing of the account's enrollments.
	var enrollments []*mfa.Enrollment

	if a.mfaStore != nil {
		if enrollments, err = a.configuredEnrollments(ctx, sc.sess.UserID); err != nil {
			return ReauthResult{}, NewOAuthErrorFrom(err)
		}
	}

	// A needless re-authentication would only replace a stronger one.
	req, needed := a.stepUpNeeded(ctx, sc.sess, in.Action, enrollments)
	if !needed {
		return ReauthResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "re-authentication is not needed")
	}

	options, err := a.reauthMethods(ctx, sc, req, enrollments)
	if err != nil {
		return ReauthResult{}, NewOAuthErrorFrom(err)
	}

	if len(options.available) == 0 {
		return ReauthResult{}, NewOAuthErrorFrom(ErrUnmetAuthenticationRequirements)
	}

	// The method and action outlive the request in the cached state.
	method := cmp.Or(strings.Clone(in.Method), options.available[0])
	if !slices.Contains(options.available, method) {
		return ReauthResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "re-authentication method is not available")
	}

	st := reauthState{
		Action:       strings.Clone(in.Action),
		Method:       method,
		WithPassword: slices.Contains(options.withPassword, method),
		Passwordless: slices.Contains(options.passwordless, method),
	}
	res := ReauthResult{Available: options.available, Selected: method, Interaction: reauthPassword, Password: st.WithPassword}

	expiresAt := time.Now().Add(a.config.AccessTokenTTL)
	if expiresAt.After(sc.sess.ExpiresAt) {
		expiresAt = sc.sess.ExpiresAt
	}

	// The messages a re-authentication sends are capped per user and method.
	sendKey := "authn:reauth:" + method + ":" + sc.sess.UserID

	var delivery authn.Delivery

	switch {
	case method == reauthPassword:
	case st.Passwordless:
		authenticator, _, err := a.authenticators.Get(ctx, method)
		if err != nil {
			return ReauthResult{}, NewOAuthErrorFrom(err)
		}

		if st.FlowID, err = newJTI(); err != nil {
			return ReauthResult{}, NewOAuthErrorFrom(err)
		}

		ch, err := authenticator.Begin(ctx, &authn.Flow{ID: st.FlowID, Method: method, UserID: sc.sess.UserID, EnrolledBefore: sc.sess.CreatedAt})
		if err != nil {
			return ReauthResult{}, NewOAuthErrorFrom(err)
		}

		if ch.Delivery != nil {
			ok, retryAfter, err := a.authnsends.Allow(ctx, sendKey)
			if err != nil {
				return ReauthResult{}, NewOAuthErrorFrom(err)
			}

			if !ok {
				a.Emit(ctx, event.Event{Type: event.TypeLockout, UserID: sc.sess.UserID, ClientID: sc.client.ID, IP: in.IP, Detail: map[string]any{"key": "authnsend", "authenticator": method}})

				return ReauthResult{}, NewThrottledError(retryAfter)
			}
		}

		delivery = ch.Delivery
		st.State = ch.State
		res.Interaction = authn.MethodInteraction(authenticator)
		res.Data = ch.Data
	default:
		m, err := a.mfaMethods.Get(ctx, method)
		if err != nil {
			return ReauthResult{}, NewOAuthErrorFrom(err)
		}

		if st.ChallengeID, st.ChallengeData, err = a.openMFAChallenge(ctx, "reauth:"+sc.sess.ID, sc.sess.UserID, expiresAt, sc.sess.CreatedAt, sc.client.ID, method, m); err != nil {
			return ReauthResult{}, err
		}

		res.Interaction = mfa.MethodInteraction(m)
		res.Data = st.ChallengeData
	}

	if err := setSynced(ctx, a.reauths, sc.sess.ID, st, cache.TTL[reauthState](time.Until(expiresAt))); err != nil {
		if delivery != nil {
			_ = a.authnsends.Refund(ctx, sendKey)
		}

		return ReauthResult{}, NewOAuthErrorFrom(err)
	}

	if delivery != nil {
		a.deliver(ctx, delivery, "re-authentication challenge")
	}

	return res, nil
}

// VerifyReauth checks the proof of the re-authentication in progress and, once approved,
// refreshes the session's AuthTime and AuthMethods and recomputes its ACR.
func (a *Auth) VerifyReauth(ctx context.Context, in ReauthVerifyRequest) error {
	if !a.StepUpEnabled() {
		return NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "re-authentication is not enabled")
	}

	sc, err := a.stepSession(ctx, in.Token, session.StatusActive)
	if err != nil {
		return err
	}

	st, err := a.reauths.Get(ctx, sc.sess.ID)
	if err != nil {
		if _, ok := errors.AsType[cache.KeyNotFoundError](err); !ok {
			return NewOAuthErrorFrom(err)
		}
	}

	if st.Method == "" {
		return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no re-authentication in progress")
	}

	sess := sc.sess
	before := *sess
	detail := map[string]any{"method": st.Method, "action": st.Action}

	var amr []string

	mfaMethod := ""
	credentialID := ""
	enrollmentID := ""

	// The password goes first, alone or ahead of a factor that needs it to reach the level.
	if st.Method == reauthPassword || st.WithPassword && !st.PasswordProven {
		verifier, _ := a.users.(PasswordAuthenticator)
		identity := "pwdchange:" + sess.UserID
		keys := throttleKeys(identity, in.IP)

		if err := a.checkThrottle(ctx, keys, sc.client.ID, in.IP); err != nil {
			return err
		}

		if err := verifier.VerifyPassword(ctx, sess.UserID, in.Password); err != nil {
			if errors.Is(err, ErrInvalidCredentials) {
				a.failThrottle(ctx, keys)
			} else {
				a.refundThrottle(ctx, keys)
			}

			return NewOAuthErrorFrom(err)
		}

		a.passThrottle(ctx, keys, identity)

		if st.WithPassword {
			st.PasswordProven = true

			// The state keeps its remaining lifetime; a cache that cannot tell it gets a fresh one.
			ttl, ok, err := a.reauths.TTL(ctx, sess.ID)
			if err != nil || !ok || ttl <= 0 {
				ttl = min(a.config.AccessTokenTTL, time.Until(sess.ExpiresAt))
			}

			// A re-authentication finished or cancelled meanwhile is not brought back.
			replaced, err := replaceSynced(ctx, a.reauths, sess.ID, st, cache.TTL[reauthState](ttl))
			if err != nil {
				return NewOAuthErrorFrom(err)
			}

			if !replaced {
				return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no re-authentication in progress")
			}
		}
	}

	if st.Method == reauthPassword || st.WithPassword {
		amr = []string{amrPassword}
	}

	switch {
	case st.Method == reauthPassword:
	case st.Passwordless:
		if in.Response == nil {
			return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "response is required")
		}

		authenticator, _, err := a.authenticators.Get(ctx, st.Method)
		if err != nil {
			return NewOAuthErrorFrom(err)
		}

		// Each attempt spends a single-use challenge, so only the source is counted.
		keys := throttleKeys("", in.IP)

		if err := a.checkThrottle(ctx, keys, sc.client.ID, in.IP); err != nil {
			return err
		}

		popped, err := a.reauths.Pop(ctx, sess.ID)
		if err != nil || popped.FlowID != st.FlowID {
			a.refundThrottle(ctx, keys)

			return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no re-authentication in progress")
		}

		identity, err := authenticator.Finish(ctx, &authn.Flow{ID: st.FlowID, Method: st.Method, UserID: sess.UserID, EnrolledBefore: sess.CreatedAt}, st.State, in.Response)

		if cloned, ok := errors.AsType[*authn.CloneError](err); ok {
			detail["credential_id"] = cloned.CredentialID
			detail["reason"] = "credential cloned"

			if cloned.UserID != sess.UserID {
				detail["credential_user_id"] = cloned.UserID
			}
		}

		var cred *authn.Credential

		if err == nil {
			cred, err = a.authnStore.Get(ctx, st.Method, identity.CredentialID)
		}

		// The credential must be the account's own and predate the session.
		if err == nil && (identity.UserID != sess.UserID || cred.UserID != sess.UserID || !cred.CreatedAt.Before(sess.CreatedAt)) {
			err = authn.ErrVerificationFailed
		}

		if err == nil {
			err = a.authnStore.Touch(ctx, st.Method, cred.ID, time.Now())
		}

		if errors.Is(err, authn.ErrVerificationFailed) || errors.Is(err, authn.ErrCredentialNotFound) {
			a.failThrottle(ctx, keys)
			a.Emit(ctx, event.Event{Type: event.TypeLoginFailure, UserID: sess.UserID, ClientID: sc.client.ID, IP: in.IP, Detail: detail})

			return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "re-authentication failed")
		}

		a.refundThrottle(ctx, keys)

		if err != nil {
			return NewOAuthErrorFrom(err)
		}

		detail["credential_id"] = cred.ID
		credentialID = cred.ID
		amr = authn.MethodAMR(st.Method, authenticator)
	default:
		identity := "mfa:" + sess.UserID
		keys := throttleKeys(identity, in.IP)

		if err := a.checkThrottle(ctx, keys, sc.client.ID, in.IP); err != nil {
			return err
		}

		m, err := a.mfaMethods.Get(ctx, st.Method)
		if err != nil {
			a.refundThrottle(ctx, keys)

			return NewOAuthErrorFrom(err)
		}

		v, err := m.Verify(ctx, sess.UserID, st.ChallengeID, in.Response)
		if err != nil {
			a.refundThrottle(ctx, keys)

			return NewOAuthErrorFrom(err)
		}

		// An approval that names no enrollment cannot prove its factor predates the session. That is
		// the method's limit rather than a wrong guess, so it does not count as one.
		if v.Result == mfa.VerifyApproved && v.EnrollmentID == "" {
			a.refundThrottle(ctx, keys)

			return NewOAuthErrorFrom(ErrUnmetAuthenticationRequirements)
		}

		if v.Result == mfa.VerifyApproved {
			enrollments, err := a.mfaStore.List(ctx, sess.UserID)
			if err != nil {
				a.refundThrottle(ctx, keys)

				return NewOAuthErrorFrom(err)
			}

			// The enrollment that answered must predate the session.
			if !slices.ContainsFunc(enrollments, func(e *mfa.Enrollment) bool {
				return e.ID == v.EnrollmentID && e.CreatedAt.Before(sess.CreatedAt)
			}) {
				v.Result = mfa.VerifyDenied
			}
		}

		result, err := a.settleFactor(ctx, sess.UserID, sc.client.ID, in.IP, v, keys, detail)
		if err != nil {
			return err
		}

		if result == mfa.VerifyPending {
			return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "re-authentication is awaiting approval")
		}

		if result == mfa.VerifyDenied {
			return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "re-authentication failed")
		}

		enrollmentID = v.EnrollmentID
		if !slices.Contains(sess.ReauthEnrollmentIDs, enrollmentID) {
			sess.ReauthEnrollmentIDs = append(slices.Clone(sess.ReauthEnrollmentIDs), enrollmentID)
		}

		if !mfa.MethodBackup(m) {
			mfaMethod = st.Method

			if sess.MFAMethod == "" {
				sess.MFAMethod = st.Method
				sess.MFAEnrollmentID = v.EnrollmentID
			}
		}

		amr = mergeAMR(amr, mfa.MethodAMR(m))
	}

	sess.AuthTime = time.Now()
	sess.LastSeen = sess.AuthTime
	sess.IdleExpiresAt = a.idleExpiresAt(sess.AuthTime)
	sess.AuthMethods = amr
	// A re-authentication proves only itself, never the session's original primary method.
	var primary string

	switch {
	case st.Passwordless:
		primary = st.Method

		if ref := (session.CredentialRef{Method: st.Method, ID: credentialID}); !slices.Contains(sess.ReauthCredentials, ref) {
			sess.ReauthCredentials = append(slices.Clone(sess.ReauthCredentials), ref)
		}
	case slices.Contains(amr, amrPassword):
		primary = client.AuthMethodPassword
	}

	sess.AuthACR = a.authACR(primary, amr, mfaMethod)
	sess.AuthMFA = st.Method != reauthPassword
	sess.AMR = mergeAMR(sess.AMR, amr)
	sess.ACR = a.satisfiedACR(sess)

	if st.Passwordless {
		sess.AuthMFA = a.amrSatisfiesMFA(sess.AuthACR, amr)
	}

	if err := a.sessions.Update(ctx, sess); err != nil {
		return NewOAuthErrorFrom(err)
	}

	var touchErr error

	failure := event.TypeLoginFailure

	// A removal that listed the sessions before this update could not match this one. The check is a
	// write, so it waits for a removal that is not committed yet.
	switch {
	case credentialID != "":
		touchErr = a.authnStore.Touch(ctx, st.Method, credentialID, time.Now())
	case enrollmentID != "":
		failure = event.TypeMFAFailure
		touchErr = a.mfaStore.Touch(ctx, sess.UserID, enrollmentID, time.Now())
	}

	if errors.Is(touchErr, authn.ErrCredentialNotFound) || errors.Is(touchErr, mfa.ErrNotEnrolled) {
		if err := a.abandonSession(ctx, sess); err != nil {
			return err
		}

		detail["reason"] = "factor removed"
		a.Emit(ctx, event.Event{Type: failure, UserID: sess.UserID, ClientID: sc.client.ID, IP: in.IP, Detail: detail})

		return NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "re-authentication failed")
	}

	// Without an answer the session goes back to what it was, or ends when it cannot.
	if touchErr != nil {
		if err := a.sessions.Update(ctx, &before); err != nil {
			if err := a.abandonSession(ctx, sess); err != nil {
				return err
			}
		}

		return NewOAuthErrorFrom(touchErr)
	}

	_ = deleteSynced(ctx, a.reauths, sess.ID)

	a.Emit(ctx, event.Event{Type: event.TypeSessionReauthenticated, UserID: sess.UserID, ClientID: sc.client.ID, IP: in.IP, Detail: detail})

	return nil
}

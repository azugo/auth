package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/reset"
	"azugo.io/auth/session"

	"azugo.io/core/http"
	"go.uber.org/zap"
)

// PasswordResetRequest carries an unauthenticated password-reset request.
type PasswordResetRequest struct {
	Credentials ClientCredentials
	// Identifier is the username or email of the account.
	Identifier string
	// Method selects the reset method; empty = the first the client offers.
	Method    string
	BaseURL   string
	MountPath string
	IP        string
}

// PasswordResetStepRequest carries a call against a reset in progress.
type PasswordResetStepRequest struct {
	// Token is the reset_token handed out by RequestPasswordReset.
	Token string
	// Method switches the reset to another method; empty = re-open the selected one.
	Method string
	IP     string
}

// PasswordResetConfirmRequest carries the proof of ownership with the new password.
type PasswordResetConfirmRequest struct {
	Token string
	// Response is the method-specific proof, e.g. {"code":"123456"} or {"token":"..."}; nil
	// for an approved asynchronous method.
	Response    map[string]any
	NewPassword string
	// RevokeCredentials removes the account's passwordless credentials, such as passkeys; by
	// default they stay enrolled.
	RevokeCredentials bool
	DPoP              *DPoPProof
	ReturnTo          string
	BaseURL           string
	MountPath         string
	IP                string
}

// PasswordResetResult describes a reset in progress.
type PasswordResetResult struct {
	// Status is reset.VerifyPending until an asynchronous method reports reset.VerifyApproved.
	Status reset.VerifyResult
	// Token is the reset_token the caller presents to the step and confirm calls.
	Token string
	// Available, Selected, Interaction and Data describe the prompt, like a pending MFA step.
	Available   []string
	Selected    string
	Interaction string
	Data        map[string]any
}

// resetMethodsFor returns the reset method names the client offers.
func (a *Auth) resetMethodsFor(ctx context.Context, cl *client.Client) ([]string, error) {
	names, err := a.resetMethods.Names(ctx)
	if err != nil {
		return nil, err
	}

	if len(cl.AllowedPasswordResetMethods) == 0 {
		return names, nil
	}

	return slices.DeleteFunc(names, func(n string) bool { return !slices.Contains(cl.AllowedPasswordResetMethods, n) }), nil
}

// openResetChallenge opens a challenge on req with m and returns its delivery and the mail budget
// key it spent, both empty when nothing is to be sent; see sendReset.
func (a *Auth) openResetChallenge(ctx context.Context, req *reset.Request, m reset.Method, method string, info UserInfo) (reset.Delivery, string) {
	req.Method = method
	req.ChallengeID = ""
	req.Data = nil
	req.Approved = false

	if info.ID == "" {
		return nil, ""
	}

	// On a channel the library verifies only verified addresses may be used, the primary first
	reachable := make(map[string][]Contact, len(info.Contacts))

	for channel, contacts := range info.Contacts {
		verifies := a.contactStep(channel) != nil

		for _, c := range contacts {
			switch {
			case verifies && !c.Verified:
			case c.Primary:
				reachable[channel] = append([]Contact{c}, reachable[channel]...)
			default:
				reachable[channel] = append(reachable[channel], c)
			}
		}
	}

	info.Contacts = reachable

	mail := "reset-mail:" + info.ID

	// Anyone can register an address, so its notices must not spend the owner's own resets.
	if req.Registration {
		mail = "notice-mail:" + info.ID
	}

	if ok, _, err := a.throttle.Allow(ctx, mail); err != nil || !ok {
		return nil, ""
	}

	c, err := m.Begin(ctx, req, info)

	// Only a challenge that goes out counts as a mail.
	if err != nil || c.ID == "" {
		_ = a.throttle.Refund(ctx, mail)
	}

	if err != nil {
		if !errors.Is(err, reset.ErrUnavailable) {
			a.Log(ctx).Error("failed to open password reset challenge", zap.String("user.id", req.UserID), zap.String("method", method), zap.Error(err))
		}

		return nil, ""
	}

	req.ChallengeID = c.ID
	req.Data = c.Data

	if c.ID == "" {
		return c.Delivery, ""
	}

	return c.Delivery, mail
}

// sendReset sends delivery once its request is stored, or refunds the mail budget spent on it
// when storing failed with err.
func (a *Auth) sendReset(ctx context.Context, delivery reset.Delivery, budget string, err error) {
	if err != nil {
		if budget != "" {
			_ = a.throttle.Refund(ctx, budget)
		}

		return
	}

	if delivery != nil {
		a.deliver(ctx, delivery, "password reset")
	}
}

func resetResult(req *reset.Request, m reset.Method, available []string) PasswordResetResult {
	res := PasswordResetResult{Status: reset.VerifyPending, Token: req.ID, Available: available, Selected: req.Method, Interaction: reset.MethodInteraction(m), Data: req.Data}
	if req.Approved {
		res.Status = reset.VerifyApproved
	}

	return res
}

// RequestPasswordReset opens a reset for the account behind Identifier with the selected
// method and returns the reset_token to continue with.
func (a *Auth) RequestPasswordReset(ctx context.Context, in PasswordResetRequest) (PasswordResetResult, error) {
	resetter, ok := a.users.(PasswordResetter)
	if !ok {
		return PasswordResetResult{}, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "password reset is not enabled")
	}

	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return PasswordResetResult{}, err
	}

	// The confirmation signs the user in like a password login.
	if !cl.GrantTypeAllowed(client.GrantTypePassword) || !cl.SignInAllowed(client.AuthMethodPassword) {
		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use the password grant")
	}

	if in.Identifier == "" {
		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "identifier is required")
	}

	available, err := a.resetMethodsFor(ctx, cl)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	if len(available) == 0 {
		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "no password reset method is available")
	}

	method := cmp.Or(in.Method, available[0])
	if !slices.Contains(available, method) {
		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset method is not available")
	}

	m, err := a.resetMethods.Get(ctx, method)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	keys := []string{throttleIdentity("reset:", in.Identifier)}
	if in.IP != "" {
		keys = append(keys, "reset-ip:"+in.IP)
	}

	if err := a.checkThrottle(ctx, keys, cl.ID, in.IP); err != nil {
		return PasswordResetResult{}, err
	}

	id, err := newJTI()
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	now := time.Now()
	req := &reset.Request{ID: id, Identifier: in.Identifier, ClientID: cl.ID, CreatedAt: now, ExpiresAt: now.Add(a.config.PasswordResetTTL)}

	info, err := resetter.FindUser(ctx, in.Identifier)
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	req.UserID = info.ID
	delivery, budget := a.openResetChallenge(ctx, req, m, method, info)

	err = a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := a.resets.Save(ctx, req); err != nil {
			return nil, err
		}

		detail := map[string]any{"identifier": in.Identifier, "method": method, "delivered": req.ChallengeID != ""}

		return []event.Event{{Type: event.TypePasswordResetRequested, UserID: req.UserID, ClientID: cl.ID, IP: in.IP, Detail: detail}}, nil
	})
	if a.sendReset(ctx, delivery, budget, err); err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	return resetResult(req, m, available), nil
}

// resetRequest resolves a reset_token to its live request and client.
func (a *Auth) resetRequest(ctx context.Context, tok string) (*reset.Request, *client.Client, error) {
	if a.resets == nil {
		return nil, nil, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "password reset is not enabled")
	}

	if tok == "" {
		return nil, nil, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "reset token is required")
	}

	req, err := a.resets.Get(ctx, tok)
	if err != nil {
		if errors.Is(err, reset.ErrNotFound) {
			return nil, nil, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid or expired reset request")
		}

		return nil, nil, NewOAuthErrorFrom(err)
	}

	cl, err := a.clients.GetClient(ctx, req.ClientID)
	if err != nil {
		return nil, nil, NewOAuthErrorFrom(err)
	}

	if cl.ThirdParty() {
		return nil, nil, NewOAuthErrorFrom(ErrThirdPartyClient)
	}

	return req, cl, nil
}

// BeginPasswordReset switches a reset in progress to another method.
func (a *Auth) BeginPasswordReset(ctx context.Context, in PasswordResetStepRequest) (PasswordResetResult, error) {
	req, cl, err := a.resetRequest(ctx, in.Token)
	if err != nil {
		return PasswordResetResult{}, err
	}

	available, err := a.resetMethodsFor(ctx, cl)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	method := cmp.Or(in.Method, req.Method)
	if !slices.Contains(available, method) {
		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset method is not available")
	}

	m, err := a.resetMethods.Get(ctx, method)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	budget := throttleIdentity("reset-open:", req.Identifier)

	if _, err := a.limitChallenge(ctx, req.ID, budget, time.Until(req.ExpiresAt), cl.ID, method); err != nil {
		return PasswordResetResult{}, err
	}

	a.failThrottle(ctx, []string{budget})

	var info UserInfo

	if !req.Decoy() {
		if info, err = a.users.GetUser(ctx, req.UserID); err != nil && !errors.Is(err, ErrUserNotFound) {
			a.Log(ctx).Error("failed to load account for password reset", zap.String("user.id", req.UserID), zap.Error(err))
		}
	}

	delivery, mail := a.openResetChallenge(ctx, req, m, method, info)

	err = a.resets.Update(ctx, req)
	if a.sendReset(ctx, delivery, mail, err); err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	return resetResult(req, m, available), nil
}

// PasswordResetStatus polls an asynchronous method: an approval is recorded on the request.
func (a *Auth) PasswordResetStatus(ctx context.Context, in PasswordResetStepRequest) (PasswordResetResult, error) {
	req, cl, err := a.resetRequest(ctx, in.Token)
	if err != nil {
		return PasswordResetResult{}, err
	}

	available, err := a.resetMethodsFor(ctx, cl)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	m, err := a.resetMethods.Get(ctx, req.Method)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	if req.Approved || req.Decoy() || req.ChallengeID == "" || reset.MethodInteraction(m) != reset.InteractionPoll {
		return resetResult(req, m, available), nil
	}

	info, err := a.users.GetUser(ctx, req.UserID)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	v, err := m.Verify(ctx, req, info, nil)
	if err != nil {
		return PasswordResetResult{}, NewOAuthErrorFrom(err)
	}

	switch v {
	case reset.VerifyApproved:
		req.Approved = true

		if err := a.resets.Update(ctx, req); err != nil {
			return PasswordResetResult{}, NewOAuthErrorFrom(err)
		}
	case reset.VerifyDenied:
		_, _ = a.resets.Consume(ctx, req.ID)
		a.Emit(ctx, event.Event{Type: event.TypePasswordResetFailure, UserID: req.UserID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"method": req.Method}})

		return PasswordResetResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "password reset was denied")
	case reset.VerifyPending:
	}

	return resetResult(req, m, available), nil
}

// ResetPassword verifies the proof of ownership, sets the new password, revokes the account's
// other sessions (when the session store is a Lister) and signs the user in like a password
// login.
func (a *Auth) ResetPassword(ctx context.Context, in PasswordResetConfirmRequest) (LoginResult, error) {
	resetter, ok := a.users.(PasswordResetter)
	if !ok {
		return LoginResult{}, NewOAuthError(http.StatusNotFound, ErrCodeInvalidRequest, "password reset is not enabled")
	}

	if in.NewPassword == "" {
		return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "new password is required")
	}

	// The token is hashed into the key so a lockout event never carries it
	identity := fmt.Sprintf("reset-verify:%x", sha256.Sum256([]byte(in.Token)))
	keys := throttleKeys(identity, in.IP)

	if err := a.checkThrottle(ctx, keys, "", in.IP); err != nil {
		return LoginResult{}, err
	}

	req, cl, err := a.resetRequest(ctx, in.Token)
	if err != nil {
		a.failThrottle(ctx, keys)

		return LoginResult{}, err
	}

	jkt, err := a.verifyDPoP(ctx, cl, in.DPoP)
	if err != nil {
		a.refundThrottle(ctx, keys)

		return LoginResult{}, err
	}

	m, err := a.resetMethods.Get(ctx, req.Method)
	if err != nil {
		a.refundThrottle(ctx, keys)

		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	// A decoy answers exactly like a real request whose proof is wrong, or still pending.
	if req.Decoy() {
		if in.Response == nil && reset.MethodInteraction(m) == reset.InteractionPoll {
			a.refundThrottle(ctx, keys)

			return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset is awaiting approval")
		}

		a.failThrottle(ctx, keys)

		return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid password reset response")
	}

	info, err := a.users.GetUser(ctx, req.UserID)
	if err != nil {
		a.refundThrottle(ctx, keys)

		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	if !req.Approved {
		v, err := m.Verify(ctx, req, info, in.Response)
		if err != nil {
			a.refundThrottle(ctx, keys)

			return LoginResult{}, NewOAuthErrorFrom(err)
		}

		switch v {
		case reset.VerifyDenied:
			a.failThrottle(ctx, keys)
			a.Emit(ctx, event.Event{Type: event.TypePasswordResetFailure, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"method": req.Method}})

			return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid password reset response")
		case reset.VerifyPending:
			a.refundThrottle(ctx, keys)

			return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset is awaiting approval")
		case reset.VerifyApproved:
		}
	}

	a.passThrottle(ctx, keys, identity)

	// The policy runs only for a proven owner, so it cannot tell a decoy from a real request
	if err := a.passwords.Validate(ctx, in.NewPassword, info); err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	// Consume is the single-use guarantee
	if _, err := a.resets.Consume(ctx, req.ID); err != nil {
		if errors.Is(err, reset.ErrNotFound) {
			return LoginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "invalid or expired reset request")
		}

		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	var sessions []*session.Session

	// The new password and the revocations it implies are stored together.
	if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		sessions = nil

		if err := resetter.ResetPassword(ctx, info.ID, in.NewPassword); err != nil {
			return nil, err
		}

		// Whoever held the old password may hold a session too, a parked step included.
		var err error

		if sessions, err = a.RevokeUserSessions(ctx, info.ID, ""); err != nil && !errors.Is(err, ErrNotSupported) {
			return nil, err
		}

		events := []event.Event{{Type: event.TypePasswordReset, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"method": req.Method}}}

		if in.RevokeCredentials {
			// Their sessions are already revoked above.
			revoked, _, err := a.purgeCredentials(ctx, info.ID, "")
			if err != nil {
				return nil, err
			}

			for i := range revoked {
				revoked[i].ClientID = cl.ID
				revoked[i].IP = in.IP
			}

			events = append(events, revoked...)
		}

		return events, nil
	}); err != nil {
		return LoginResult{}, NewOAuthErrorFrom(err)
	}

	_ = a.UnlockLogin(ctx, info.ID)
	a.DropFederatedHints(ctx, sessions)

	sess := &session.Session{
		UserID:   info.ID,
		ClientID: cl.ID,
		Scope:    clientScope(cl, info.Scope),
		AMR:      mergeAMR([]string{amrPassword}, info.AMR),
	}

	// The reset link proves only the user.
	return a.startSession(ctx, sess, cookieOnly(cl), false, jkt, acrRequest{}, in.ReturnTo, in.BaseURL, in.MountPath)
}

// PasswordResetDelivery carries a reset opened on the user's behalf, e.g. by an administrator.
type PasswordResetDelivery struct {
	UserID string
	// ClientID is the client the user completes the reset and signs in with.
	ClientID string
	// Method selects a link reset method; empty = the first link method of the client that
	// reaches the account.
	Method string
	// IP is the client address recorded on the event.
	IP string
	// Detail is added to the password.reset_requested event.
	Detail map[string]any
}

// DeliverPasswordReset opens a reset for the account that only its owner can complete: just a
// link method qualifies, as its delivered link carries the request, and the reset_token is never
// returned. It returns the method used, or reset.ErrUnavailable when none could deliver, the
// account's reset mail budget included.
func (a *Auth) DeliverPasswordReset(ctx context.Context, in PasswordResetDelivery) (string, error) {
	if _, ok := a.users.(PasswordResetter); !ok {
		return "", ErrNotSupported
	}

	cl, err := a.clients.GetClient(ctx, in.ClientID)
	if err != nil {
		return "", NewOAuthErrorFrom(err)
	}

	if cl == nil {
		return "", NewOAuthErrorFrom(client.ErrNotFound)
	}

	if !cl.GrantTypeAllowed(client.GrantTypePassword) || !cl.SignInAllowed(client.AuthMethodPassword) {
		return "", NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use the password grant")
	}

	available, err := a.resetMethodsFor(ctx, cl)
	if err != nil {
		return "", NewOAuthErrorFrom(err)
	}

	if in.Method != "" {
		if !slices.Contains(available, in.Method) {
			return "", NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset method is not available")
		}

		available = []string{in.Method}
	}

	info, err := a.users.GetUser(ctx, in.UserID)
	if err != nil {
		return "", NewOAuthErrorFrom(err)
	}

	id, err := newJTI()
	if err != nil {
		return "", NewOAuthErrorFrom(err)
	}

	now := time.Now()
	req := &reset.Request{ID: id, UserID: info.ID, Identifier: info.ID, ClientID: cl.ID, CreatedAt: now, ExpiresAt: now.Add(a.config.PasswordResetTTL)}

	var delivery reset.Delivery

	var budget string

	for _, method := range available {
		m, err := a.resetMethods.Get(ctx, method)
		if err != nil {
			if in.Method != "" {
				return "", NewOAuthErrorFrom(err)
			}

			a.Log(ctx).Error("failed to load password reset method", zap.String("method", method), zap.Error(err))

			continue
		}

		if reset.MethodInteraction(m) != reset.InteractionLink {
			if in.Method != "" {
				return "", NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "password reset method does not deliver a link")
			}

			continue
		}

		if delivery, budget = a.openResetChallenge(ctx, req, m, method, info); req.ChallengeID != "" {
			break
		}
	}

	if req.ChallengeID == "" {
		return "", NewOAuthErrorFrom(reset.ErrUnavailable)
	}

	err = a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := a.resets.Save(ctx, req); err != nil {
			return nil, err
		}

		detail := make(map[string]any, len(in.Detail)+2)
		maps.Copy(detail, in.Detail)
		detail["method"] = req.Method
		detail["delivered"] = true

		return []event.Event{{Type: event.TypePasswordResetRequested, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: detail}}, nil
	})
	if a.sendReset(ctx, delivery, budget, err); err != nil {
		return "", NewOAuthErrorFrom(err)
	}

	return req.Method, nil
}

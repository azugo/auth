package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/provider"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"azugo.io/core/cache"
	"azugo.io/core/http"
)

// authnState is one passwordless sign-in in progress, keyed by its flow ID.
type authnState struct {
	Method   string
	ClientID string
	Hint     string
	ReturnTo string
	ACR      acrRequest
	// State is the authenticator's server-side challenge state.
	State map[string]any
	// Browser is the hash of the binding cookie set on the browser that began the sign-in.
	Browser string
}

// PasswordlessBeginRequest starts a passwordless sign-in.
type PasswordlessBeginRequest struct {
	Method   string
	ClientID string
	// Hint is the identifier the user offered, e.g. an email address.
	Hint string
	// ACRValues and Claims carry the acr request.
	ACRValues string
	Claims    string
	ReturnTo  string
	// Binding is the browser-binding cookie value the browser already holds, if any.
	Binding   string
	BaseURL   string
	MountPath string
	IP        string
}

// PasswordlessBeginResult is returned by BeginPasswordless.
type PasswordlessBeginResult struct {
	// State is the flow handle to echo to FinishPasswordless.
	State       string
	Interaction string
	// Data is the authenticator's challenge for the client, e.g. WebAuthn request options.
	Data map[string]any
	// Cookie binds the sign-in to the browser that began it.
	Cookie *CookieDirective
}

// PasswordlessFinishRequest completes a passwordless sign-in.
type PasswordlessFinishRequest struct {
	Method   string
	State    string
	Response map[string]any
	// Link marks a completion by a followed link, refused for other interactions; it carries no
	// DPoP proof.
	Link bool
	// Binding is the presented browser-binding cookie value.
	Binding   string
	DPoP      *DPoPProof
	BaseURL   string
	MountPath string
	IP        string
}

// PasswordlessFinishResult is returned by FinishPasswordless.
type PasswordlessFinishResult struct {
	Login LoginResult
	// ClearCookie removes the browser-binding cookie.
	ClearCookie *CookieDirective
}

// PasswordlessBindingCookieName returns the name of the browser-binding cookie for passwordless
// sign-ins.
func (a *Auth) PasswordlessBindingCookieName() string {
	return a.config.CookieName + "_authn"
}

// passwordlessBindingCookie builds the browser-binding cookie directive; a negative maxAge
// clears it.
func (a *Auth) passwordlessBindingCookie(value string, maxAge time.Duration, baseURL, mountPath string) *CookieDirective {
	d := a.cookieDirective(value, maxAge, baseURL, mountPath)
	d.Name = a.PasswordlessBindingCookieName()
	// A mailed link arrives as a cross-site navigation, which a strict cookie would miss.
	if d.SameSite == azugo.CookieSameSiteStrict {
		d.SameSite = azugo.CookieSameSiteLax
	}

	return d
}

// BeginPasswordless opens the authenticator's challenge for a client allowed to use it and binds
// the sign-in to the calling browser.
func (a *Auth) BeginPasswordless(ctx context.Context, in PasswordlessBeginRequest) (PasswordlessBeginResult, error) {
	authenticator, _, err := a.authenticators.Get(ctx, in.Method)
	if err != nil {
		return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
	}

	cl, err := a.clients.GetClient(ctx, in.ClientID)
	if err != nil {
		return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
	}

	if !cl.AuthMethodAllowed(in.Method) {
		return PasswordlessBeginResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use this authentication method")
	}

	if in.IP != "" {
		ok, retryAfter, err := a.extstart.Allow(ctx, in.IP)
		if err != nil {
			return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
		}

		if !ok {
			a.Emit(ctx, event.Event{Type: event.TypeLockout, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"key": "extstart"}})

			return PasswordlessBeginResult{}, NewThrottledError(retryAfter)
		}
	}

	// Only a begin that opens a flow spends the start claim.
	refundStart := in.IP != ""

	defer func() {
		if refundStart {
			_ = a.extstart.Refund(ctx, in.IP)
		}
	}()

	id, err := newJTI()
	if err != nil {
		return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
	}

	// A browser keeps its binding, so a resend or a second tab leaves earlier links working.
	binding := strings.Clone(in.Binding)
	if raw, err := base64.RawURLEncoding.DecodeString(binding); err != nil || len(raw) != 16 {
		if binding, err = newJTI(); err != nil {
			return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
		}
	}

	// The flow outlives the request through its state and background delivery.
	method := strings.Clone(in.Method)

	// An address hint is normalized once, so the link, the send cap and the account agree on it.
	hint := in.Hint
	if ad, ok := authenticator.(authn.Addresser); ok {
		hint = a.NormalizeAddress(ad.HintChannel(), hint)
	}

	hint = strings.Clone(hint)

	flow := &authn.Flow{
		ID:        id,
		Method:    method,
		Hint:      hint,
		FinishURL: a.Issuer.URL(in.BaseURL, in.MountPath) + "/authn/" + method + "/finish",
	}

	ch, err := authenticator.Begin(ctx, flow)
	if err != nil {
		return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
	}

	// A message to an address is capped per address, whoever asks for it and through whichever method.
	sendKey := "authn:" + method + ":" + hint
	if ad, ok := authenticator.(authn.Addresser); ok {
		sendKey = "authn:" + ad.HintChannel() + ":" + hint
	}

	if ch.Delivery != nil && hint != "" {
		ok, retryAfter, err := a.authnsends.Allow(ctx, sendKey)
		if err != nil {
			return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
		}

		if !ok {
			a.Emit(ctx, event.Event{Type: event.TypeLockout, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"key": "authnsend", "authenticator": method}})

			return PasswordlessBeginResult{}, NewThrottledError(retryAfter)
		}
	}

	if err := setSynced(ctx, a.authnstate, id, authnState{
		Method:   method,
		ClientID: cl.ID,
		Hint:     hint,
		ReturnTo: strings.Clone(in.ReturnTo),
		ACR:      parseACRRequest(in.ACRValues, in.Claims),
		State:    ch.State,
		Browser:  s256(binding),
	}, cache.TTL[authnState](a.config.AuthenticatorStateTTL)); err != nil {
		if ch.Delivery != nil && hint != "" {
			_ = a.authnsends.Refund(ctx, sendKey)
		}

		return PasswordlessBeginResult{}, NewOAuthErrorFrom(err)
	}

	refundStart = false

	if ch.Delivery != nil {
		a.deliver(ctx, ch.Delivery, "sign-in link")
	}

	return PasswordlessBeginResult{
		State:       id,
		Interaction: authn.MethodInteraction(authenticator),
		Data:        ch.Data,
		Cookie:      a.passwordlessBindingCookie(binding, a.config.AuthenticatorStateTTL, in.BaseURL, in.MountPath),
	}, nil
}

// FinishPasswordless verifies the response to a passwordless sign-in begun in the same browser,
// resolves the user and starts the session through the shared login path. The flow is single
// use once the response reaches the authenticator, whatever the outcome.
func (a *Auth) FinishPasswordless(ctx context.Context, in PasswordlessFinishRequest) (PasswordlessFinishResult, error) {
	if in.State == "" {
		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "missing state")
	}

	// The flow is consumed only by its own browser, so a link prefetch cannot spend it.
	st, err := a.authnstate.Get(ctx, in.State)
	if err != nil || st.Browser == "" || st.Method != in.Method || subtle.ConstantTimeCompare([]byte(s256(in.Binding)), []byte(st.Browser)) != 1 {
		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "invalid state")
	}

	authenticator, cfg, err := a.authenticators.Get(ctx, in.Method)
	if err != nil {
		return PasswordlessFinishResult{}, NewOAuthErrorFrom(err)
	}

	if in.Link && authn.MethodInteraction(authenticator) != authn.InteractionLink {
		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "authenticator does not complete by link")
	}

	cl, err := a.clients.GetClient(ctx, st.ClientID)
	if err != nil {
		return PasswordlessFinishResult{}, NewOAuthErrorFrom(err)
	}

	if !cl.AuthMethodAllowed(in.Method) {
		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeUnauthorizedClient, "client is not allowed to use this authentication method")
	}

	// Each attempt spends a single-use flow, so only the source is counted.
	keys := throttleKeys("", in.IP)

	if err := a.checkThrottle(ctx, keys, cl.ID, in.IP); err != nil {
		return PasswordlessFinishResult{}, err
	}

	var jkt string

	if !in.Link {
		if jkt, err = a.verifyDPoP(ctx, cl, in.DPoP); err != nil {
			a.refundThrottle(ctx, keys)

			return PasswordlessFinishResult{}, err
		}
	}

	// Only an attempt that reaches the authenticator spends the flow.
	if st, err = a.authnstate.Pop(ctx, in.State); err != nil || st.Browser == "" {
		a.refundThrottle(ctx, keys)

		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "invalid state")
	}

	flow := &authn.Flow{ID: in.State, Method: st.Method, Hint: st.Hint}

	identity, err := authenticator.Finish(ctx, flow, st.State, in.Response)
	if err != nil {
		// A backend failure is not a failed sign-in.
		if !errors.Is(err, authn.ErrVerificationFailed) {
			a.refundThrottle(ctx, keys)

			return PasswordlessFinishResult{}, newOAuthErrorWrapped(http.StatusInternalServerError, ErrCodeServerError, "internal error", err)
		}

		a.failThrottle(ctx, keys)

		failure := event.Event{Type: event.TypeLoginFailure, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": st.Method}}

		var cloned *authn.CloneError
		if errors.As(err, &cloned) {
			failure.UserID = cloned.UserID
			failure.Detail["credential_id"] = cloned.CredentialID
			failure.Detail["reason"] = "credential cloned"
		}

		a.Emit(ctx, failure)

		return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "authentication failed")
	}

	info, err := a.resolvePasswordlessUser(ctx, authenticator, cfg, cl, in.IP, identity)
	if err != nil {
		a.refundThrottle(ctx, keys)
		a.Emit(ctx, event.Event{Type: event.TypeLoginFailure, UserID: identity.UserID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": st.Method}})

		// The account behind an enrolled credential is gone or disabled.
		if identity.UserID != "" && errors.Is(err, contract.ErrUserNotFound) {
			return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "authentication failed")
		}

		return PasswordlessFinishResult{}, err
	}

	a.refundThrottle(ctx, keys)

	if identity.CredentialID != "" && a.authnStore != nil {
		err := a.authnStore.Touch(ctx, st.Method, identity.CredentialID, time.Now())
		// The credential was removed while it was being verified.
		if errors.Is(err, authn.ErrCredentialNotFound) {
			a.Emit(ctx, event.Event{Type: event.TypeLoginFailure, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": st.Method}})

			return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "authentication failed")
		}

		if err != nil {
			return PasswordlessFinishResult{}, NewOAuthErrorFrom(err)
		}
	}

	amr := []string{st.Method}
	if r, ok := authenticator.(authn.Referencer); ok {
		amr = r.AMR()
	}

	sess := &session.Session{
		UserID:        info.ID,
		ClientID:      cl.ID,
		Scope:         clientScope(cl, info.Scope),
		Authenticator: st.Method,
		CredentialID:  identity.CredentialID,
		AMR:           mergeAMR(amr, info.AMR),
	}

	// A followed link is a browser navigation, so it gets the session cookie and a redirect,
	// never tokens in the page, whatever the client's response mode.
	respond := cookieOnly(cl)
	if in.Link {
		linked := *cl
		linked.ResponseMode = client.ResponseModeRedirect
		respond = &linked
	}

	res, err := a.startSession(ctx, sess, respond, false, jkt, st.ACR, st.ReturnTo, in.BaseURL, in.MountPath)
	if err != nil {
		return PasswordlessFinishResult{}, err
	}

	// A removal that listed the sessions before this one existed could not revoke it.
	if identity.CredentialID != "" && a.authnStore != nil {
		if _, err := a.authnStore.Get(ctx, st.Method, identity.CredentialID); err != nil {
			if rerr := a.sessions.Revoke(ctx, sess.ID); rerr != nil && !errors.Is(rerr, session.ErrNotFound) {
				return PasswordlessFinishResult{}, NewOAuthErrorFrom(rerr)
			}

			if !errors.Is(err, authn.ErrCredentialNotFound) {
				return PasswordlessFinishResult{}, NewOAuthErrorFrom(err)
			}

			a.Emit(ctx, event.Event{Type: event.TypeLoginFailure, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": st.Method}})

			return PasswordlessFinishResult{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "authentication failed")
		}
	}

	a.Emit(ctx, event.Event{Type: event.TypeLoginSuccess, UserID: info.ID, ClientID: cl.ID, IP: in.IP, Detail: map[string]any{"authenticator": st.Method}})

	return PasswordlessFinishResult{Login: res, ClearCookie: a.passwordlessBindingCookie("", -time.Second, in.BaseURL, in.MountPath)}, nil
}

// resolvePasswordlessUser loads the user behind a stored credential, or maps the verified claims
// and hands them to the ExternalUserProvider.
func (a *Auth) resolvePasswordlessUser(ctx context.Context, authenticator authn.Authenticator, cfg *contract.AuthenticatorConfig, cl *client.Client, ip string, identity authn.Identity) (UserInfo, error) {
	if identity.UserID != "" {
		info, err := a.users.GetUser(ctx, identity.UserID)
		if err != nil {
			return UserInfo{}, NewOAuthErrorFrom(err)
		}

		return info, nil
	}

	resolver, ok := a.users.(ExternalUserProvider)
	if !ok {
		return UserInfo{}, NewOAuthErrorFrom(errors.New("passwordless sign-in requires an ExternalUserProvider"))
	}

	// The app-wide ClaimMapping is for external providers, so an authenticator maps its own claims.
	mapper := cfg.ClaimMapper

	if mapper == nil {
		if m, ok := authenticator.(ClaimMapper); ok {
			mapper = m
		} else {
			mapper = ClaimMapperFunc(provider.MapStandardClaims)
		}
	}

	info, err := mapper.MapClaims(ctx, cfg.Name, identity.Claims)
	if err != nil {
		return UserInfo{}, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidGrant, "identity rejected")
	}

	// The authenticator proved these itself, so its verified flags stand.
	for channel, contacts := range info.Contacts {
		for i := range contacts {
			contacts[i].Address = a.NormalizeAddress(channel, contacts[i].Address)
		}
	}

	resolved, err := resolver.FindExternalUser(ctx, cfg.Name, info)

	// A new account follows the client's registration policy and the registration cap.
	if errors.Is(err, ErrUserNotFound) {
		if !cl.RegistrationPolicy.AllowsRegistration() {
			return UserInfo{}, NewOAuthError(http.StatusForbidden, ErrCodeAccessDenied, "no account for this identity")
		}

		if ip != "" {
			ok, retryAfter, err := a.registrations.Allow(ctx, ip)
			if err != nil {
				return UserInfo{}, NewOAuthErrorFrom(err)
			}

			if !ok {
				a.Emit(ctx, event.Event{Type: event.TypeLockout, ClientID: cl.ID, IP: ip, Detail: map[string]any{"key": "register"}})

				return UserInfo{}, NewThrottledError(retryAfter)
			}
		}

		// A create that lost a race finds the account the other sign-in created; only a new account is charged.
		err = a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
			var err error

			if resolved, err = resolver.CreateExternalUser(ctx, cfg.Name, info); err != nil {
				return nil, err
			}

			return []event.Event{{Type: event.TypeUserRegistered, UserID: resolved.ID, ClientID: cl.ID, IP: ip, Detail: map[string]any{"method": cfg.Name}}}, nil
		})
		if err != nil && ip != "" {
			_ = a.registrations.Refund(ctx, ip)
		}

		if errors.Is(err, ErrUserAlreadyExists) {
			found, findErr := resolver.FindExternalUser(ctx, cfg.Name, info)

			switch {
			case findErr == nil:
				resolved = found
				err = nil
			case !errors.Is(findErr, ErrUserNotFound):
				err = findErr
			}
		}
	}

	if err != nil {
		return UserInfo{}, NewOAuthErrorFrom(err)
	}

	resolved.AMR = mergeAMR(resolved.AMR, info.AMR)

	return resolved, nil
}

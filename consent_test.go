package auth

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/consent"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
)

// newConsentAuth builds an Auth with the third-party client "web" and returns its audit events.
func newConsentAuth(t *testing.T) (*Auth, *[]event.Event) {
	t.Helper()

	priv, pub := genTestRSAKeyPair(t)
	cfg := validConfig()
	cfg.Keys = keySetConfig(priv, pub)
	cfg.ConsentURI = "/consent"

	partner := codeClient()
	partner.Name = "Partner"
	partner.TrustLevel = client.TrustLevelThirdParty
	partner.AccessTokenType = client.AccessTokenTypeJWT
	partner.AllowNoPrompt = true

	events := &[]event.Event{}
	a := newGrantsTestAuth(t, cfg, []Option{
		ConsentStore(consent.NewMemoryStore()),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { *events = append(*events, e) })),
	}, portalClient(), partner)

	return a, events
}

func partnerRequest(cookie, scope, prompt string) AuthorizeRequest {
	return AuthorizeRequest{
		ResponseType: "code", ClientID: "web", RedirectURI: "https://web.example/callback", Scope: scope, State: "xyz", Nonce: "n1",
		CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256", Prompt: prompt, SessionToken: cookie,
	}
}

// askConsent starts an authorization and returns the handle its consent page is opened with.
func askConsent(t *testing.T, a *Auth, in AuthorizeRequest) string {
	t.Helper()

	res, err := a.Authorize(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))

	handle, ok := strings.CutPrefix(res.Redirect, "/consent?consent=")
	qt.Assert(t, qt.IsTrue(ok), qt.Commentf("%s", res.Redirect))

	return handle
}

// redirectParams returns the query of the redirect back to the client.
func redirectParams(t *testing.T, res AuthorizeResult) url.Values {
	t.Helper()

	qt.Assert(t, qt.IsTrue(strings.HasPrefix(res.Redirect, "https://web.example/callback?")), qt.Commentf("%s", res.Redirect))

	u, err := url.Parse(res.Redirect)
	qt.Assert(t, qt.IsNil(err))

	return u.Query()
}

func redeem(a *Auth, val string) (TokenResult, error) {
	return a.AuthorizationCodeGrant(context.Background(), AuthorizationCodeGrantRequest{
		Credentials: ClientCredentials{ClientID: "web"}, Code: val, RedirectURI: "https://web.example/callback", CodeVerifier: pkceVerifier, BaseURL: "https://issuer.example",
	})
}

func TestConsentApprovedAndRemembered(t *testing.T) {
	ctx := context.Background()
	a, events := newConsentAuth(t)
	cookie := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid profile", ""))

	prompt, err := a.PendingConsent(ctx, cookie, handle)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(prompt.ClientName, "Partner"))
	qt.Check(t, qt.DeepEquals(prompt.Scopes, []ConsentScope{{Name: "openid", Claims: []string{"sub"}}, {Name: "profile", Claims: []string{"name"}}}))

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid", "profile"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	q := redirectParams(t, res)
	qt.Check(t, qt.Equals(q.Get("state"), "xyz"))

	tok, err := redeem(a, q.Get("code"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(tok.Scope, "openid profile"))
	qt.Check(t, qt.IsTrue(tok.IDToken != ""))

	// The client reads what was approved, and its token manages nothing.
	info, err := a.UserInfoClaims(ctx, tok.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.Name, "Alice"))
	qt.Check(t, qt.HasLen(info.Contacts, 0))

	_, err = a.RequireStepUp(ctx, tok.AccessToken, ActionRevokeSession)
	qt.Check(t, qt.ErrorIs(err, ErrFirstPartyRequired))

	granted := (*events)[len(*events)-2]
	qt.Check(t, qt.Equals(granted.Type, event.TypeConsentGranted))
	qt.Check(t, qt.Equals(granted.Detail["scope"], any("openid profile")))

	// The answer is spent, and requests within it no longer ask, even silent ones.
	_, err = a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidRequest))

	for _, prompt := range []string{"", "none"} {
		res, err = a.Authorize(ctx, partnerRequest(cookie, "openid", prompt))
		qt.Assert(t, qt.IsNil(err))

		_, err = redeem(a, redirectParams(t, res).Get("code"))
		qt.Check(t, qt.IsNil(err))
	}

	// prompt=consent asks regardless.
	askConsent(t, a, partnerRequest(cookie, "openid", "consent"))
}

func TestConsentNarrowed(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid profile", ""))

	for name, scopes := range map[string][]string{"wider": {"openid", "email"}, "none": nil, "blank": {" "}} {
		_, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: scopes})
		qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidScope), qt.Commentf("%s", name))
	}

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	tok, err := redeem(a, redirectParams(t, res).Get("code"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(tok.Scope, "openid"))

	info, err := a.UserInfoClaims(ctx, tok.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.Name, ""))

	// The scope left out is asked for again.
	askConsent(t, a, partnerRequest(cookie, "openid profile", ""))
}

func TestConsentMergesWithTheEarlierGrant(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)

	for _, tc := range []struct {
		earlier   []string
		requested string
		approved  []string
		want      []string
	}{
		{[]string{"openid", "email"}, "openid profile", []string{"openid", "profile"}, []string{"openid", "profile", "email"}},
		// Left out when asked again, so withdrawn.
		{[]string{"openid", "profile"}, "openid profile", []string{"openid"}, []string{"openid"}},
	} {
		a.consents = consent.NewMemoryStore()
		qt.Assert(t, qt.IsNil(a.Consent().Grant(ctx, &consent.Grant{ID: "c1", UserID: "u1", ClientID: "web", Scopes: tc.earlier})))

		handle := askConsent(t, a, partnerRequest(cookie, tc.requested, "consent"))
		_, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: tc.approved, Remember: true})
		qt.Assert(t, qt.IsNil(err))

		g, err := a.Consent().Lookup(ctx, "u1", "web")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.DeepEquals(g.Scopes, tc.want))
	}
}

func TestConsentOnce(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}})
	qt.Assert(t, qt.IsNil(err))

	_, err = redeem(a, redirectParams(t, res).Get("code"))
	qt.Check(t, qt.IsNil(err))

	_, err = a.Consent().Lookup(ctx, "u1", "web")
	qt.Check(t, qt.ErrorIs(err, consent.ErrNotFound))

	askConsent(t, a, partnerRequest(cookie, "openid", ""))
}

func TestConsentDenied(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Scopes: []string{"openid"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	q := redirectParams(t, res)
	qt.Check(t, qt.Equals(q.Get("error"), "access_denied"))
	qt.Check(t, qt.Equals(q.Get("state"), "xyz"))
	qt.Check(t, qt.Equals(q.Get("code"), ""))

	_, err = a.Consent().Lookup(ctx, "u1", "web")
	qt.Check(t, qt.ErrorIs(err, consent.ErrNotFound))
}

func TestConsentBelongsToItsSession(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	other := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))

	for tok, want := range map[string]ErrorCode{other: ErrCodeInvalidRequest, "": ErrCodeLoginRequired, "junk": ErrCodeInvalidToken} {
		_, err := a.PendingConsent(ctx, tok, handle)
		qt.Check(t, qt.Equals(oauthErrorCode(t, err), want))

		_, err = a.ResolveConsent(ctx, ConsentDecision{SessionToken: tok, Consent: handle, Approve: true, Scopes: []string{"openid"}})
		qt.Check(t, qt.Equals(oauthErrorCode(t, err), want))
	}

	// The attempts did not spend the request.
	_, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}})
	qt.Check(t, qt.IsNil(err))
}

func TestConsentRevokedBeforeRedemption(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)

	qt.Assert(t, qt.IsNil(a.Consent().Grant(ctx, &consent.Grant{ID: "c1", UserID: "u1", ClientID: "web", Scopes: []string{"openid"}, GrantedAt: time.Now()})))

	res, err := a.Authorize(ctx, partnerRequest(cookie, "openid", ""))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(a.Consent().Revoke(ctx, "u1", "web")))

	_, err = redeem(a, redirectParams(t, res).Get("code"))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))

	askConsent(t, a, partnerRequest(cookie, "openid", ""))
}

func TestConsentSurvivesForcedLogin(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)

	in := partnerRequest(cookie, "openid", "login")
	in.MaxAge = "60"
	handle := askConsent(t, a, in)

	// The user reads the page for a while.
	_, sess, err := a.IntrospectToken(ctx, cookie)
	qt.Assert(t, qt.IsNil(err))

	sess.AuthTime = time.Now().Add(-10 * time.Minute)
	sess.LoggedInAt = sess.AuthTime
	qt.Assert(t, qt.IsNil(a.Sessions().Update(ctx, sess)))

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(redirectParams(t, res).Get("code") != ""))
}

// approve answers a pending consent request and returns the code.
func approve(t *testing.T, a *Auth, cookie, handle string, remember bool, scopes ...string) string {
	t.Helper()

	res, err := a.ResolveConsent(context.Background(), ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: scopes, Remember: remember})
	qt.Assert(t, qt.IsNil(err))

	return redirectParams(t, res).Get("code")
}

func TestTokenFollowsTheConsent(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)

	all := []string{"openid", "profile"}

	for name, tc := range map[string]struct {
		once   bool
		change func(g *consent.Grant)
		ok     bool
	}{
		"still granted":         {false, nil, true},
		"revoked":               {false, func(g *consent.Grant) { g.RevokedAt = &past }, false},
		"expired":               {false, func(g *consent.Grant) { g.ExpiresAt = &past }, false},
		"narrowed":              {false, func(g *consent.Grant) { g.Scopes = []string{"openid"} }, false},
		"extended":              {false, func(g *consent.Grant) { g.Scopes = []string{"openid", "profile", "email"} }, true},
		"replaced":              {false, func(g *consent.Grant) { g.ID = "other" }, false},
		"once":                  {true, nil, true},
		"once, client revoked":  {true, func(g *consent.Grant) { g.RevokedAt = &past }, false},
		"once, others narrowed": {true, func(g *consent.Grant) { g.Scopes = nil }, true},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := newConsentAuth(t)
			cookie := login(t, a)

			if tc.once {
				qt.Assert(t, qt.IsNil(a.Consent().Grant(ctx, &consent.Grant{ID: "c1", UserID: "u1", ClientID: "web", Scopes: []string{"openid"}})))
			}

			val := approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid profile", "")), !tc.once, all...)
			unused := approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid profile", "consent")), !tc.once, all...)

			tok, err := redeem(a, val)
			qt.Assert(t, qt.IsNil(err))

			if tc.change != nil {
				g, err := a.Consent().Lookup(ctx, "u1", "web")
				qt.Assert(t, qt.IsNil(err))
				tc.change(g)
				qt.Assert(t, qt.IsNil(a.Consent().Grant(ctx, g)))
			}

			_, err = a.UserInfoClaims(ctx, tok.AccessToken)
			_, _, validated := a.ValidateJWTAccessToken(ctx, tok.AccessToken)
			_, redeemed := redeem(a, unused)

			if tc.ok {
				qt.Check(t, qt.IsNil(err))
				qt.Check(t, qt.IsNil(validated))
				qt.Check(t, qt.IsNil(redeemed))
			} else {
				qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidToken))
				qt.Check(t, qt.Equals(oauthErrorCode(t, validated), ErrCodeInvalidToken))
				qt.Check(t, qt.Equals(oauthErrorCode(t, redeemed), ErrCodeInvalidGrant))
			}
		})
	}
}

func TestIntrospectionFollowsTheConsent(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	registry, _ := a.Clients().(*client.MemoryRegistry)
	registry.Add(serviceClient(t, "s3cret"))

	cookie := login(t, a)
	tok, err := redeem(a, approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid", "")), true, "openid"))
	qt.Assert(t, qt.IsNil(err))

	for _, want := range []bool{true, false} {
		res, err := a.Introspect(ctx, IntrospectRequest{Credentials: ClientCredentials{ClientID: "svc", Secret: "s3cret"}, Token: tok.AccessToken})
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(res.Active, want))

		_ = a.Consent().Revoke(ctx, "u1", "web")
	}
}

// revokingStore revokes the grant between its lookup and its replacement.
type revokingStore struct {
	consent.Store
	armed bool
}

func (s *revokingStore) Grant(ctx context.Context, g *consent.Grant) error {
	if s.armed {
		s.armed = false
		_ = s.Revoke(ctx, g.UserID, g.ClientID)
	}

	return s.Store.Grant(ctx, g)
}

func TestConsentRevokedDuringApproval(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	store := &revokingStore{Store: a.consents}
	a.consents = store

	qt.Assert(t, qt.IsNil(store.Grant(ctx, &consent.Grant{ID: "c1", UserID: "u1", ClientID: "web", Scopes: []string{"email"}})))

	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))
	store.armed = true

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	handle, ok := strings.CutPrefix(res.Redirect, "/consent?consent=")
	qt.Assert(t, qt.IsTrue(ok), qt.Commentf("%s", res.Redirect))
	approve(t, a, cookie, handle, true, "openid")

	g, err := store.Lookup(ctx, "u1", "web")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(g.Scopes, []string{"openid"}))
	qt.Check(t, qt.Not(qt.Equals(g.ID, "c1")))
}

func TestAuthorizeRefusesThirdPartySession(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	registry, _ := a.Clients().(*client.MemoryRegistry)
	cookie := login(t, a)
	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))

	spa := portalClient()
	spa.TrustLevel = client.TrustLevelThirdParty
	registry.Add(spa)

	_, err := a.Authorize(ctx, partnerRequest(cookie, "openid", ""))
	qt.Check(t, qt.ErrorIs(err, ErrLoginRequired))

	// Nor does it answer a request from before.
	_, err = a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}, Remember: true})
	qt.Check(t, qt.ErrorIs(err, ErrLoginRequired))

	_, err = a.Consent().Lookup(ctx, "u1", "web")
	qt.Check(t, qt.ErrorIs(err, consent.ErrNotFound))
}

func TestReleasedContextOfThirdPartySession(t *testing.T) {
	cl := &client.Client{ID: "web", TrustLevel: client.TrustLevelThirdParty, ContextClaims: []string{"org"}}
	sess := &session.Session{ClientID: "web", Context: map[string]any{"org": "acme", "salary": "1"}}

	qt.Check(t, qt.DeepEquals(releasedContext(sess, cl), map[string]any{"org": "acme"}))
}

func TestUserInfoRefusesCodeTokensFromBeforeThirdParty(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	registry, _ := a.Clients().(*client.MemoryRegistry)

	web := codeClient()
	web.AccessTokenType = client.AccessTokenTypeJWT
	registry.Add(web)

	res, err := a.Authorize(ctx, partnerRequest(login(t, a), "openid", ""))
	qt.Assert(t, qt.IsNil(err))

	tok, err := redeem(a, redirectParams(t, res).Get("code"))
	qt.Assert(t, qt.IsNil(err))

	partner := *web
	partner.TrustLevel = client.TrustLevelThirdParty
	registry.Add(&partner)

	_, err = a.UserInfoClaims(ctx, tok.AccessToken)
	qt.Check(t, qt.ErrorIs(err, ErrThirdPartyClient))
}

func TestUserInfoRefusesTokensFromBeforeThirdParty(t *testing.T) {
	a, _ := newConsentAuth(t)
	registry, _ := a.Clients().(*client.MemoryRegistry)

	for name, typ := range map[string]client.AccessTokenType{"opaque": client.AccessTokenTypeIntrospect, "jwt": client.AccessTokenTypeJWT} {
		spa := portalClient()
		spa.AccessTokenType = typ
		registry.Add(spa)

		res, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
		qt.Assert(t, qt.IsNil(err))

		spa.TrustLevel = client.TrustLevelThirdParty
		registry.Add(spa)

		_, err = a.UserInfoClaims(context.Background(), res.AccessToken)
		qt.Check(t, qt.ErrorIs(err, ErrThirdPartyClient), qt.Commentf("%s", name))
	}
}

func TestConsentNarrowedBeforeRedemption(t *testing.T) {
	a, _ := newConsentAuth(t)
	cookie := login(t, a)
	first := approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid profile", "")), true, "openid", "profile")

	qt.Assert(t, qt.IsNil(a.Consent().Revoke(context.Background(), "u1", "web")))

	second := approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid profile", "")), true, "openid")

	_, err := redeem(a, first)
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))

	_, err = redeem(a, second)
	qt.Check(t, qt.IsNil(err))
}

func TestConsentKeepsTheEarlierExpiry(t *testing.T) {
	ctx := context.Background()
	expires := time.Now().Add(time.Hour)

	for name, tc := range map[string]struct {
		earlier string
		want    *time.Time
	}{
		"scope carried over": {"email", &expires},
		"all asked again":    {"openid", nil},
	} {
		a, _ := newConsentAuth(t)
		cookie := login(t, a)

		qt.Assert(t, qt.IsNil(a.Consent().Grant(ctx, &consent.Grant{ID: "c1", UserID: "u1", ClientID: "web", Scopes: []string{tc.earlier}, ExpiresAt: &expires})))
		approve(t, a, cookie, askConsent(t, a, partnerRequest(cookie, "openid profile", "")), true, "openid", "profile")

		g, err := a.Consent().Lookup(ctx, "u1", "web")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(g.ExpiresAt == nil, tc.want == nil), qt.Commentf("%s", name))

		if g.ExpiresAt != nil && tc.want != nil {
			qt.Check(t, qt.IsTrue(g.ExpiresAt.Equal(*tc.want)))
		}
	}
}

func TestConsentCoversContextClaims(t *testing.T) {
	ctx := context.Background()
	a, _ := newConsentAuth(t)
	registry, _ := a.Clients().(*client.MemoryRegistry)
	cookie := login(t, a)

	release := func(names ...string) {
		cl, err := registry.GetClient(ctx, "web")
		qt.Assert(t, qt.IsNil(err))

		c := *cl
		c.ContextClaims = names
		registry.Add(&c)
	}

	// Values not set yet, and only names that can be released, are part of the question.
	release("org", "sub")

	handle := askConsent(t, a, partnerRequest(cookie, "openid", ""))
	prompt, err := a.PendingConsent(ctx, cookie, handle)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(prompt.ContextClaims, []string{"org"}))

	// The client is allowed more while the user decides, so the answer does not count.
	release("org", "unit")

	res, err := a.ResolveConsent(ctx, ConsentDecision{SessionToken: cookie, Consent: handle, Approve: true, Scopes: []string{"openid"}, Remember: true})
	qt.Assert(t, qt.IsNil(err))

	handle, ok := strings.CutPrefix(res.Redirect, "/consent?consent=")
	qt.Assert(t, qt.IsTrue(ok), qt.Commentf("%s", res.Redirect))

	first := approve(t, a, cookie, handle, true, "openid")

	g, err := a.Consent().Lookup(ctx, "u1", "web")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(g.ContextClaims, []string{"org", "unit"}))

	_, sess, err := a.IntrospectToken(ctx, cookie)
	qt.Assert(t, qt.IsNil(err))

	sess.Context = map[string]any{"org": "acme", "unit": "hr", "salary": "1"}
	qt.Assert(t, qt.IsNil(a.Sessions().Update(ctx, sess)))

	// What is added after the approval is neither released nor assumed approved.
	release("org", "unit", "salary")

	tok, err := redeem(a, first)
	qt.Assert(t, qt.IsNil(err))

	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(tok.IDToken, claims)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(claims["org"], any("acme")))
	qt.Check(t, qt.IsNil(claims["salary"]))

	info, err := a.UserInfoClaims(ctx, tok.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(info.Context, map[string]any{"org": "acme", "unit": "hr"}))

	askConsent(t, a, partnerRequest(cookie, "openid", ""))
}

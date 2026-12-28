package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/authn/maglink"
	"azugo.io/auth/client"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
)

// linkMailer hands each sent link to the test.
type linkMailer chan maglink.Message

func (m linkMailer) Send(_ context.Context, msg maglink.Message) error {
	m <- msg

	return nil
}

func (m linkMailer) next(t *testing.T) maglink.Message {
	t.Helper()

	select {
	case msg := <-m:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("no link was sent")

		return maglink.Message{}
	}
}

// challengeAuthenticator accepts the response "ok" for the user named in the hint.
type challengeAuthenticator struct{}

func (challengeAuthenticator) Begin(_ context.Context, flow *authn.Flow) (authn.Challenge, error) {
	return authn.Challenge{Data: map[string]any{"nonce": "n"}, State: map[string]any{"user": flow.Hint}}, nil
}

func (challengeAuthenticator) Finish(_ context.Context, _ *authn.Flow, state, response map[string]any) (authn.Identity, error) {
	if response["answer"] != "ok" {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	user, _ := state["user"].(string)

	return authn.Identity{UserID: user}, nil
}

// passwordlessClient is portalClient also allowed both test authenticators.
func passwordlessClient() *client.Client {
	cl := portalClient()
	cl.AllowedAuthMethods = []string{client.AuthMethodPassword, "email", "email2", "card"}

	return cl
}

func newPasswordlessTestAuth(t *testing.T, cfg *Configuration, cl *client.Client, opts ...Option) (*Auth, linkMailer) {
	t.Helper()

	mailer := make(linkMailer, 10)

	if cfg == nil {
		cfg = validConfig()
	}

	users := extTestUsers{fakeUsers{
		users:     map[string]UserInfo{"alice": {ID: "u1", Name: "Alice", Scope: "openid"}},
		passwords: map[string]string{"alice": "secret123"},
	}}

	opts = append(opts, AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{
		"email":  maglink.New(mailer),
		"email2": maglink.New(mailer),
		"card":   challengeAuthenticator{},
	})))

	a, err := New(newApp(t), cfg, users, session.NewMemoryStore(), client.NewMemoryRegistry(cl), opts...)
	qt.Assert(t, qt.IsNil(err))

	return a, mailer
}

// beginLink starts a magic-link sign-in and returns the mailed link's state, token and binding.
func beginLink(t *testing.T, a *Auth, mailer linkMailer, in PasswordlessBeginRequest) (state, token, binding string) {
	t.Helper()

	res, err := a.BeginPasswordless(context.Background(), in)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Interaction, authn.InteractionLink))
	qt.Assert(t, qt.IsNotNil(res.Cookie))

	msg := mailer.next(t)
	qt.Check(t, qt.Equals(msg.State, res.State))

	u, err := url.Parse(msg.URL)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(u.Scheme+"://"+u.Host+u.Path, "https://issuer.example/authn/email/finish"))
	qt.Check(t, qt.Equals(u.Query().Get("state"), res.State))
	qt.Check(t, qt.Equals(u.Query().Get("token"), msg.Token))

	return res.State, msg.Token, res.Cookie.Value
}

func TestPasswordlessMagicLink(t *testing.T) {
	a, mailer := newPasswordlessTestAuth(t, nil, passwordlessClient())
	ctx := context.Background()

	state, token, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "Alice@Example.com", BaseURL: "https://issuer.example", MountPath: "/auth"})

	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(res.Login.Status, session.StatusActive))
	qt.Check(t, qt.IsNotNil(res.ClearCookie))

	// The link is a browser navigation: a JSON-mode client gets the session cookie and a
	// redirect, never tokens in the page.
	qt.Check(t, qt.Equals(res.Login.AccessToken, ""))
	qt.Check(t, qt.Equals(res.Login.IDToken, ""))
	qt.Check(t, qt.Equals(res.Login.ReturnTo, "/"))
	qt.Assert(t, qt.IsNotNil(res.Login.Cookie))

	info, sess, err := a.IntrospectToken(ctx, res.Login.Cookie.Value)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "local-alice@example.com"))
	qt.Check(t, qt.Equals(sess.Authenticator, "email"))
	qt.Check(t, qt.DeepEquals(sess.AMR, []string{maglink.AMR}))

	// The link is single use.
	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Check(t, qt.ErrorMatches(err, ".*invalid state"))
}

func TestPasswordlessIgnoresProviderClaimMapping(t *testing.T) {
	rejectAll := ClaimMapperFunc(func(context.Context, string, map[string]any) (UserInfo, error) {
		return UserInfo{}, errors.New("not an external provider")
	})

	a, mailer := newPasswordlessTestAuth(t, nil, passwordlessClient(), ClaimMapping(rejectAll))
	ctx := context.Background()

	state, token, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"})

	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Login.Status, session.StatusActive))
}

func TestPasswordlessBrowserKeepsBinding(t *testing.T) {
	a, mailer := newPasswordlessTestAuth(t, nil, passwordlessClient())
	ctx := context.Background()

	state1, token1, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"})

	// A resend from the same browser keeps its binding, so the first link still works.
	_, _, binding2 := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com", Binding: binding})
	qt.Check(t, qt.Equals(binding2, binding))

	_, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state1, Link: true, Response: map[string]any{"token": token1}, Binding: binding})
	qt.Check(t, qt.IsNil(err))

	// A malformed binding is replaced.
	for _, bad := range []string{"short", "not base64 at all!!", binding + "x"} {
		_, _, fresh := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com", Binding: bad})
		qt.Check(t, qt.Not(qt.Equals(fresh, bad)))
		qt.Check(t, qt.Not(qt.Equals(fresh, binding)))
	}
}

func TestPasswordlessFlowIsBoundAndSingleUse(t *testing.T) {
	a, mailer := newPasswordlessTestAuth(t, nil, passwordlessClient())
	ctx := context.Background()
	begin := PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"}

	// Another browser, a prefetch without the binding or another method cannot complete it, nor spend it.
	state, token, binding := beginLink(t, a, mailer, begin)

	for _, other := range []string{"other", ""} {
		_, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: other})
		qt.Check(t, qt.ErrorMatches(err, ".*invalid state"))
	}

	_, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: state, Response: map[string]any{"token": token}, Binding: binding})
	qt.Check(t, qt.ErrorMatches(err, ".*invalid state"))

	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Check(t, qt.IsNil(err))

	// A finished flow cannot be used again.
	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Check(t, qt.ErrorMatches(err, ".*invalid state"))

	// A wrong token fails the sign-in and spends the flow.
	state, token, binding = beginLink(t, a, mailer, begin)

	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": "wrong"}, Binding: binding})
	qt.Check(t, qt.ErrorMatches(err, ".*authentication failed"))

	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding})
	qt.Check(t, qt.ErrorMatches(err, ".*invalid state"))
}

func TestPasswordlessBeginChecks(t *testing.T) {
	cl := portalClient()
	cl.AllowedAuthMethods = []string{client.AuthMethodPassword, "email"}

	a, _ := newPasswordlessTestAuth(t, nil, cl)
	ctx := context.Background()

	_, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "nope", ClientID: "spa"})
	qt.Check(t, qt.ErrorIs(err, authn.ErrUnknownMethod))

	_, err = a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "card", ClientID: "spa", Hint: "u1"})
	qt.Check(t, qt.ErrorMatches(err, ".*not allowed to use this authentication method"))

	for _, hint := range []string{"", "not an address", "Alice <alice@example.com>"} {
		_, err = a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: hint})
		qt.Check(t, qt.ErrorIs(err, authn.ErrInvalidHint), qt.Commentf("hint %q", hint))
	}
}

func TestPasswordlessCapsMessagesPerAddress(t *testing.T) {
	a, mailer := newPasswordlessTestAuth(t, nil, passwordlessClient())
	ctx := context.Background()

	for range a.Config().Throttle.AuthenticatorSendMax {
		_, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"})
		qt.Assert(t, qt.IsNil(err))
		mailer.next(t)
	}

	_, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "ALICE@example.com"})
	qt.Check(t, qt.ErrorMatches(err, ".*too many attempts"))

	// Another method mailing the same address shares the cap.
	_, err = a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email2", ClientID: "spa", Hint: "alice@example.com"})
	qt.Check(t, qt.ErrorMatches(err, ".*too many attempts"))

	// Another address is not affected.
	_, err = a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "bob@example.com"})
	qt.Check(t, qt.IsNil(err))
}

func TestPasswordlessConfidentialClientGetsNoTokens(t *testing.T) {
	a, _ := newPasswordlessTestAuth(t, nil, bffClient(t, "s3cret"))
	ctx := context.Background()

	begin, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "card", ClientID: "bff", Hint: "u1"})
	qt.Assert(t, qt.IsNil(err))

	// The finish never proved the client, so it answers with the session cookie only.
	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: begin.State, Response: map[string]any{"answer": "ok"}, Binding: begin.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Login.AccessToken, ""))
	qt.Check(t, qt.Equals(res.Login.IDToken, ""))
	qt.Assert(t, qt.IsNotNil(res.Login.Cookie))
}

func TestPasswordlessAmbiguousClientFailsClosed(t *testing.T) {
	// A secret and a key without a declared method: the client can never authenticate.
	cl := bffClient(t, "s3cret")
	cl.PublicKey = "unused"
	cl.TokenEndpointAuthMethod = ""

	a, _ := newPasswordlessTestAuth(t, nil, cl)
	ctx := context.Background()

	begin, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "card", ClientID: "bff", Hint: "u1"})
	qt.Assert(t, qt.IsNil(err))

	// It holds credentials, so a sign-in gets the cookie only and the cookie alone yields no tokens.
	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: begin.State, Response: map[string]any{"answer": "ok"}, Binding: begin.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Login.AccessToken, ""))

	_, err = a.Refresh(ctx, RefreshRequest{Token: res.Login.Cookie.Value})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidClient))
}

// pushAuthenticator sends a prompt without an address hint.
type pushAuthenticator struct {
	challengeAuthenticator
}

type pushDelivery struct{}

func (pushDelivery) Send(context.Context, contract.DeliveryOrigin) error {
	return nil
}

func (pushAuthenticator) Begin(context.Context, *authn.Flow) (authn.Challenge, error) {
	return authn.Challenge{Delivery: pushDelivery{}}, nil
}

func TestPasswordlessHintlessSendsShareNoCap(t *testing.T) {
	cl := passwordlessClient()
	cl.AllowedAuthMethods = append(cl.AllowedAuthMethods, "push")

	a, err := New(newApp(t), validConfig(), extTestUsers{fakeUsers{users: map[string]UserInfo{}}}, session.NewMemoryStore(), client.NewMemoryRegistry(cl), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"push": pushAuthenticator{}})))
	qt.Assert(t, qt.IsNil(err))

	// Without an address there is no mailbox to protect, so callers do not exhaust one shared cap.
	for range a.Config().Throttle.AuthenticatorSendMax + 2 {
		_, err := a.BeginPasswordless(context.Background(), PasswordlessBeginRequest{Method: "push", ClientID: "spa"})
		qt.Check(t, qt.IsNil(err))
	}
}

func TestPasswordlessBindingCookieSameSite(t *testing.T) {
	for configured, want := range map[string]azugo.CookieSameSite{"strict": azugo.CookieSameSiteLax, "lax": azugo.CookieSameSiteLax, "none": azugo.CookieSameSiteNone} {
		cfg := validConfig()
		cfg.SameSite = configured

		a, mailer := newPasswordlessTestAuth(t, cfg, passwordlessClient())

		// A strict cookie would miss the mailed link's navigation; a looser one is kept for trusted cross-site origins.
		begin, err := a.BeginPasswordless(context.Background(), PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"})
		qt.Assert(t, qt.IsNil(err))
		mailer.next(t)
		qt.Check(t, qt.Equals(begin.Cookie.SameSite, want), qt.Commentf("configured %q", configured))
	}
}

func TestPasswordlessNormalizesAddressOnce(t *testing.T) {
	// The app treats +tags as one mailbox.
	dropTags := AddressNormalizerFunc(func(channel, address string) string {
		address = DefaultAddressNormalizer.Normalize(channel, address)
		local, domain, ok := strings.Cut(address, "@")
		if !ok {
			return address
		}

		local, _, _ = strings.Cut(local, "+")

		return local + "@" + domain
	})

	cfg := validConfig()
	cfg.Throttle.AuthenticatorSendMax = 1

	a, mailer := newPasswordlessTestAuth(t, cfg, passwordlessClient(), AddressNormalization(dropTags))
	ctx := context.Background()

	res, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "Alice+news@Example.com"})
	qt.Assert(t, qt.IsNil(err))

	msg := mailer.next(t)
	qt.Check(t, qt.Equals(msg.Address, "alice@example.com"))

	fin, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: res.State, Link: true, Response: map[string]any{"token": msg.Token}, Binding: res.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	info, _, err := a.IntrospectToken(ctx, fin.Login.Cookie.Value)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "local-alice@example.com"))

	// Another spelling of the same mailbox shares its send cap.
	_, err = a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice+other@example.com"})
	qt.Check(t, qt.ErrorMatches(err, ".*too many attempts"))
}

func TestPasswordlessRefundsStartWhenNoFlowOpens(t *testing.T) {
	cfg := validConfig()
	cfg.Throttle.ExternalStartMax = 2
	cfg.Throttle.AuthenticatorSendMax = 1

	a, mailer := newPasswordlessTestAuth(t, cfg, passwordlessClient())
	ctx := context.Background()
	begin := func(hint string) error {
		_, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: hint, IP: "198.51.100.7"})

		return err
	}

	// Mistyped addresses do not spend the caller's start budget.
	for range 3 {
		qt.Check(t, qt.ErrorIs(begin("not an address"), authn.ErrInvalidHint))
	}

	qt.Assert(t, qt.IsNil(begin("alice@example.com")))
	mailer.next(t)

	// Nor does a begin refused by the per-address cap.
	qt.Check(t, qt.ErrorMatches(begin("alice@example.com"), ".*too many attempts"))

	qt.Assert(t, qt.IsNil(begin("bob@example.com")))
	mailer.next(t)

	// Two opened flows spent it.
	qt.Check(t, qt.ErrorMatches(begin("carol@example.com"), ".*too many attempts"))
}

func TestPasswordlessThrottleKeepsFlow(t *testing.T) {
	cfg := validConfig()
	cfg.Throttle.Enabled = true
	cfg.Throttle.MaxAttempts = 2
	cfg.Throttle.Window = time.Minute
	cfg.Throttle.LockoutTTL = time.Minute

	a, mailer := newPasswordlessTestAuth(t, cfg, passwordlessClient())
	ctx := context.Background()
	begin := PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "alice@example.com"}

	// Wrong tokens lock the source out.
	for range 2 {
		state, _, binding := beginLink(t, a, mailer, begin)

		_, _ = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": "wrong"}, Binding: binding, IP: "198.51.100.7"})
	}

	// A valid link refused by the lockout is not spent.
	state, token, binding := beginLink(t, a, mailer, begin)

	_, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding, IP: "198.51.100.7"})
	qt.Check(t, qt.ErrorMatches(err, ".*too many attempts"))

	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding, IP: "203.0.113.9"})
	qt.Check(t, qt.IsNil(err))
}

// mailboxUsers knows only alice@example.com and records the accounts it creates.
type mailboxUsers struct {
	extTestUsers

	created *[]string
}

func (u mailboxUsers) FindExternalUser(_ context.Context, _ string, info UserInfo) (UserInfo, error) {
	if info.ID != "alice@example.com" {
		return UserInfo{}, ErrUserNotFound
	}

	return UserInfo{ID: "local-alice", Scope: "openid"}, nil
}

func (u mailboxUsers) CreateExternalUser(_ context.Context, _ string, info UserInfo) (UserInfo, error) {
	*u.created = append(*u.created, info.ID)

	return UserInfo{ID: "local-new-" + info.ID, Scope: "openid"}, nil
}

func TestPasswordlessFollowsRegistrationPolicy(t *testing.T) {
	for policy, registers := range map[client.RegistrationPolicy]bool{client.RegistrationPolicyDisabled: false, "sign-in": false, client.RegistrationPolicyRequireLogin: true, client.RegistrationPolicySignIn: true} {
		cl := passwordlessClient()
		cl.RegistrationPolicy = policy

		cfg := validConfig()
		cfg.Throttle.RegistrationMax = 1

		var created []string

		var registered []event.Event

		mailer := make(linkMailer, 10)
		users := mailboxUsers{extTestUsers: extTestUsers{fakeUsers{users: map[string]UserInfo{}}}, created: &created}
		sink := Events(event.SinkFunc(func(_ context.Context, e event.Event) {
			if e.Type == event.TypeUserRegistered {
				registered = append(registered, e)
			}
		}))

		a, err := New(newApp(t), cfg, users, session.NewMemoryStore(), client.NewMemoryRegistry(cl), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})), sink)
		qt.Assert(t, qt.IsNil(err))

		ctx := context.Background()
		finish := func(hint string) error {
			state, token, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: hint, BaseURL: "https://issuer.example"})

			_, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding, IP: "198.51.100.7"})

			return err
		}

		// An existing account signs in whatever the policy.
		qt.Check(t, qt.IsNil(finish("alice@example.com")), qt.Commentf("policy %q", policy))

		// No policy, or one that is not known, creates nothing.
		if !registers {
			qt.Check(t, qt.ErrorMatches(finish("bob@example.com"), ".*no account for this identity"), qt.Commentf("policy %q", policy))
			qt.Check(t, qt.HasLen(created, 0))

			continue
		}

		// A new address registers, charged to the registration cap.
		qt.Check(t, qt.IsNil(finish("bob@example.com")))
		qt.Check(t, qt.ErrorMatches(finish("carol@example.com"), ".*too many attempts"))
		qt.Check(t, qt.DeepEquals(created, []string{"bob@example.com"}))

		// The new account is audited like a /register one.
		qt.Assert(t, qt.HasLen(registered, 1))
		qt.Check(t, qt.Equals(registered[0].UserID, "local-new-bob@example.com"))
		qt.Check(t, qt.Equals(registered[0].ClientID, "spa"))
		qt.Check(t, qt.Equals(registered[0].Detail["method"], any("email")))
	}
}

func TestPasswordlessRaceRefundsRegistration(t *testing.T) {
	cl := passwordlessClient()
	cl.RegistrationPolicy = client.RegistrationPolicySignIn

	cfg := validConfig()
	cfg.Throttle.RegistrationMax = 1

	finds := 0
	mailer := make(linkMailer, 10)
	users := conflictUsers{extTestUsers: extTestUsers{fakeUsers{users: map[string]UserInfo{}}}, finds: &finds, created: ErrUserAlreadyExists}

	a, err := New(newApp(t), cfg, users, session.NewMemoryStore(), client.NewMemoryRegistry(cl), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	qt.Assert(t, qt.IsNil(err))

	// Each sign-in loses the race to create and signs in to the account found; neither is charged.
	for _, hint := range []string{"bob@example.com", "carol@example.com"} {
		finds = 0
		state, token, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: hint})

		_, err := a.FinishPasswordless(context.Background(), PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding, IP: "198.51.100.7"})
		qt.Check(t, qt.IsNil(err), qt.Commentf("hint %q", hint))
	}

	// A store failure on the find after the conflict is reported, not hidden behind the conflict.
	boom := errors.New("boom")
	finds = 0
	a.users = conflictUsers{extTestUsers: users.extTestUsers, finds: &finds, created: ErrUserAlreadyExists, findErr: boom}
	state, token, binding := beginLink(t, a, mailer, PasswordlessBeginRequest{Method: "email", ClientID: "spa", Hint: "dave@example.com"})

	_, err = a.FinishPasswordless(context.Background(), PasswordlessFinishRequest{Method: "email", State: state, Link: true, Response: map[string]any{"token": token}, Binding: binding, IP: "198.51.100.7"})
	qt.Check(t, qt.ErrorIs(err, boom))
}

// ownRegistry is an application-written registry with one claim-based authenticator.
type ownRegistry struct{}

func (ownRegistry) Get(_ context.Context, name string) (authn.Authenticator, *contract.AuthenticatorConfig, error) {
	if name != "own" {
		return nil, nil, authn.ErrUnknownMethod
	}

	return maglink.New(make(linkMailer, 1)), &contract.AuthenticatorConfig{Name: "own"}, nil
}

func (ownRegistry) Names(context.Context) ([]string, error) {
	return []string{"own"}, nil
}

func TestPasswordlessAuthenticatorsRequireExternalUserProvider(t *testing.T) {
	plain := fakeUsers{users: map[string]UserInfo{}}

	cfg := validConfig()
	cfg.Authenticators = []contract.AuthenticatorConfig{{Name: "email", Driver: "maglink"}}

	_, err := New(newApp(t), cfg, plain, session.NewMemoryStore(), client.NewMemoryRegistry(passwordlessClient()))
	qt.Check(t, qt.ErrorMatches(err, ".*requires a user provider implementing ExternalUserProvider"))

	// Authenticators registered in code are held to the same rule.
	_, err = New(newApp(t), validConfig(), plain, session.NewMemoryStore(), client.NewMemoryRegistry(passwordlessClient()), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(make(linkMailer, 1))})))
	qt.Check(t, qt.ErrorMatches(err, ".*requires a user provider implementing ExternalUserProvider"))

	// A registry of the application's own is listed and held to it as well.
	_, err = New(newApp(t), validConfig(), plain, session.NewMemoryStore(), client.NewMemoryRegistry(passwordlessClient()), AuthenticatorRegistry(ownRegistry{}))
	qt.Check(t, qt.ErrorMatches(err, `passwordless authenticator "own" requires a user provider implementing ExternalUserProvider`))

	// One that signs in with enrolled credentials resolves no claims, so it needs none.
	_, err = New(newApp(t), validConfig(), plain, session.NewMemoryStore(), client.NewMemoryRegistry(passwordlessClient()), AuthenticatorStore(authn.NewMemoryStore()), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &keyAuthenticator{}})))
	qt.Check(t, qt.IsNil(err))
}

func TestPasswordlessChallenge(t *testing.T) {
	a, _ := newPasswordlessTestAuth(t, nil, passwordlessClient())
	ctx := context.Background()

	begin, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "card", ClientID: "spa", Hint: "u1"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(begin.Interaction, authn.InteractionChallenge))
	qt.Check(t, qt.DeepEquals(begin.Data, map[string]any{"nonce": "n"}))

	// A challenge method cannot complete by link, and the refusal leaves the flow usable.
	_, err = a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: begin.State, Link: true, Response: map[string]any{"answer": "ok"}, Binding: begin.Cookie.Value})
	qt.Check(t, qt.ErrorMatches(err, ".*does not complete by link"))

	// A stored credential's user is loaded directly; the method name is its amr.
	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: begin.State, Response: map[string]any{"answer": "ok"}, Binding: begin.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	info, sess, err := a.IntrospectToken(ctx, res.Login.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "u1"))
	qt.Check(t, qt.DeepEquals(sess.AMR, []string{"card"}))
}

func TestPasswordlessMethodMeetsACRLevel(t *testing.T) {
	cfg := validConfig()
	cfg.ACRLevels = []ACRLevelConfig{
		{Value: "loa1", Level: 1},
		{Value: "loa2", Level: 2, AuthMethods: []string{"card"}},
	}

	a, _ := newPasswordlessTestAuth(t, cfg, passwordlessClient())
	ctx := context.Background()

	begin, err := a.BeginPasswordless(ctx, PasswordlessBeginRequest{Method: "card", ClientID: "spa", Hint: "u1", ACRValues: "loa2"})
	qt.Assert(t, qt.IsNil(err))

	res, err := a.FinishPasswordless(ctx, PasswordlessFinishRequest{Method: "card", State: begin.State, Response: map[string]any{"answer": "ok"}, Binding: begin.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Login.ACR, "loa2"))
}

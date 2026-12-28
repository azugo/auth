package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"azugo.io/auth/authn"
	"azugo.io/auth/authn/passkey"
	"azugo.io/auth/client"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
)

// keyAuthenticator enrolls the key a response names and signs in with an enrolled one.
type keyAuthenticator struct {
	store authn.Store
}

func (*keyAuthenticator) Begin(context.Context, *authn.Flow) (authn.Challenge, error) {
	return authn.Challenge{Data: map[string]any{"nonce": "n"}}, nil
}

func (k *keyAuthenticator) Finish(ctx context.Context, flow *authn.Flow, _, response map[string]any) (authn.Identity, error) {
	key, _ := response["key"].(string)

	c, err := k.store.Get(ctx, flow.Method, key)
	if err != nil {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	return authn.Identity{UserID: c.UserID, CredentialID: c.ID}, nil
}

func (*keyAuthenticator) BeginEnroll(_ context.Context, e *authn.Enrollment) (authn.Challenge, error) {
	return authn.Challenge{Data: map[string]any{"user": e.User.ID}, State: map[string]any{"user": e.User.ID}}, nil
}

func (*keyAuthenticator) FinishEnroll(_ context.Context, e *authn.Enrollment, state, response map[string]any) (*authn.Credential, error) {
	key, _ := response["key"].(string)
	if key == "" || state["user"] != e.User.ID {
		return nil, authn.ErrVerificationFailed
	}

	return &authn.Credential{ID: key, Secret: []byte("pk-" + key)}, nil
}

// credentialClient is portalClient also allowed the test authenticators and one provider.
func credentialClient() *client.Client {
	cl := portalClient()
	cl.AllowedAuthMethods = []string{client.AuthMethodPassword, "key", "card", "corp"}

	return cl
}

// newCredentialTestAuth builds an Auth whose users sign in with a password or an enrolled key.
func newCredentialTestAuth(t *testing.T, cfg *Configuration, opts ...Option) (*Auth, authn.Store, *[]event.Event) {
	t.Helper()

	if cfg == nil {
		cfg = validConfig()
	}

	users := extTestUsers{fakeUsers{
		users:     map[string]UserInfo{"alice": {ID: "u1", Name: "Alice", Scope: "openid"}, "carol": {ID: "u2", Name: "Carol", Scope: "openid"}},
		passwords: map[string]string{"alice": "secret123", "carol": "secret123"},
	}}
	store := authn.NewMemoryStore()
	events := &[]event.Event{}

	opts = append([]Option{
		AuthenticatorStore(store),
		AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &keyAuthenticator{store: store}, "card": challengeAuthenticator{}})),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { *events = append(*events, e) })),
	}, opts...)

	a, err := New(newApp(t), cfg, users, session.NewMemoryStore(), client.NewMemoryRegistry(credentialClient(), &client.Client{
		ID: "plain", GrantTypes: []string{client.GrantTypePassword}, AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}), opts...)
	qt.Assert(t, qt.IsNil(err))

	return a, store, events
}

// enrollKey enrolls key for the caller behind tok.
func enrollKey(t *testing.T, a *Auth, tok, key, label string) PasswordlessCredential {
	t.Helper()

	begin, err := a.BeginPasswordlessEnroll(context.Background(), PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	cred, err := a.FinishPasswordlessEnroll(context.Background(), PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Label: label, Response: map[string]any{"key": key}})
	qt.Assert(t, qt.IsNil(err))

	return cred
}

// signInWithKey signs in with an enrolled key and returns the session token.
func signInWithKey(t *testing.T, a *Auth, key string) (string, error) {
	t.Helper()

	begin, err := a.BeginPasswordless(context.Background(), PasswordlessBeginRequest{Method: "key", ClientID: "spa"})
	qt.Assert(t, qt.IsNil(err))

	res, err := a.FinishPasswordless(context.Background(), PasswordlessFinishRequest{Method: "key", State: begin.State, Response: map[string]any{"key": key}, Binding: begin.Cookie.Value})
	if err != nil {
		return "", err
	}

	return res.Login.Cookie.Value, nil
}

func eventTypes(events []event.Event) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.Type
	}

	return out
}

func TestPasswordlessCredentialLifecycle(t *testing.T) {
	a, store, events := newCredentialTestAuth(t, nil)
	ctx := context.Background()
	tok := login(t, a)

	qt.Check(t, qt.IsTrue(a.StepUpEnabled()))

	begin, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(begin.Data, map[string]any{"user": "u1"}))

	cred, err := a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Label: "laptop", Response: map[string]any{"key": "k1"}})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(cred.ID, "k1"))
	qt.Check(t, qt.Equals(cred.Method, "key"))
	qt.Check(t, qt.Equals(cred.Label, "laptop"))
	qt.Check(t, qt.SliceContains(eventTypes(*events), event.TypeAuthnEnrolled))

	stored, err := store.Get(ctx, "key", "k1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(stored.UserID, "u1"))
	qt.Check(t, qt.DeepEquals(stored.Secret, []byte("pk-k1")))

	// The enrollment is single use.
	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Response: map[string]any{"key": "k9"}})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidRequest))

	// The key signs in without a password, and the session records it.
	keyTok, err := signInWithKey(t, a, "k1")
	qt.Assert(t, qt.IsNil(err))

	info, sess, err := a.IntrospectToken(ctx, keyTok)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "u1"))
	qt.Check(t, qt.Equals(sess.Authenticator, "key"))
	qt.Check(t, qt.Equals(sess.CredentialID, "k1"))

	creds, err := a.OwnPasswordlessCredentials(ctx, tok, "")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(creds, 1))
	qt.Check(t, qt.IsNotNil(creds[0].LastUsedAt))

	creds, err = a.OwnPasswordlessCredentials(ctx, tok, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 0))

	sec, err := a.AccountSecurity(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(sec.Passwordless, 1))
	qt.Check(t, qt.Equals(sec.Passwordless[0].ID, "k1"))

	qt.Assert(t, qt.IsNil(a.RenamePasswordlessCredential(ctx, tok, "key", "k1", "desk")))

	creds, err = a.OwnPasswordlessCredentials(ctx, tok, "key")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(creds[0].Label, "desk"))

	// Removing the key ends the sessions it started, not the caller's own.
	qt.Assert(t, qt.IsNil(a.RevokePasswordlessCredential(ctx, tok, "key", "k1")))
	qt.Check(t, qt.SliceContains(eventTypes(*events), event.TypeAuthnRevoked))

	_, _, err = a.IntrospectToken(ctx, keyTok)
	qt.Check(t, qt.IsNotNil(err))

	_, _, err = a.IntrospectToken(ctx, tok)
	qt.Check(t, qt.IsNil(err))

	_, err = signInWithKey(t, a, "k1")
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))

	qt.Check(t, qt.ErrorIs(a.RevokePasswordlessCredential(ctx, tok, "key", "k1"), authn.ErrCredentialNotFound))
}

func TestPasswordlessCredentialsAreCallerOwned(t *testing.T) {
	a, _, _ := newCredentialTestAuth(t, nil)
	ctx := context.Background()
	alice := login(t, a)

	res, err := a.Login(ctx, LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "carol", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	carol := res.Cookie.Value

	enrollKey(t, a, alice, "k1", "laptop")

	creds, err := a.OwnPasswordlessCredentials(ctx, carol, "")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 0))

	qt.Check(t, qt.ErrorIs(a.RenamePasswordlessCredential(ctx, carol, "key", "k1", "mine"), authn.ErrCredentialNotFound))
	qt.Check(t, qt.ErrorIs(a.RevokePasswordlessCredential(ctx, carol, "key", "k1"), authn.ErrCredentialNotFound))

	// A key already enrolled cannot be enrolled to another account.
	begin, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: carol, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: carol, Method: "key", State: begin.State, Response: map[string]any{"key": "k1"}})
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialExists))

	// An enrollment is finished only by the session that began it.
	begin, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: alice, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: carol, Method: "key", State: begin.State, Response: map[string]any{"key": "k2"}})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidRequest))

	// The refused attempt did not spend it.
	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: alice, Method: "key", State: begin.State, Response: map[string]any{"key": "k2"}})
	qt.Check(t, qt.IsNil(err))
}

func TestPasswordlessEnrollRefusals(t *testing.T) {
	cfg := validConfig()
	cfg.AuthenticatorCredentialMax = 2

	a, _, _ := newCredentialTestAuth(t, cfg)
	ctx := context.Background()
	tok := login(t, a)

	status := func(err error) int {
		oe, ok := errors.AsType[*OAuthError](err)
		qt.Assert(t, qt.IsTrue(ok))

		return oe.StatusCode()
	}

	// An unknown method, and one that signs in without enrolled credentials.
	_, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "nope"})
	qt.Check(t, qt.Equals(status(err), 404))

	_, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "card"})
	qt.Check(t, qt.Equals(status(err), 400))

	// A client that may not sign in with the method.
	res, err := a.Login(ctx, LoginRequest{Credentials: ClientCredentials{ClientID: "plain"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: res.Cookie.Value, Method: "key"})
	qt.Check(t, qt.Equals(status(err), 404))

	_, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: "", Method: "key"})
	qt.Check(t, qt.IsNotNil(err))

	// A response the authenticator rejects spends the enrollment.
	begin, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Response: map[string]any{}})
	qt.Check(t, qt.Equals(status(err), 400))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Response: map[string]any{"key": "k1"}})
	qt.Check(t, qt.Equals(status(err), 400))

	begin, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Label: strings.Repeat("x", 129), Response: map[string]any{"key": "k1"}})
	qt.Check(t, qt.Equals(status(err), 400))

	qt.Check(t, qt.Equals(status(a.RenamePasswordlessCredential(ctx, tok, "key", "k1", strings.Repeat("x", 129))), 400))

	// The cap holds at begin, and again at finish for enrollments opened side by side.
	enrollKey(t, a, tok, "k1", "")

	second, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	enrollKey(t, a, tok, "k2", "")

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: second.State, Response: map[string]any{"key": "k3"}})
	qt.Check(t, qt.Equals(status(err), 409))

	_, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Check(t, qt.Equals(status(err), 409))
}

func TestPasswordlessEnrollHonorsStepUp(t *testing.T) {
	a, _, _ := newCredentialTestAuth(t, nil)
	ctx := context.Background()
	tok := login(t, a)

	enrollKey(t, a, tok, "k1", "")

	// A session long after its login can neither add a key by default ...
	_, sess, err := a.IntrospectToken(ctx, tok)
	qt.Assert(t, qt.IsNil(err))

	sess.AuthTime = time.Now().Add(-time.Hour)
	qt.Assert(t, qt.IsNil(a.Sessions().Update(ctx, sess)))

	_, err = a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInsufficientUserAuthentication))

	// ... nor remove one where the policy asks for more.
	b, _, _ := newCredentialTestAuth(t, nil, StepUp(StepUpPolicyFunc(func(_ context.Context, _ *session.Session, action string) (StepUpRequirement, bool) {
		return StepUpRequirement{MFA: true}, action == ActionRevokeAuthenticator
	})))
	tok = login(t, b)

	enrollKey(t, b, tok, "k1", "")

	err = b.RevokePasswordlessCredential(ctx, tok, "key", "k1")
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInsufficientUserAuthentication))
}

func TestPasswordlessCredentialsNeedAStore(t *testing.T) {
	a := newServiceTestAuth(t, portalClient())
	ctx := context.Background()
	tok := login(t, a)

	qt.Check(t, qt.IsNil(a.Authn()))

	_, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.StatusCode(), 404))

	creds, err := a.PasswordlessCredentials(ctx, "u1", "")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNil(creds))

	sec, err := a.AccountSecurity(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNil(sec.Passwordless))

	_, _, err = a.RevokeCredential(ctx, "u1", "", "key", "k1")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, _, err = a.RevokeAllCredentials(ctx, "u1", "")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))
}

func TestRevokeCredentials(t *testing.T) {
	a, _, _ := newCredentialTestAuth(t, nil)
	ctx := context.Background()
	tok := login(t, a)

	enrollKey(t, a, tok, "k1", "")
	enrollKey(t, a, tok, "k2", "")

	first, err := signInWithKey(t, a, "k1")
	qt.Assert(t, qt.IsNil(err))

	second, err := signInWithKey(t, a, "k2")
	qt.Assert(t, qt.IsNil(err))

	// One key takes only its own sessions with it.
	events, sessions, err := a.RevokeCredential(ctx, "u1", "", "key", "k1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(eventTypes(events), []string{event.TypeAuthnRevoked}))
	qt.Assert(t, qt.HasLen(sessions, 1))

	_, _, err = a.IntrospectToken(ctx, first)
	qt.Check(t, qt.IsNotNil(err))

	_, _, err = a.IntrospectToken(ctx, second)
	qt.Check(t, qt.IsNil(err))

	// A credential of another method under the same ID is not matched.
	_, _, err = a.RevokeCredential(ctx, "u1", "", "card", "k2")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	// An empty method or ID names no credential and removes nothing.
	_, _, err = a.RevokeCredential(ctx, "u1", "", "key", "")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	_, _, err = a.RevokeCredential(ctx, "u1", "", "", "k2")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	_, _, err = a.RevokeCredential(ctx, "u1", "", "", "")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	err = a.RevokePasswordlessCredential(ctx, tok, "key", "")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	creds, err := a.PasswordlessCredentials(ctx, "u1", "")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 1))

	// Every remaining key at once.
	events, sessions, err = a.RevokeAllCredentials(ctx, "u1", "")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(events, 1))
	qt.Check(t, qt.HasLen(sessions, 1))

	_, _, err = a.RevokeAllCredentials(ctx, "u1", "")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))
}

func TestLoginMethods(t *testing.T) {
	cfg := validConfig()
	cfg.Providers = []contract.ExternalProviderConfig{
		{Name: "corp", Driver: "fake", ClientID: "id", RedirectURL: "https://issuer.example/external/corp/callback", Config: map[string]string{"label": "Corporate", "icon": "corp.svg"}},
		{Name: "other", Driver: "fake", ClientID: "id", RedirectURL: "https://issuer.example/external/other/callback"},
	}

	a, _, _ := newCredentialTestAuth(t, cfg)
	ctx := context.Background()

	methods, err := a.LoginMethods(ctx, "spa")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(methods, []LoginMethod{
		{Name: "password", Type: LoginMethodPassword},
		{Name: "corp", Type: LoginMethodProvider, Label: "Corporate", Icon: "corp.svg"},
		{Name: "card", Type: LoginMethodAuthenticator, Interaction: authn.InteractionChallenge, Label: "card"},
		{Name: "key", Type: LoginMethodAuthenticator, Interaction: authn.InteractionChallenge, Label: "key"},
	}))

	// A client limited to the password sees only it.
	methods, err = a.LoginMethods(ctx, "plain")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(methods, []LoginMethod{{Name: "password", Type: LoginMethodPassword}}))

	_, err = a.LoginMethods(ctx, "nope")
	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.StatusCode(), 400))
}

func TestEnrolledCredentialsNeedNoExternalUserProvider(t *testing.T) {
	users := fakeUsers{users: map[string]UserInfo{"alice": {ID: "u1", Name: "Alice", Scope: "openid"}}, passwords: map[string]string{"alice": "secret123"}}
	store := authn.NewMemoryStore()

	a, err := New(newApp(t), validConfig(), users, session.NewMemoryStore(), client.NewMemoryRegistry(credentialClient()),
		AuthenticatorStore(store), AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &keyAuthenticator{store: store}})))
	qt.Assert(t, qt.IsNil(err))

	enrollKey(t, a, login(t, a), "k1", "")

	tok, err := signInWithKey(t, a, "k1")
	qt.Assert(t, qt.IsNil(err))

	info, _, err := a.IntrospectToken(context.Background(), tok)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "u1"))
}

func TestPasswordChangeRevokesCredentialsWhenAsked(t *testing.T) {
	store := authn.NewMemoryStore()
	ctx := context.Background()

	var events []string

	a, _ := newAccountTestAuth(t, mfaClient(client.MFAPolicyDisabled), AuthenticatorStore(store),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { events = append(events, e.Type) })))

	for _, c := range []*authn.Credential{{ID: "k1", UserID: "u1", Method: "passkey"}, {ID: "k2", UserID: "u1", Method: "passkey"}, {ID: "k3", UserID: "u3", Method: "passkey"}} {
		qt.Assert(t, qt.IsNil(store.Create(ctx, c)))
	}

	res := loginAs(t, a, alice(""))

	// By default the credentials stay enrolled.
	_, err := a.ChangePassword(ctx, PasswordChangeRequest{Token: res.AccessToken, CurrentPassword: "secret123", NewPassword: "brandnew1"})
	qt.Assert(t, qt.IsNil(err))

	left, err := store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 2))

	events = nil

	_, err = a.ChangePassword(ctx, PasswordChangeRequest{Token: res.AccessToken, CurrentPassword: "brandnew1", NewPassword: "newer-still1", RevokeCredentials: true, IP: "192.0.2.1"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(events, []string{event.TypePasswordChanged, event.TypeAuthnRevoked, event.TypeAuthnRevoked}))

	left, err = store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))

	// The caller's session survives, and nothing left to remove is not an error.
	_, _, err = a.IntrospectToken(ctx, res.AccessToken)
	qt.Check(t, qt.IsNil(err))

	_, err = a.ChangePassword(ctx, PasswordChangeRequest{Token: res.AccessToken, CurrentPassword: "newer-still1", NewPassword: "third-one11", RevokeCredentials: true})
	qt.Check(t, qt.IsNil(err))

	// A forced change removes them too, and only the caller's.
	held := loginAs(t, a, LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "fresh", Password: "changeme"})
	qt.Assert(t, qt.Equals(held.Status, session.StatusPendingPasswordChange))

	_, err = a.ChangePassword(ctx, PasswordChangeRequest{Token: held.StepToken, NewPassword: "brandnew1", RevokeCredentials: true})
	qt.Assert(t, qt.IsNil(err))

	left, err = store.List(ctx, "u3")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))
}

func TestPasswordResetRevokesCredentialsWhenAsked(t *testing.T) {
	store := authn.NewMemoryStore()
	ctx := context.Background()

	var events []string

	a, users := newAccountTestAuth(t, mfaClient(client.MFAPolicyDisabled), AuthenticatorStore(store),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { events = append(events, e.Type) })))

	qt.Assert(t, qt.IsNil(store.Create(ctx, &authn.Credential{ID: "k1", UserID: "u1", Method: "passkey"})))

	// By default the credentials stay enrolled.
	res := requestReset(t, a, "alice@example.com", "")
	_, err := confirmReset(a, res.Token, map[string]any{"token": users.awaitDelivery(t)}, "brandnew1")
	qt.Assert(t, qt.IsNil(err))

	left, err := store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 1))

	res = requestReset(t, a, "alice@example.com", "")
	events = nil

	_, err = a.ResetPassword(ctx, PasswordResetConfirmRequest{Token: res.Token, Response: map[string]any{"token": users.awaitDelivery(t)}, NewPassword: "newer-still1", RevokeCredentials: true})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(slices.Contains(events, event.TypeAuthnRevoked)))

	left, err = store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))
}

// vanishingStore removes a credential while a sign-in with it is in progress.
type vanishingStore struct {
	authn.Store

	beforeTouch bool
	afterTouch  bool
}

func (s *vanishingStore) Touch(ctx context.Context, method, id string, at time.Time) error {
	if s.beforeTouch {
		_ = s.Store.Delete(ctx, "u1", method, id)
	}

	err := s.Store.Touch(ctx, method, id, at)

	if s.afterTouch {
		_ = s.Store.Delete(ctx, "u1", method, id)
	}

	return err
}

func TestPasswordlessSignInRacingCredentialRemoval(t *testing.T) {
	store := &vanishingStore{Store: authn.NewMemoryStore()}
	sessions := session.NewMemoryStore()
	events := &[]event.Event{}

	a, err := New(newApp(t), validConfig(), extTestUsers{fakeUsers{
		users:     map[string]UserInfo{"alice": {ID: "u1", Name: "Alice", Scope: "openid"}},
		passwords: map[string]string{"alice": "secret123"},
	}}, sessions, client.NewMemoryRegistry(credentialClient()),
		AuthenticatorStore(store),
		AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &keyAuthenticator{store: store}})),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { *events = append(*events, e) })))
	qt.Assert(t, qt.IsNil(err))

	ctx := context.Background()
	tok := login(t, a)

	// Removed after it was verified, before the session exists.
	enrollKey(t, a, tok, "k1", "")

	store.beforeTouch = true
	*events = nil

	_, err = signInWithKey(t, a, "k1")
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))
	qt.Check(t, qt.DeepEquals(eventTypes(*events), []string{event.TypeLoginFailure}))

	// Removed by a request that listed the sessions before this one was created.
	store.beforeTouch = false

	enrollKey(t, a, tok, "k2", "")

	store.afterTouch = true
	*events = nil

	_, err = signInWithKey(t, a, "k2")
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))
	qt.Check(t, qt.DeepEquals(eventTypes(*events), []string{event.TypeLoginFailure}))

	all, _, err := sessions.(session.Lister).List(ctx, "u1", nil, nil)
	qt.Assert(t, qt.IsNil(err))

	started := 0

	for _, s := range all {
		qt.Check(t, qt.IsTrue(s.CredentialID == "" || !s.Valid()))

		if s.CredentialID == "k2" {
			started++
		}
	}

	// The session was created and then revoked.
	qt.Check(t, qt.Equals(started, 1))
}

func TestConfiguredAuthenticatorsStayNextToCodeRegistry(t *testing.T) {
	cfg := validConfig()
	cfg.Authenticators = []contract.AuthenticatorConfig{{Name: "passkey", Driver: passkey.DriverName, Config: map[string]string{"rp_id": "example.com", "origins": "https://example.com"}}}

	a, _, _ := newCredentialTestAuth(t, cfg)
	ctx := context.Background()

	names, err := a.authenticators.Names(ctx)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(names, []string{"card", "key", "passkey"}))

	configured, _, err := a.authenticators.Get(ctx, "passkey")
	qt.Assert(t, qt.IsNil(err))

	_, ok := configured.(authn.Enroller)
	qt.Check(t, qt.IsTrue(ok))
}

func TestRevokeCredentialsNeedSessionListing(t *testing.T) {
	a, store, _ := newCredentialTestAuth(t, nil)
	ctx := context.Background()

	enrollKey(t, a, login(t, a), "k1", "")

	a.sessions = struct{ session.Store }{a.sessions}

	_, _, err := a.RevokeCredential(ctx, "u1", "", "key", "k1")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, _, err = a.RevokeAllCredentials(ctx, "u1", "")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, err = store.Get(ctx, "key", "k1")
	qt.Check(t, qt.IsNil(err))
}

// clonedAuthenticator reports every sign-in as made with a copied credential.
type clonedAuthenticator struct {
	keyAuthenticator
}

func (*clonedAuthenticator) Finish(context.Context, *authn.Flow, map[string]any, map[string]any) (authn.Identity, error) {
	return authn.Identity{}, &authn.CloneError{UserID: "u1", CredentialID: "k1"}
}

func TestPasswordlessCloneIsAudited(t *testing.T) {
	store := authn.NewMemoryStore()
	a, _, events := newCredentialTestAuth(t, nil, AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &clonedAuthenticator{keyAuthenticator{store: store}}})))

	_, err := signInWithKey(t, a, "k1")
	qt.Assert(t, qt.IsNotNil(err))

	failed := (*events)[len(*events)-1]
	qt.Check(t, qt.Equals(failed.Type, event.TypeLoginFailure))
	qt.Check(t, qt.Equals(failed.UserID, "u1"))
	qt.Check(t, qt.Equals(failed.Detail["credential_id"], any("k1")))
	qt.Check(t, qt.Equals(failed.Detail["reason"], any("credential cloned")))
}

// failingAuthenticator fails every sign-in with a backend error.
type failingAuthenticator struct {
	keyAuthenticator
}

func (*failingAuthenticator) Finish(context.Context, *authn.Flow, map[string]any, map[string]any) (authn.Identity, error) {
	return authn.Identity{}, errors.New("store is down")
}

func TestPasswordlessBackendFailureIsNotAFailedSignIn(t *testing.T) {
	store := authn.NewMemoryStore()
	a, _, events := newCredentialTestAuth(t, nil, AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"key": &failingAuthenticator{keyAuthenticator{store: store}}})))

	_, err := signInWithKey(t, a, "k1")

	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.Code, ErrCodeServerError))
	qt.Check(t, qt.ErrorMatches(errors.Unwrap(err), "store is down"))
	qt.Check(t, qt.IsFalse(slices.Contains(eventTypes(*events), event.TypeLoginFailure)))
}

func TestPasswordChangeRevokesCredentialsWithoutSessionListing(t *testing.T) {
	store := authn.NewMemoryStore()
	ctx := context.Background()

	var events []string

	a, _ := newAccountTestAuth(t, mfaClient(client.MFAPolicyDisabled), AuthenticatorStore(store),
		Events(event.SinkFunc(func(_ context.Context, e event.Event) { events = append(events, e.Type) })))

	qt.Assert(t, qt.IsNil(store.Create(ctx, &authn.Credential{ID: "k1", UserID: "u1", Method: "passkey"})))

	res := loginAs(t, a, alice(""))

	a.sessions = struct{ session.Store }{a.sessions}
	events = nil

	_, err := a.ChangePassword(ctx, PasswordChangeRequest{Token: res.AccessToken, CurrentPassword: "secret123", NewPassword: "brandnew1", RevokeCredentials: true})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(events, []string{event.TypePasswordChanged, event.TypeAuthnRevoked}))

	left, err := store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 0))
}

func TestPasswordlessSignInForMissingAccount(t *testing.T) {
	a, store, events := newCredentialTestAuth(t, nil)

	qt.Assert(t, qt.IsNil(store.Create(context.Background(), &authn.Credential{ID: "gone", UserID: "u9", Method: "key"})))

	_, err := signInWithKey(t, a, "gone")

	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.Code, ErrCodeInvalidGrant))
	qt.Check(t, qt.Equals(oe.Description, "authentication failed"))

	failed := (*events)[len(*events)-1]
	qt.Check(t, qt.Equals(failed.Type, event.TypeLoginFailure))
	qt.Check(t, qt.Equals(failed.UserID, "u9"))
}

func TestPasswordlessEnrollNeedsAMethod(t *testing.T) {
	store := authn.NewMemoryStore()
	// An authenticator reachable under the empty name.
	a, _, _ := newCredentialTestAuth(t, nil,
		AuthenticatorStore(store),
		AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"": &keyAuthenticator{store: store}, "key": &keyAuthenticator{store: store}})),
	)
	ctx := context.Background()
	tok := login(t, a)

	_, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok})
	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.StatusCode(), 404))

	begin, err := a.BeginPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, State: begin.State, Response: map[string]any{"key": "k1"}})
	oe, ok = errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Check(t, qt.Equals(oe.StatusCode(), 404))

	enrolled, err := store.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(enrolled, 0))

	// The refused finish left the enrollment usable.
	_, err = a.FinishPasswordlessEnroll(ctx, PasswordlessEnrollRequest{Token: tok, Method: "key", State: begin.State, Response: map[string]any{"key": "k1"}})
	qt.Check(t, qt.IsNil(err))
}

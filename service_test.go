package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/contract"
	"azugo.io/auth/event"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/core/cache"
	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
)

// genTestRSAKeyPair generates a fresh RSA key pair PEM-encoded as PKCS#8 (private) / PKIX
// (public), for KeyProvider-related tests.
func genTestRSAKeyPair(t *testing.T) (priv, pub string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	qt.Assert(t, qt.IsNil(err))

	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	qt.Assert(t, qt.IsNil(err))

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	qt.Assert(t, qt.IsNil(err))

	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

type fakeUsers struct {
	users     map[string]UserInfo
	passwords map[string]string
}

func (f fakeUsers) LookupLogin(_ context.Context, username string) (string, error) {
	u, ok := f.users[username]
	if !ok {
		return "", ErrUserNotFound
	}

	return u.ID, nil
}

func (f fakeUsers) Authenticate(_ context.Context, username, password string) (UserInfo, error) {
	pw, ok := f.passwords[username]
	if !ok || pw != password {
		return UserInfo{}, ErrInvalidCredentials
	}

	return f.users[username], nil
}

func (f fakeUsers) VerifyPassword(_ context.Context, userID, password string) error {
	for name, u := range f.users {
		if u.ID == userID && f.passwords[name] == password {
			return nil
		}
	}

	return ErrInvalidCredentials
}

func (f fakeUsers) GetUser(_ context.Context, id string) (UserInfo, error) {
	for _, u := range f.users {
		if u.ID == id {
			return u, nil
		}
	}

	return UserInfo{}, ErrUserNotFound
}

func newServiceTestAuth(t *testing.T, cl *client.Client, opts ...Option) *Auth {
	t.Helper()

	users := fakeUsers{
		users: map[string]UserInfo{
			"alice": {ID: "u1", Name: "Alice", Contacts: map[string][]Contact{ChannelEmail: {{Address: "alice@example.com"}}}, Scope: "openid profile"},
			"carol": {ID: "u2", Name: "Carol", Contacts: map[string][]Contact{ChannelEmail: {{Address: "carol@example.com"}}}, Scope: "profile"},
		},
		passwords: map[string]string{"alice": "secret123", "carol": "secret123"},
	}

	cfg := validConfig()

	a, err := New(newApp(t), cfg, users, session.NewMemoryStore(), client.NewMemoryRegistry(cl), opts...)
	qt.Assert(t, qt.IsNil(err))

	return a
}

func oauthErrorCode(t *testing.T, err error) ErrorCode {
	t.Helper()

	oe, ok := errors.AsType[*OAuthError](err)
	qt.Assert(t, qt.IsTrue(ok))

	return oe.Code
}

func TestLoginJSONResponseMode(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	res, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123", BaseURL: "/",
	})
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.Equals(res.Status, session.StatusActive))
	qt.Assert(t, qt.IsNotNil(res.Cookie))
	qt.Check(t, qt.IsTrue(res.Cookie.Value != ""))
	qt.Check(t, qt.IsTrue(res.AccessToken != ""))
	qt.Check(t, qt.Equals(res.ExpiresIn, int(20*time.Minute/time.Second)))
	qt.Check(t, qt.Equals(res.ReturnTo, ""))
}

func TestLoginRedirectResponseMode(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeRedirect,
	})

	res, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123", ReturnTo: "/dashboard",
	})
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.Equals(res.AccessToken, ""))
	qt.Check(t, qt.Equals(res.ReturnTo, "/dashboard"))

	// No ReturnTo defaults to "/".
	res2, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res2.ReturnTo, "/"))
}

func TestLoginCookieResponseMode(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "cookie-app", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})

	res, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "cookie-app"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	qt.Check(t, qt.Equals(res.AccessToken, ""))
	qt.Check(t, qt.Equals(res.ReturnTo, ""))
	qt.Assert(t, qt.IsNotNil(res.Cookie))
	qt.Check(t, qt.IsTrue(res.Cookie.Value != ""))
}

func TestLoginInvalidCredentials(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword}, ResponseMode: client.ResponseModeJSON,
	})

	_, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "wrong"})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidGrant))
}

func TestLoginUnknownClient(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{ID: "spa"})

	_, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "does-not-exist"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidClient))
}

func TestLoginUnauthorizedClient(t *testing.T) {
	// GrantTypes does not include "password".
	noGrant := newServiceTestAuth(t, &client.Client{ID: "m2m", GrantTypes: []string{"client_credentials"}})
	_, err := noGrant.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "m2m"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeUnauthorizedClient))

	// GrantTypes allows it, but AllowedAuthMethods excludes password.
	noMethod := newServiceTestAuth(t, &client.Client{
		ID: "external-only", GrantTypes: []string{client.GrantTypePassword}, AllowedAuthMethods: []string{"azure"},
	})
	_, err = noMethod.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "external-only"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeUnauthorizedClient))
}

func TestRefreshRotatesCookie(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	refresh, err := a.Refresh(context.Background(), RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(refresh.Cookie.Value, login.Cookie.Value)))

	// The rotated cookie introspects fine.
	info, _, err := a.IntrospectToken(context.Background(), refresh.Cookie.Value)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(info.ID, "u1"))
}

func TestRefreshConfidentialClientAuthenticates(t *testing.T) {
	a := newServiceTestAuth(t, bffClient(t, "s3cret"))
	ctx := context.Background()

	login, err := a.Login(ctx, LoginRequest{Credentials: ClientCredentials{ClientID: "bff", Secret: "s3cret"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	// The session cookie alone does not yield the confidential client's tokens.
	_, err = a.Refresh(ctx, RefreshRequest{Token: login.Cookie.Value})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidClient))

	_, err = a.Refresh(ctx, RefreshRequest{Token: login.Cookie.Value, Credentials: ClientCredentials{ClientID: "bff", Secret: "wrong"}})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInvalidClient))

	refresh, err := a.Refresh(ctx, RefreshRequest{Token: login.Cookie.Value, Credentials: ClientCredentials{ClientID: "bff", Secret: "s3cret"}})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(refresh.AccessToken, "")))
}

func TestRefreshReplayOfRotatedCookieFailsClosed(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	refresh, err := a.Refresh(context.Background(), RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	// Replaying the now-superseded original cookie fails closed (forced re-login) rather than
	// being silently accepted - the underlying jti cache can't distinguish this from ordinary
	// cache loss, so it does not additionally revoke the session (see jti.Store's own docs).
	_, err = a.Refresh(context.Background(), RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeLoginRequired))

	// The session itself was never revoked, so the rotated cookie keeps working.
	_, _, err = a.IntrospectToken(context.Background(), refresh.Cookie.Value)
	qt.Check(t, qt.IsNil(err))
}

func TestRefreshRefusesUserThatCanNoLongerBeLoaded(t *testing.T) {
	users := fakeUsers{
		users:     map[string]UserInfo{"alice": {ID: "u1", Name: "Alice", Scope: "openid profile"}},
		passwords: map[string]string{"alice": "secret123"},
	}

	a, err := New(newApp(t), validConfig(), users, session.NewMemoryStore(), client.NewMemoryRegistry(&client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	}))
	qt.Assert(t, qt.IsNil(err))

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	// The account is disabled or deleted while the session store cannot list its sessions.
	delete(users.users, "alice")

	_, err = a.Refresh(context.Background(), RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeLoginRequired))
}

func TestRefreshMissingOrInvalidToken(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{ID: "ssr"})

	_, err := a.Refresh(context.Background(), RefreshRequest{})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeLoginRequired))

	_, err = a.Refresh(context.Background(), RefreshRequest{Token: "garbage"})
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeLoginRequired))
}

func TestLogoutRevokesSessionAndClearsCookie(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	out, err := a.Logout(context.Background(), LogoutRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(out.ClearCookie))
	qt.Check(t, qt.IsTrue(out.ClearCookie.MaxAge < 0))

	_, _, err = a.IntrospectToken(context.Background(), login.Cookie.Value)
	qt.Check(t, qt.IsNotNil(err))
}

func TestLogoutWithoutTokenStillClearsCookie(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{ID: "ssr"})

	out, err := a.Logout(context.Background(), LogoutRequest{})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(out.ClearCookie))
	qt.Check(t, qt.IsTrue(out.ClearCookie.MaxAge < 0))
}

func TestIntrospectTokenFailureCases(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	_, _, err := a.IntrospectToken(context.Background(), "")
	qt.Check(t, qt.IsNotNil(err))

	_, _, err = a.IntrospectToken(context.Background(), "not-a-real-token")
	qt.Check(t, qt.IsNotNil(err))

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	_, err = a.Logout(context.Background(), LogoutRequest{Token: login.AccessToken})
	qt.Assert(t, qt.IsNil(err))

	// Revoked session - the access token no longer introspects.
	_, _, err = a.IntrospectToken(context.Background(), login.AccessToken)
	qt.Check(t, qt.IsNotNil(err))
}

func TestListAndRevokeSession(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	info, sess, err := a.IntrospectToken(context.Background(), login.AccessToken)
	qt.Assert(t, qt.IsNil(err))

	sessions, _, err := a.ListSessions(context.Background(), info.ID, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(sessions, 1))

	// Another user cannot revoke it.
	_, err = a.RevokeSession(context.Background(), "someone-else", sess.ID)
	qt.Check(t, qt.IsNotNil(err))

	revoked, err := a.RevokeSession(context.Background(), info.ID, sess.ID)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(revoked.ID, sess.ID))

	_, _, err = a.IntrospectToken(context.Background(), login.AccessToken)
	qt.Check(t, qt.IsNotNil(err))

	// A revoked or unknown session is already gone.
	for _, id := range []string{sess.ID, "missing"} {
		revoked, err = a.RevokeSession(context.Background(), info.ID, id)
		qt.Check(t, qt.IsNil(err))
		qt.Check(t, qt.IsNil(revoked))
	}
}

func TestRevokeUserSessionsClearsFederatedIDTokens(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	var ids []string

	for range 2 {
		login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
		qt.Assert(t, qt.IsNil(err))

		_, sess, err := a.IntrospectToken(context.Background(), login.AccessToken)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNil(setSynced(context.Background(), a.fedIDTokens, sess.ID, "idt-"+sess.ID, cache.TTL[string](time.Hour))))

		ids = append(ids, sess.ID)
	}

	// Revocation alone keeps both hints, for a unit that may still roll back.
	revoked, err := a.RevokeUserSessions(context.Background(), "u1", ids[0])
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(revoked, 1))
	qt.Check(t, qt.Equals(revoked[0].ID, ids[1]))

	idt, _ := a.fedIDTokens.Get(context.Background(), ids[1])
	qt.Check(t, qt.Equals(idt, "idt-"+ids[1]))

	// Dropping the hints of the revoked sessions leaves the kept session's alone.
	a.DropFederatedHints(context.Background(), revoked)

	idt, _ = a.fedIDTokens.Get(context.Background(), ids[1])
	qt.Check(t, qt.Equals(idt, ""))

	idt, err = a.fedIDTokens.Get(context.Background(), ids[0])
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(idt, "idt-"+ids[0]))

	// Nothing is left to revoke, so the kept session is still untouched.
	revoked, err = a.RevokeUserSessions(context.Background(), "u1", ids[0])
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(revoked, 0))
}

func TestLoginIssuesIDTokenForOpenIDScopeWithKeyProvider(t *testing.T) {
	priv, pub := genTestRSAKeyPair(t)
	keys := &contract.KeySetConfig{Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: priv, PublicKey: pub}}

	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})

	res, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123", BaseURL: "https://issuer.example",
	})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(res.IDToken != ""))
	qt.Check(t, qt.Equals(len(strings.Split(res.IDToken, ".")), 3))

	claims := jwt.MapClaims{}
	block, _ := pem.Decode([]byte(pub))
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	qt.Assert(t, qt.IsNil(err))

	_, err = jwt.ParseWithClaims(res.IDToken, claims, func(_ *jwt.Token) (any, error) {
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(claims["sub"], "u1"))
	qt.Check(t, qt.Equals(claims["aud"], "spa"))
	qt.Check(t, qt.Equals(claims["iss"], "https://issuer.example"))
}

func TestIDTokenClaimsTheLevelOfItsAuthTime(t *testing.T) {
	priv, pub := genTestRSAKeyPair(t)
	keys := &contract.KeySetConfig{Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: priv, PublicKey: pub}}

	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})
	a.Config().ACRLevels = acrLadder()

	res, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123", BaseURL: "https://issuer.example",
	})
	qt.Assert(t, qt.IsNil(err))

	// The session once passed a factor, but its latest authentication was the password alone.
	_, sess, err := a.IntrospectToken(context.Background(), res.AccessToken)
	qt.Assert(t, qt.IsNil(err))

	sess.ACR = "loa2"
	sess.AMR = []string{"pwd", "otp"}
	sess.AuthACR = "loa1"
	sess.AuthMethods = []string{"pwd"}
	sess.AuthTime = time.Now()
	qt.Assert(t, qt.IsNil(a.Sessions().Update(context.Background(), sess)))

	refreshed, err := a.Refresh(context.Background(), RefreshRequest{Token: res.Cookie.Value, BaseURL: "https://issuer.example"})
	qt.Assert(t, qt.IsNil(err))

	block, _ := pem.Decode([]byte(pub))
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	qt.Assert(t, qt.IsNil(err))

	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(refreshed.IDToken, claims, func(_ *jwt.Token) (any, error) {
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	qt.Assert(t, qt.IsNil(err))

	// A fresh auth_time comes with the level and methods that authentication reached.
	qt.Check(t, qt.Equals(claims["acr"], any("loa1")))
	qt.Check(t, qt.DeepEquals(claims["amr"], any([]any{"pwd"})))
}

// genTestECDSAKeyPair generates a fresh ECDSA P-256 key pair PEM-encoded as PKCS#8 (private) /
// PKIX (public), for KeyProvider-related tests.
func genTestECDSAKeyPair(t *testing.T) (priv, pub string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))

	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	qt.Assert(t, qt.IsNil(err))

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	qt.Assert(t, qt.IsNil(err))

	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

func TestLoginSignsIDTokenWithClientRegisteredAlgorithm(t *testing.T) {
	rsaPriv, rsaPub := genTestRSAKeyPair(t)
	ecPriv, ecPub := genTestECDSAKeyPair(t)
	keys := &contract.KeySetConfig{
		Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: rsaPriv, PublicKey: rsaPub},
		Signing: []contract.KeyConfig{{ID: "k2", Algorithm: "ES256", PrivateKey: ecPriv, PublicKey: ecPub}},
	}

	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
		IDTokenSignedResponseAlg: "ES256",
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})

	res, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123", BaseURL: "https://issuer.example",
	})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(res.IDToken != ""))

	block, _ := pem.Decode([]byte(ecPub))
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	qt.Assert(t, qt.IsNil(err))

	tok, err := jwt.Parse(res.IDToken, func(_ *jwt.Token) (any, error) {
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"ES256"}))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(tok.Header["kid"], "k2"))
}

func TestLoginFailsWhenClientAlgorithmHasNoSigningKey(t *testing.T) {
	priv, pub := genTestRSAKeyPair(t)
	keys := &contract.KeySetConfig{Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: priv, PublicKey: pub}}

	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
		IDTokenSignedResponseAlg: "ES256",
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})

	_, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123", BaseURL: "https://issuer.example",
	})
	qt.Assert(t, qt.ErrorMatches(err, "server_error: internal error"))
	qt.Check(t, qt.ErrorMatches(errors.Unwrap(err), `.*no signing key for id_token algorithm "ES256".*`))
}

func TestLoginOmitsIDTokenWithoutKeyProvider(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	res, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.IDToken, ""))
}

func TestLoginOmitsIDTokenWithoutOpenIDScope(t *testing.T) {
	priv, pub := genTestRSAKeyPair(t)
	keys := &contract.KeySetConfig{Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: priv, PublicKey: pub}}

	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})

	// carol's granted scope is "profile" only - no openid.
	res, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "carol", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.IDToken, ""))
}

func TestLoginOmitsIDTokenForNonJSONResponseMode(t *testing.T) {
	priv, pub := genTestRSAKeyPair(t)
	keys := &contract.KeySetConfig{Primary: contract.KeyConfig{ID: "k1", Algorithm: "RS256", PrivateKey: priv, PublicKey: pub}}

	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeRedirect,
	}, func(a *Auth) {
		kp, err := token.NewConfigKeyProvider(keys)
		qt.Assert(t, qt.IsNil(err))

		a.keys = kp
	})

	res, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.IDToken, ""))
}

// thirdPartyAccessToken mints an access token for cookie's session issued to another client.
func thirdPartyAccessToken(t *testing.T, a *Auth, cookie string) string {
	t.Helper()

	claims, err := a.codec.DecodeSessionCookie(cookie)
	qt.Assert(t, qt.IsNil(err))

	sess, err := a.sessions.Get(context.Background(), claims.SessionID)
	qt.Assert(t, qt.IsNil(err))

	at, _, err := a.issueAccessToken(context.Background(), sess, &client.Client{ID: "other"}, "openid", "", "", "", "", "")
	qt.Assert(t, qt.IsNil(err))

	return at
}

func TestFirstPartyAccessTokenManagesOwnSession(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	})

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	for _, tok := range []string{login.AccessToken, login.Cookie.Value} {
		info, _, err := a.IntrospectFirstParty(context.Background(), tok)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(info.ID, "u1"))
	}

	_, _, err = a.IntrospectFirstParty(context.Background(), thirdPartyAccessToken(t, a, login.Cookie.Value))
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeInsufficientScope))

	// The portal's own access token ends the session it belongs to.
	_, err = a.Logout(context.Background(), LogoutRequest{Token: login.AccessToken})
	qt.Assert(t, qt.IsNil(err))

	_, _, err = a.IntrospectToken(context.Background(), login.Cookie.Value)
	qt.Check(t, qt.IsNotNil(err))
}

func TestLogoutIgnoresStaleTokenButStillClearsCookie(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})

	login, err := a.Login(context.Background(), LoginRequest{
		Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123",
	})
	qt.Assert(t, qt.IsNil(err))

	// Refreshing retires the presented cookie.
	rotated, err := a.Refresh(context.Background(), RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	// Replaying the stale value, e.g. from a log, must not end the live session.
	res, err := a.Logout(context.Background(), LogoutRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(res.ClearCookie))
	qt.Check(t, qt.Equals(res.ClearCookie.MaxAge, -1))

	_, _, err = a.IntrospectToken(context.Background(), rotated.Cookie.Value)
	qt.Check(t, qt.IsNil(err))

	// The current cookie still logs out.
	_, err = a.Logout(context.Background(), LogoutRequest{Token: rotated.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	_, _, err = a.IntrospectToken(context.Background(), rotated.Cookie.Value)
	qt.Check(t, qt.IsNotNil(err))
}

func TestUserInfoClaimsReleaseContactsByScope(t *testing.T) {
	users := fakeUsers{
		users: map[string]UserInfo{"alice": {ID: "u1", Scope: "openid phone", Contacts: map[string][]Contact{
			ChannelEmail: {{Address: "alice@example.com"}},
			ChannelPhone: {{Address: "+37120000000", Verified: true}},
			"fax":        {{Address: "+37160000000"}},
		}}},
		passwords: map[string]string{"alice": "secret123"},
	}

	a, err := New(newApp(t), validConfig(), users, session.NewMemoryStore(), client.NewMemoryRegistry(mfaClient(client.MFAPolicyDisabled)))
	qt.Assert(t, qt.IsNil(err))

	res := loginAs(t, a, alice(""))

	info, err := a.UserInfoClaims(context.Background(), res.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(info.Contacts, map[string][]Contact{ChannelPhone: {{Address: "+37120000000", Verified: true}}}))
}

func TestSessionIdleTTL(t *testing.T) {
	a := newServiceTestAuth(t, &client.Client{
		ID: "ssr", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeCookie,
	})
	a.Config().SessionIdleTTL = 30 * time.Minute
	ctx := context.Background()

	login, err := a.Login(ctx, LoginRequest{Credentials: ClientCredentials{ClientID: "ssr"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	_, sess, err := a.IntrospectToken(ctx, login.Cookie.Value)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(time.Until(sess.IdleExpiresAt) > 29*time.Minute))

	// A refresh moves the idle deadline on.
	sess.IdleExpiresAt = time.Now().Add(time.Minute)
	qt.Assert(t, qt.IsNil(a.Sessions().Update(ctx, sess)))

	refresh, err := a.Refresh(ctx, RefreshRequest{Token: login.Cookie.Value})
	qt.Assert(t, qt.IsNil(err))

	_, sess, err = a.IntrospectToken(ctx, refresh.Cookie.Value)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(time.Until(sess.IdleExpiresAt) > 29*time.Minute))

	// An idle session is over for introspection and refresh alike.
	sess.IdleExpiresAt = time.Now().Add(-time.Second)
	qt.Assert(t, qt.IsNil(a.Sessions().Update(ctx, sess)))

	_, _, err = a.IntrospectToken(ctx, refresh.Cookie.Value)
	qt.Check(t, qt.IsNotNil(err))

	_, err = a.Refresh(ctx, RefreshRequest{Token: refresh.Cookie.Value})
	qt.Check(t, qt.Equals(oauthErrorCode(t, err), ErrCodeLoginRequired))
}

func TestSessionIdleTTLMustExceedAccessTokenTTL(t *testing.T) {
	cfg := validConfig()
	cfg.SessionIdleTTL = 20 * time.Minute

	_, err := New(newApp(t), cfg, stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry())
	qt.Check(t, qt.IsNotNil(err))

	cfg = validConfig()
	cfg.SessionIdleTTL = 21 * time.Minute

	_, err = New(newApp(t), cfg, stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry())
	qt.Check(t, qt.IsNil(err))
}

func TestRevokeSessionKeepsHintWhenUnitFails(t *testing.T) {
	sink := &failingTxSink{Sink: event.Discard(), err: errors.New("outbox down")}
	tx := TransactorFunc(func(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) })
	a := newServiceTestAuth(t, &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}, Transactor(tx), Events(sink))

	login, err := a.Login(context.Background(), LoginRequest{Credentials: ClientCredentials{ClientID: "spa"}, Username: "alice", Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	_, sess, err := a.IntrospectToken(context.Background(), login.AccessToken)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(setSynced(context.Background(), a.fedIDTokens, sess.ID, "idt", cache.TTL[string](time.Hour))))

	// A unit that fails keeps the hint for the session it did not revoke.
	_, err = a.RevokeSession(context.Background(), "u1", sess.ID)
	qt.Assert(t, qt.ErrorIs(err, sink.err))

	idt, _ := a.fedIDTokens.Get(context.Background(), sess.ID)
	qt.Check(t, qt.Equals(idt, "idt"))

	// A committed one drops it.
	sink.err = nil

	_, err = a.RevokeSession(context.Background(), "u1", sess.ID)
	qt.Assert(t, qt.IsNil(err))

	idt, _ = a.fedIDTokens.Get(context.Background(), sess.ID)
	qt.Check(t, qt.Equals(idt, ""))
}

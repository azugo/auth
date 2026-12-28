package admin

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/authn"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
	"github.com/valyala/fasthttp"
)

func newCredentialTestOperator(t *testing.T) (*Operator, *events) {
	t.Helper()

	store := authn.NewMemoryStore()

	for _, c := range []*authn.Credential{
		{ID: "c1", UserID: "alice", Method: "passkey", Label: "laptop", Secret: []byte("s1")},
		{ID: "c2", UserID: "alice", Method: "passkey", Secret: []byte("s2")},
		{ID: "c1", UserID: "alice", Method: "card", Secret: []byte("s3")},
		{ID: "c4", UserID: "bob", Method: "passkey", Secret: []byte("s4")},
	} {
		qt.Assert(t, qt.IsNil(store.Create(context.Background(), c)))
	}

	return newTestOperator(t, auth.AuthenticatorStore(store))
}

func createCredentialSession(t *testing.T, op *Operator, method, id string) string {
	t.Helper()

	s := &session.Session{UserID: "alice", ClientID: "spa", Status: session.StatusActive, Authenticator: method, CredentialID: id, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	qt.Assert(t, qt.IsNil(op.adm.auth.Sessions().Create(context.Background(), s)))

	return s.ID
}

func TestListCredentials(t *testing.T) {
	op, _ := newCredentialTestOperator(t)

	creds, err := op.ListCredentials(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(creds, 3))
	qt.Check(t, qt.Equals(creds[0].Label, "laptop"))

	plain, _ := newTestOperator(t)

	_, err = plain.ListCredentials(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))
	qt.Check(t, qt.ErrorIs(plain.RevokeAllCredentials(context.Background(), "alice"), ErrNotSupported))
}

func TestRevokeCredential(t *testing.T) {
	op, ev := newCredentialTestOperator(t)

	used := createCredentialSession(t, op, "passkey", "c1")
	sameID := createCredentialSession(t, op, "card", "c1")
	other := createCredentialSession(t, op, "passkey", "c2")
	plain := createCredentialSession(t, op, "", "")

	qt.Assert(t, qt.IsNil(op.RevokeCredential(context.Background(), "alice", "passkey", "c1")))

	creds, err := op.ListCredentials(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 2))

	// Only the sessions the credential started end.
	qt.Check(t, qt.IsFalse(sessionValid(t, op, used)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, sameID)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, other)))
	qt.Check(t, qt.IsTrue(sessionValid(t, op, plain)))

	got := ev.ofType(event.TypeAuthnRevoked)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].Detail["authenticator"], any("passkey")))
	qt.Check(t, qt.Equals(got[0].Detail["credential_id"], any("c1")))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeSessionRevoked), 1))

	// Another user's credential is not found, and the failure is recorded.
	err = op.RevokeCredential(context.Background(), "alice", "passkey", "c4")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	failed := ev.ofType(event.TypeAdminFailure)
	qt.Assert(t, qt.HasLen(failed, 1))
	qt.Check(t, qt.Equals(failed[0].Detail["error"], any(authn.ErrCredentialNotFound.Error())))

	// An empty ID names no credential and removes nothing.
	err = op.RevokeCredential(context.Background(), "alice", "passkey", "")
	qt.Check(t, qt.ErrorIs(err, authn.ErrCredentialNotFound))

	left, err := op.ListCredentials(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(left, 2))
}

func TestRevokeAllCredentials(t *testing.T) {
	op, ev := newCredentialTestOperator(t)

	first := createCredentialSession(t, op, "passkey", "c1")
	second := createCredentialSession(t, op, "card", "c1")

	qt.Assert(t, qt.IsNil(op.RevokeAllCredentials(context.Background(), "alice")))

	creds, err := op.ListCredentials(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 0))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAuthnRevoked), 3))
	qt.Check(t, qt.IsFalse(sessionValid(t, op, first)))
	qt.Check(t, qt.IsFalse(sessionValid(t, op, second)))

	// Bob's credential is untouched.
	creds, err = op.ListCredentials(context.Background(), "bob")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds, 1))

	qt.Check(t, qt.ErrorIs(op.RevokeAllCredentials(context.Background(), "alice"), authn.ErrCredentialNotFound))
}

func TestCredentialRoutes(t *testing.T) {
	op, _ := newCredentialTestOperator(t)
	tc := bindTestAdmin(t, op.adm.auth)
	root := bearer(tc, login(t, op, "root"))

	resp, err := tc.Get("/admin/users/alice/authn", bearer(tc, login(t, op, "alice")))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 403))
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Get("/admin/users/alice/authn", root)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	var creds []struct {
		ID     string `json:"id"`
		Method string `json:"method"`
		Label  string `json:"label"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &creds)))
	fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.HasLen(creds, 3))
	qt.Check(t, qt.Equals(creds[0].Label, "laptop"))

	resp, err = tc.Get("/admin/users/alice/security", root)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	var sec struct {
		Passwordless []struct {
			ID string `json:"id"`
		} `json:"passwordless"`
	}

	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &sec)))
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.HasLen(sec.Passwordless, 3))

	resp, err = tc.Delete("/admin/users/alice/authn/passkey/c1", root)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Delete("/admin/users/alice/authn/passkey/c1", root)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
	fasthttp.ReleaseResponse(resp)

	resp, err = tc.Delete("/admin/users/alice/authn", root)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 204))
	fasthttp.ReleaseResponse(resp)

	creds2, err := op.ListCredentials(context.Background(), "alice")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(creds2, 0))
}

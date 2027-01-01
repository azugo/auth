package admin

import (
	"context"
	"errors"
	"sync"
	"testing"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/core"
	"azugo.io/core/config"
	"azugo.io/core/paginator"
	"github.com/go-quicktest/qt"
)

var admin = Actor{ID: "root", IP: "10.0.0.1"}

type stubUsers struct {
	mu       sync.Mutex
	disabled map[string]bool
	forced   map[string]bool
}

func newStubUsers() *stubUsers {
	return &stubUsers{disabled: map[string]bool{}, forced: map[string]bool{}}
}

func (s *stubUsers) LookupLogin(ctx context.Context, username string) (string, error) {
	info, err := s.GetUser(ctx, username)
	if err != nil {
		return "", err
	}

	return info.ID, nil
}

func (s *stubUsers) Authenticate(ctx context.Context, username, password string) (auth.UserInfo, error) {
	info, err := s.GetUser(ctx, username)
	if err != nil || password == "wrong" {
		return auth.UserInfo{}, auth.ErrInvalidCredentials
	}

	return info, nil
}

func (s *stubUsers) VerifyPassword(context.Context, string, string) error {
	return nil
}

func (s *stubUsers) GetUser(_ context.Context, id string) (auth.UserInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if id == "root" {
		return auth.UserInfo{ID: id, Scope: "openid profile admin"}, nil
	}

	if id == "reader" {
		return auth.UserInfo{ID: id, Scope: "openid profile admin:read"}, nil
	}

	if (id != "alice" && id != "bob") || s.disabled[id] {
		return auth.UserInfo{}, auth.ErrUserNotFound
	}

	return auth.UserInfo{ID: id, Scope: "openid profile", RequiresPasswordChange: s.forced[id]}, nil
}

// directoryUsers adds the optional admin extensions to stubUsers.
type directoryUsers struct {
	*stubUsers
}

func (d directoryUsers) ListUsers(ctx context.Context, q UserQuery, _ *paginator.Paginator) ([]User, *paginator.Paginator, error) {
	var users []User

	for _, id := range []string{"alice", "bob"} {
		if q.Search != "" && q.Search != id {
			continue
		}

		u, err := d.LookupUser(ctx, id)
		if err != nil {
			return nil, nil, err
		}

		users = append(users, u)
	}

	return users, paginator.New(len(users), 100, 1), nil
}

func (d directoryUsers) LookupUser(_ context.Context, userID string) (User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if userID != "alice" && userID != "bob" {
		return User{}, auth.ErrUserNotFound
	}

	return User{ID: userID, Scope: "openid profile", RequiresPasswordChange: d.forced[userID], Disabled: d.disabled[userID]}, nil
}

func (d directoryUsers) SetUserEnabled(_ context.Context, userID string, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.disabled[userID] = !enabled

	return nil
}

func (d directoryUsers) RequirePasswordChange(_ context.Context, userID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.forced[userID] = true

	return nil
}

// listingRegistry replaces the listing of the memory registry.
type listingRegistry struct {
	*client.MemoryRegistry

	clients []*client.Client
}

func (r listingRegistry) ListClients(context.Context, *paginator.Paginator) ([]*client.Client, *paginator.Paginator, error) {
	return r.clients, paginator.New(len(r.clients), 100, 1), nil
}

// unlistedRegistry hides that its registry can list clients.
type unlistedRegistry struct {
	client.Registry
}

type events struct {
	mu   sync.Mutex
	list []event.Event
}

func (e *events) Emit(_ context.Context, ev event.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.list = append(e.list, ev)
}

func (e *events) ofType(typ string) []event.Event {
	e.mu.Lock()
	defer e.mu.Unlock()

	var out []event.Event

	for _, ev := range e.list {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}

	return out
}

func testClient() *client.Client {
	return &client.Client{
		ID: "spa", GrantTypes: []string{client.GrantTypePassword},
		AllowedAuthMethods: []string{client.AuthMethodPassword}, ResponseMode: client.ResponseModeJSON,
	}
}

func newTestAuth(t *testing.T, users auth.UserProvider, store session.Store, clients client.Registry, opts ...auth.Option) *auth.Auth {
	t.Helper()

	app := core.New()

	conf := config.New()
	qt.Assert(t, qt.IsNil(conf.Load(nil, conf, string(app.Env()))))
	app.SetConfig(nil, conf)
	t.Cleanup(app.Stop)

	cfg := &auth.Configuration{
		Secret:   "0123456789abcdef0123456789abcdef",
		SameSite: "strict",
		Issuer:   "https://issuer.example",
	}

	a, err := auth.New(app, cfg, users, store, clients, opts...)
	qt.Assert(t, qt.IsNil(err))

	return a
}

func confidentialClient() *client.Client {
	return &client.Client{ID: "backend", SecretHash: "$argon2id$secret", GrantTypes: []string{client.GrantTypeClientCredentials}}
}

// operator builds an Admin over a and returns its Operator acting as admin.
func operator(t *testing.T, a *auth.Auth) *Operator {
	t.Helper()

	adm, err := New(a)
	qt.Assert(t, qt.IsNil(err))

	op, err := adm.As(admin)
	qt.Assert(t, qt.IsNil(err))

	return op
}

// newTestOperator builds an Operator over a user provider with every admin extension.
func newTestOperator(t *testing.T, opts ...auth.Option) (*Operator, *events) {
	t.Helper()

	ev := &events{}
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient(), confidentialClient()), append([]auth.Option{auth.Events(ev)}, opts...)...)

	return operator(t, a), ev
}

func login(t *testing.T, op *Operator, username string) string {
	t.Helper()

	res, err := op.adm.auth.Login(context.Background(), auth.LoginRequest{Credentials: auth.ClientCredentials{ClientID: "spa"}, Username: username, Password: "secret123"})
	qt.Assert(t, qt.IsNil(err))

	return res.AccessToken
}

func TestNewRequiresAuth(t *testing.T) {
	_, err := New(nil)
	qt.Check(t, qt.IsNotNil(err))
}

func TestAsRequiresActor(t *testing.T) {
	adm, err := New(newTestAuth(t, newStubUsers(), session.NewMemoryStore(), client.NewMemoryRegistry(testClient())))
	qt.Assert(t, qt.IsNil(err))

	_, err = adm.As(Actor{IP: "10.0.0.1"})
	qt.Check(t, qt.ErrorIs(err, ErrNoActor))
}

func TestNewDetectsCapabilities(t *testing.T) {
	a := newTestAuth(t, newStubUsers(), session.NewMemoryStore(), unlistedRegistry{client.NewMemoryRegistry(testClient())})

	op := operator(t, a)

	_, _, err := op.ListUsers(context.Background(), UserQuery{}, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))
	qt.Check(t, qt.ErrorIs(op.DisableUser(context.Background(), "alice"), ErrNotSupported))
	qt.Check(t, qt.ErrorIs(op.EnableUser(context.Background(), "alice"), ErrNotSupported))
	qt.Check(t, qt.ErrorIs(op.RequirePasswordChange(context.Background(), "alice", false), ErrNotSupported))

	_, _, err = op.ListClients(context.Background(), nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, err = op.ListMFA(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, _, err = op.ListIdentities(context.Background(), "alice", "", nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))

	_, _, err = op.ListAPIKeys(context.Background(), "alice", nil, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNotSupported))
}

func TestEventsRecordActor(t *testing.T) {
	op, ev := newTestOperator(t)

	qt.Assert(t, qt.IsNil(op.EnableUser(context.Background(), "alice")))

	got := ev.ofType(event.TypeUserEnabled)
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserID, "alice"))
	qt.Check(t, qt.Equals(got[0].IP, "10.0.0.1"))
	qt.Check(t, qt.Equals(got[0].Detail["actor"], any("root")))
	qt.Check(t, qt.IsFalse(got[0].At.IsZero()))
	// Outside a request there is no request context.
	qt.Check(t, qt.Equals(got[0].RequestID, ""))
}

// txEvents also takes the events of a unit of work inside its transaction.
type txEvents struct {
	events

	tx  []event.Event
	err error
}

func (e *txEvents) EmitTx(_ context.Context, evs []event.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.tx = append(e.tx, evs...)

	return e.err
}

func TestEventsWrittenInTransaction(t *testing.T) {
	ev := &txEvents{}
	a := newTestAuth(t, directoryUsers{newStubUsers()}, session.NewMemoryStore(), client.NewMemoryRegistry(testClient(), confidentialClient()), auth.Events(ev))
	op := operator(t, a)

	login(t, op, "alice")

	// The change and every event it implies reach the sink in the unit of work.
	qt.Assert(t, qt.IsNil(op.DisableUser(context.Background(), "alice")))
	qt.Assert(t, qt.HasLen(ev.tx, 2))
	qt.Check(t, qt.Equals(ev.tx[0].Type, event.TypeUserDisabled))
	qt.Check(t, qt.Equals(ev.tx[1].Type, event.TypeSessionRevoked))

	for _, e := range ev.tx {
		qt.Check(t, qt.Equals(e.Detail["actor"], any("root")))
		qt.Check(t, qt.Equals(e.IP, "10.0.0.1"))
	}

	qt.Check(t, qt.HasLen(ev.ofType(event.TypeUserDisabled), 0))

	// A failed write fails the change, which is reported as an admin failure.
	ev.err = errors.New("outbox down")

	err := op.EnableUser(context.Background(), "alice")
	qt.Check(t, qt.ErrorIs(err, ev.err))
	qt.Check(t, qt.HasLen(ev.ofType(event.TypeAdminFailure), 1))
}

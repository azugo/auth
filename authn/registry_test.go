package authn

import (
	"context"
	"testing"

	"azugo.io/auth/contract"

	"github.com/go-quicktest/qt"
)

type fakeAuthenticator struct {
	config map[string]string
	store  Store
}

func (fakeAuthenticator) Begin(context.Context, *Flow) (Challenge, error) {
	return Challenge{}, nil
}

func (fakeAuthenticator) Finish(context.Context, *Flow, map[string]any, map[string]any) (Identity, error) {
	return Identity{}, nil
}

type fakeDriver struct {
	opens *int
}

func (d fakeDriver) Open(store Store, cfg *contract.AuthenticatorConfig) (Authenticator, error) {
	*d.opens++

	return &fakeAuthenticator{config: cfg.Config, store: store}, nil
}

var opens int

func init() {
	Register("fake", fakeDriver{opens: &opens})
}

func TestConfigRegistry(t *testing.T) {
	cfg := &contract.Configuration{Authenticators: []contract.AuthenticatorConfig{
		{Name: "card", Driver: "fake", Config: map[string]string{"k": "1"}},
		{Driver: "fake"},
	}}
	store := NewMemoryStore()
	r := NewConfigRegistry(cfg, store)
	ctx := context.Background()
	opens = 0

	names, err := r.Names(ctx)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(names, []string{"card", "fake"}))

	a, entry, err := r.Get(ctx, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Name, "card"))
	// Drivers open over the shared credential store.
	qt.Check(t, qt.Equals(a.(*fakeAuthenticator).store, store))
	qt.Check(t, qt.DeepEquals(a.(*fakeAuthenticator).config, map[string]string{"k": "1"}))

	// An entry without a name is available under its driver.
	_, entry, err = r.Get(ctx, "fake")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Name, "fake"))

	// An empty name never matches the entry without a name.
	_, _, err = r.Get(ctx, "")
	qt.Check(t, qt.ErrorIs(err, ErrUnknownMethod))

	// The opened instance is reused until its entry changes.
	_, _, err = r.Get(ctx, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(opens, 2))

	cfg.Authenticators[0].Config = map[string]string{"k": "2"}

	a, _, err = r.Get(ctx, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(a.(*fakeAuthenticator).config, map[string]string{"k": "2"}))
	qt.Check(t, qt.Equals(opens, 3))

	// A registered driver is not available without an entry.
	cfg.Authenticators = nil

	_, _, err = r.Get(ctx, "card")
	qt.Check(t, qt.ErrorIs(err, ErrUnknownMethod))
}

func TestAuthenticatorsRegistry(t *testing.T) {
	r := Authenticators(map[string]Authenticator{"card": fakeAuthenticator{}, "app": fakeAuthenticator{}})

	names, err := r.Names(context.Background())
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(names, []string{"app", "card"}))

	_, entry, err := r.Get(context.Background(), "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Name, "card"))
	qt.Check(t, qt.Equals(MethodInteraction(fakeAuthenticator{}), InteractionChallenge))

	_, _, err = r.Get(context.Background(), "other")
	qt.Check(t, qt.ErrorIs(err, ErrUnknownMethod))
}

func TestConfigRegistryPrewarm(t *testing.T) {
	cfg := &contract.Configuration{Authenticators: []contract.AuthenticatorConfig{
		{Name: "card", Driver: "fake"},
		{Name: "typo", Driver: "nope"},
		{Driver: "fake"},
	}}
	r := NewConfigRegistry(cfg, nil)
	opens = 0

	// Every entry is opened, and a broken one is named.
	err := r.(Prewarmer).Prewarm(context.Background())
	qt.Check(t, qt.ErrorMatches(err, `(?s).*"nope".*`))
	qt.Check(t, qt.Equals(opens, 2))

	// Opened instances are reused afterwards.
	_, _, err = r.Get(context.Background(), "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(opens, 2))
}

// bareRegistry resolves one name and cannot pre-warm.
type bareRegistry string

func (r bareRegistry) Get(_ context.Context, name string) (Authenticator, *contract.AuthenticatorConfig, error) {
	if name != string(r) {
		return nil, nil, ErrUnknownMethod
	}

	return fakeAuthenticator{}, &contract.AuthenticatorConfig{Name: name}, nil
}

func (r bareRegistry) Names(context.Context) ([]string, error) {
	return []string{string(r)}, nil
}

func TestRegistries(t *testing.T) {
	cfg := &contract.Configuration{Authenticators: []contract.AuthenticatorConfig{
		{Name: "card", Driver: "fake", Config: map[string]string{"from": "config"}},
		{Name: "key", Driver: "fake"},
		{Name: "typo", Driver: "nope"},
	}}
	r := Registries(Authenticators(map[string]Authenticator{"card": fakeAuthenticator{}, "app": fakeAuthenticator{}}), bareRegistry("bare"), NewConfigRegistry(cfg, nil))
	ctx := context.Background()

	names, err := r.Names(ctx)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(names, []string{"app", "card", "bare", "key", "typo"}))

	// The first registry knowing a name wins.
	a, _, err := r.Get(ctx, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNil(a.(fakeAuthenticator).config))

	// A name the earlier ones do not know falls through.
	_, entry, err := r.Get(ctx, "key")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Driver, "fake"))

	_, _, err = r.Get(ctx, "bare")
	qt.Check(t, qt.IsNil(err))

	// A failure other than an unknown name is not hidden by a later registry.
	_, _, err = r.Get(ctx, "typo")
	qt.Check(t, qt.ErrorMatches(err, `.*"nope".*`))

	_, _, err = r.Get(ctx, "other")
	qt.Check(t, qt.ErrorIs(err, ErrUnknownMethod))

	qt.Check(t, qt.ErrorMatches(r.(Prewarmer).Prewarm(ctx), `(?s).*"nope".*`))
}

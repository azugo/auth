package authn

import (
	"context"
	"testing"

	"azugo.io/auth/contract"

	"github.com/go-quicktest/qt"
)

type fakeAuthenticator struct {
	config map[string]string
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

func (d fakeDriver) Open(cfg *contract.AuthenticatorConfig) (Authenticator, error) {
	*d.opens++

	return &fakeAuthenticator{config: cfg.Config}, nil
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
	r := NewConfigRegistry(cfg)
	ctx := context.Background()
	opens = 0

	a, entry, err := r.Get(ctx, "card")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Name, "card"))
	qt.Check(t, qt.DeepEquals(a.(*fakeAuthenticator).config, map[string]string{"k": "1"}))

	// An entry without a name is available under its driver.
	_, entry, err = r.Get(ctx, "fake")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(entry.Name, "fake"))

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
	r := Authenticators(map[string]Authenticator{"card": fakeAuthenticator{}})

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
	r := NewConfigRegistry(cfg)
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

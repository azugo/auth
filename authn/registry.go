package authn

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	"azugo.io/auth/contract"
)

var (
	driversMu sync.RWMutex
	drivers   = make(map[string]Driver)
)

// Register makes a Driver available under name.
//
// Panics on a nil or duplicate registration.
func Register(name string, d Driver) {
	driversMu.Lock()
	defer driversMu.Unlock()

	if d == nil {
		panic("authn: Register driver is nil")
	}

	if _, dup := drivers[name]; dup {
		panic("authn: Register called twice for driver " + name)
	}

	drivers[name] = d
}

func driver(name string) (Driver, error) {
	driversMu.RLock()
	defer driversMu.RUnlock()

	d, ok := drivers[name]
	if !ok {
		return nil, fmt.Errorf("authn: unknown driver %q", name)
	}

	return d, nil
}

// Registry resolves authenticators by name.
type Registry interface {
	// Get returns the authenticator available under name with its configuration, or
	// ErrUnknownMethod.
	Get(ctx context.Context, name string) (Authenticator, *contract.AuthenticatorConfig, error)
}

// Authenticators returns a Registry over authenticators built in code, for methods that need
// application hooks such as a mailer.
func Authenticators(authenticators map[string]Authenticator) Registry {
	return staticRegistry(authenticators)
}

type staticRegistry map[string]Authenticator

func (r staticRegistry) Get(_ context.Context, name string) (Authenticator, *contract.AuthenticatorConfig, error) {
	a, ok := r[name]
	if !ok {
		return nil, nil, ErrUnknownMethod
	}

	return a, &contract.AuthenticatorConfig{Name: strings.Clone(name)}, nil
}

type configRegistry struct {
	config *contract.Configuration

	mu     sync.Mutex
	opened map[string]*openedAuthenticator
}

type openedAuthenticator struct {
	config        contract.AuthenticatorConfig
	authenticator Authenticator
}

// Prewarmer is an optional Registry extension that opens the currently-configured
// authenticators, so a misconfiguration surfaces at startup.
type Prewarmer interface {
	Prewarm(ctx context.Context) error
}

// NewConfigRegistry creates the default Registry over Configuration.Authenticators; a registered
// driver is available only through a configuration entry.
func NewConfigRegistry(config *contract.Configuration) Registry {
	return &configRegistry{config: config, opened: make(map[string]*openedAuthenticator)}
}

// Get returns the authenticator configured under name.
func (r *configRegistry) Get(_ context.Context, name string) (Authenticator, *contract.AuthenticatorConfig, error) {
	var entry contract.AuthenticatorConfig

	found := false

	for _, e := range r.config.Authenticators {
		if e.Name == name || (e.Name == "" && e.Driver == name) {
			entry = e
			found = true

			break
		}
	}

	if !found {
		return nil, nil, ErrUnknownMethod
	}

	// name may alias the request buffer.
	entry.Name = strings.Clone(name)

	r.mu.Lock()
	defer r.mu.Unlock()

	if cached, ok := r.opened[entry.Name]; ok &&
		cached.config.Driver == entry.Driver &&
		maps.Equal(cached.config.Config, entry.Config) {
		return cached.authenticator, &entry, nil
	}

	d, err := driver(entry.Driver)
	if err != nil {
		return nil, nil, err
	}

	a, err := d.Open(&entry)
	if err != nil {
		return nil, nil, fmt.Errorf("authenticator %q: %w", entry.Name, err)
	}

	stored := entry
	stored.Config = maps.Clone(entry.Config)
	r.opened[entry.Name] = &openedAuthenticator{config: stored, authenticator: a}

	return a, &entry, nil
}

// Prewarm opens every currently-configured authenticator and reports each one that fails.
func (r *configRegistry) Prewarm(ctx context.Context) error {
	var errs []error

	for _, e := range r.config.Authenticators {
		if _, _, err := r.Get(ctx, cmp.Or(e.Name, e.Driver)); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

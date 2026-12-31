package auth

import (
	"cmp"
	"context"
	"errors"

	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/provider"

	"azugo.io/core/http"
)

// Login method types.
const (
	LoginMethodPassword      = "password"
	LoginMethodProvider      = "oidc"
	LoginMethodAuthenticator = "passwordless"
)

// LoginMethod is one way the users of a client may sign in.
type LoginMethod struct {
	// Name is the provider or authenticator name used in its URLs; "password" for the password.
	Name string
	// Type is LoginMethodPassword, LoginMethodProvider or LoginMethodAuthenticator.
	Type string
	// Interaction is an authenticator's interaction hint.
	Interaction string
	// Label and Icon are the display hints of the configuration entry.
	Label string
	Icon  string
}

// LoginMethods returns the sign-in methods clientID permits right now: the password, then the
// external providers and the passwordless authenticators of registries that can list them. A
// third-party client is refused.
func (a *Auth) LoginMethods(ctx context.Context, clientID string) ([]LoginMethod, error) {
	cl, err := a.clients.GetClient(ctx, clientID)
	if errors.Is(err, client.ErrNotFound) {
		return nil, NewOAuthError(http.StatusBadRequest, ErrCodeInvalidRequest, "unknown client")
	}

	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	if cl.ThirdParty() {
		return nil, NewOAuthErrorFrom(ErrThirdPartyClient)
	}

	var out []LoginMethod

	if _, ok := a.users.(PasswordAuthenticator); ok && cl.GrantTypeAllowed(client.GrantTypePassword) && cl.AuthMethodAllowed(client.AuthMethodPassword) {
		out = append(out, LoginMethod{Name: client.AuthMethodPassword, Type: LoginMethodPassword})
	}

	if l, ok := a.providers.(provider.Lister); ok {
		names, err := l.Names(ctx)
		if err != nil {
			return nil, NewOAuthErrorFrom(err)
		}

		for _, name := range names {
			if !cl.AuthMethodAllowed(name) {
				continue
			}

			// A provider that fails to open cannot sign anyone in.
			_, cfg, err := a.providers.Get(ctx, name)
			if err != nil {
				continue
			}

			out = append(out, LoginMethod{Name: name, Type: LoginMethodProvider, Label: cmp.Or(cfg.Config["label"], name), Icon: cfg.Config["icon"]})
		}
	}

	names, err := a.authenticators.Names(ctx)
	if err != nil {
		return nil, NewOAuthErrorFrom(err)
	}

	for _, name := range names {
		if !cl.AuthMethodAllowed(name) {
			continue
		}

		authenticator, cfg, err := a.authenticators.Get(ctx, name)
		if err != nil {
			continue
		}

		out = append(out, LoginMethod{
			Name:        name,
			Type:        LoginMethodAuthenticator,
			Interaction: authn.MethodInteraction(authenticator),
			Label:       cmp.Or(cfg.Config["label"], name),
			Icon:        cfg.Config["icon"],
		})
	}

	return out, nil
}

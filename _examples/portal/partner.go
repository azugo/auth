package portal

import (
	"context"

	"azugo.io/auth/client"

	"azugo.io/azugo"
)

const (
	// PartnerClientID is the registered third-party client of the partner demo.
	PartnerClientID = "partner"
	// PartnerCallbackPath is where the partner demo receives authorization codes.
	PartnerCallbackPath = "/partner/callback"
)

// clients is a client registry that also holds the partner demo. The portal serves the partner
// itself, so its redirect URI is on the base URL of the current request.
type clients struct {
	*client.MemoryRegistry
}

func newClients(own ...*client.Client) *clients {
	r := client.NewMemoryRegistry(own...)

	// A third-party client: users reach it only through /auth/authorize and the /consent page.
	r.Add(&client.Client{
		ID:                      PartnerClientID,
		Name:                    "Example Partner",
		Public:                  true,
		RequirePKCE:             true,
		TrustLevel:              client.TrustLevelThirdParty,
		GrantTypes:              []string{client.GrantTypeAuthorizationCode},
		Scopes:                  []string{"openid", "profile", "email"},
		ContextClaims:           []string{"rules_version"},
		AccessTokenType:         client.AccessTokenTypeJWT,
		TokenEndpointAuthMethod: client.TokenEndpointAuthNone,
	})

	return &clients{MemoryRegistry: r}
}

// GetClient implements client.Registry.
func (r *clients) GetClient(ctx context.Context, id string) (*client.Client, error) {
	cl, err := r.MemoryRegistry.GetClient(ctx, id)
	if err != nil {
		return nil, err
	}

	if req := azugo.RequestContext(ctx); req != nil && id == PartnerClientID {
		cl.RedirectURIs = []string{req.BaseURL() + PartnerCallbackPath}
	}

	return cl, nil
}

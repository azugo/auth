package routes

import (
	"azugo.io/auth"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// loginMethodResponse is one external provider or passwordless authenticator of GET /methods.
type loginMethodResponse struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Display struct {
		Label string `json:"label"`
		Icon  string `json:"icon,omitempty"`
	} `json:"display"`
	StartURL    string `json:"start_url,omitempty"`
	BeginURL    string `json:"begin_url,omitempty"`
	Interaction string `json:"interaction,omitempty"`
}

// loginMethods implements GET /methods?client_id=: the sign-in methods the client permits.
func (h *Handler) loginMethods(ctx *azugo.Context) {
	clientID := ctx.Query.StringOptional("client_id")
	if clientID == nil {
		ctx.Error(auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "missing client_id"))

		return
	}

	methods, err := h.auth.LoginMethods(ctx, *clientID)
	if err != nil {
		ctx.Error(err)

		return
	}

	base := h.auth.Issuer.URL(ctx.BaseURL(), h.mountPrefix)

	out := struct {
		Password       bool                  `json:"password"`
		Providers      []loginMethodResponse `json:"providers"`
		Authenticators []loginMethodResponse `json:"authenticators"`
	}{Providers: []loginMethodResponse{}, Authenticators: []loginMethodResponse{}}

	for _, m := range methods {
		entry := loginMethodResponse{Name: m.Name, Type: m.Type, Interaction: m.Interaction}
		entry.Display.Label = m.Label
		entry.Display.Icon = m.Icon

		switch m.Type {
		case auth.LoginMethodPassword:
			out.Password = true
		case auth.LoginMethodProvider:
			entry.StartURL = base + "/external/" + m.Name + "/login"
			out.Providers = append(out.Providers, entry)
		case auth.LoginMethodAuthenticator:
			entry.BeginURL = base + "/authn/" + m.Name + "/begin"
			out.Authenticators = append(out.Authenticators, entry)
		}
	}

	ctx.JSON(&out)
}

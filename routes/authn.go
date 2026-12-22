package routes

import (
	"azugo.io/auth"

	"azugo.io/azugo"
)

// AuthnRoutes holds the passwordless sign-in adapters, always mounted ({method} resolves per
// request, 404 on unknown).
type AuthnRoutes struct {
	Begin      azugo.RequestHandler // POST /authn/{method}/begin
	Finish     azugo.RequestHandler // POST /authn/{method}/finish
	LinkFinish azugo.RequestHandler // GET /authn/{method}/finish (link methods)
}

// authnBegin implements POST /authn/{method}/begin: opens the authenticator's challenge.
func (h *Handler) authnBegin(ctx *azugo.Context) {
	var in struct {
		ClientID  string `json:"client_id"`
		Hint      string `json:"hint"`
		ACRValues string `json:"acr_values"`
		Claims    string `json:"claims"`
		ReturnTo  string `json:"return_to"`
	}

	if err := ctx.Body.JSON(&in); err != nil {
		ctx.Error(err)

		return
	}

	res, err := h.auth.BeginPasswordless(ctx, auth.PasswordlessBeginRequest{
		Method:    ctx.Params.String("method"),
		ClientID:  in.ClientID,
		Hint:      in.Hint,
		ACRValues: in.ACRValues,
		Claims:    in.Claims,
		ReturnTo:  in.ReturnTo,
		Binding:   h.auth.ReadCookie(ctx, h.auth.PasswordlessBindingCookieName()),
		BaseURL:   ctx.BaseURL(),
		MountPath: h.mountPrefix,
		IP:        ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	h.auth.WriteCookie(ctx, res.Cookie)
	ctx.JSON(&struct {
		State       string         `json:"state"`
		Interaction string         `json:"interaction"`
		Data        map[string]any `json:"data,omitempty"`
	}{State: res.State, Interaction: res.Interaction, Data: res.Data})
}

// authnFinish implements POST /authn/{method}/finish: verifies the response and signs in.
func (h *Handler) authnFinish(ctx *azugo.Context) {
	var in struct {
		State    string         `json:"state"`
		Response map[string]any `json:"response"`
	}

	if err := ctx.Body.JSON(&in); err != nil {
		ctx.Error(err)

		return
	}

	proof, err := h.auth.ReadDPoPProof(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	h.finishPasswordless(ctx, auth.PasswordlessFinishRequest{
		State:    in.State,
		Response: in.Response,
		DPoP:     proof,
	})
}

// authnLinkFinish implements GET /authn/{method}/finish: completes a link method with state and
// the response fields as query parameters.
func (h *Handler) authnLinkFinish(ctx *azugo.Context) {
	req := auth.PasswordlessFinishRequest{Link: true, Response: make(map[string]any)}

	for k, v := range ctx.Request().URI().QueryArgs().All() {
		if string(k) == "state" {
			req.State = string(v)
		} else {
			req.Response[string(k)] = string(v)
		}
	}

	h.finishPasswordless(ctx, req)
}

// finishPasswordless completes req for the routed method and writes the login result.
func (h *Handler) finishPasswordless(ctx *azugo.Context, req auth.PasswordlessFinishRequest) {
	req.Method = ctx.Params.String("method")
	req.Binding = h.auth.ReadCookie(ctx, h.auth.PasswordlessBindingCookieName())
	req.BaseURL = ctx.BaseURL()
	req.MountPath = h.mountPrefix
	req.IP = ctx.IP().String()

	res, err := h.auth.FinishPasswordless(ctx, req)
	if err != nil {
		ctx.Error(err)

		return
	}

	h.auth.WriteCookie(ctx, res.ClearCookie)
	h.writeLoginResult(ctx, res.Login)
}

package routes

import (
	"time"

	"azugo.io/auth"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// AuthnRoutes holds the passwordless adapters: the sign-in ones are always mounted ({method}
// resolves per request, 404 on unknown); the credential ones are set only when an
// AuthenticatorStore is configured and mounted under AuthnGroup.
type AuthnRoutes struct {
	Methods          azugo.RequestHandler // GET /methods
	Begin            azugo.RequestHandler // POST /authn/{method}/begin
	Finish           azugo.RequestHandler // POST /authn/{method}/finish
	LinkFinish       azugo.RequestHandler // GET /authn/{method}/finish (link methods)
	Enroll           azugo.RequestHandler // POST /authn/{method}/enroll
	EnrollFinish     azugo.RequestHandler // POST /authn/{method}/enroll/finish
	Credentials      azugo.RequestHandler // GET /authn/credentials
	RenameCredential azugo.RequestHandler // PATCH /authn/{method}/credentials/{id}
	RevokeCredential azugo.RequestHandler // DELETE /authn/{method}/credentials/{id}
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

// credentialResponse is one enrolled passwordless credential.
type credentialResponse struct {
	ID         string     `json:"id"`
	Method     string     `json:"method"`
	Label      string     `json:"label,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// authnEnroll implements POST /authn/{method}/enroll: opens the challenge to enroll a
// credential for the caller.
func (h *Handler) authnEnroll(ctx *azugo.Context) {
	res, err := h.auth.BeginPasswordlessEnroll(ctx, auth.PasswordlessEnrollRequest{
		Token:  h.auth.ReadSessionToken(ctx),
		Method: ctx.Params.String("method"),
		IP:     ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	ctx.JSON(&struct {
		State string         `json:"state"`
		Data  map[string]any `json:"data,omitempty"`
	}{State: res.State, Data: res.Data})
}

// authnEnrollFinish implements POST /authn/{method}/enroll/finish: verifies the response and
// stores the credential.
func (h *Handler) authnEnrollFinish(ctx *azugo.Context) {
	var in struct {
		State    string         `json:"state"`
		Label    string         `json:"label"`
		Response map[string]any `json:"response"`
	}

	if err := ctx.Body.JSON(&in); err != nil {
		ctx.Error(err)

		return
	}

	cred, err := h.auth.FinishPasswordlessEnroll(ctx, auth.PasswordlessEnrollRequest{
		Token:    h.auth.ReadSessionToken(ctx),
		Method:   ctx.Params.String("method"),
		State:    in.State,
		Label:    in.Label,
		Response: in.Response,
		IP:       ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	out := credentialResponse(cred)
	ctx.JSON(&out)
}

// authnCredentials implements GET /authn/credentials?method=: the caller's enrolled credentials.
func (h *Handler) authnCredentials(ctx *azugo.Context) {
	var method string
	if v := ctx.Query.StringOptional("method"); v != nil {
		method = *v
	}

	creds, err := h.auth.OwnPasswordlessCredentials(ctx, h.auth.ReadSessionToken(ctx), method)
	if err != nil {
		ctx.Error(err)

		return
	}

	out := make([]credentialResponse, len(creds))
	for i, c := range creds {
		out[i] = credentialResponse(c)
	}

	ctx.JSON(out)
}

// authnRenameCredential implements PATCH /authn/{method}/credentials/{id}: labels a caller-owned
// credential.
func (h *Handler) authnRenameCredential(ctx *azugo.Context) {
	var in struct {
		Label string `json:"label"`
	}

	if err := ctx.Body.JSON(&in); err != nil {
		ctx.Error(err)

		return
	}

	if err := h.auth.RenamePasswordlessCredential(ctx, h.auth.ReadSessionToken(ctx), ctx.Params.String("method"), ctx.Params.String("id"), in.Label); err != nil {
		ctx.Error(err)

		return
	}

	ctx.StatusCode(http.StatusNoContent)
}

// authnRevokeCredential implements DELETE /authn/{method}/credentials/{id}: removes a
// caller-owned credential.
func (h *Handler) authnRevokeCredential(ctx *azugo.Context) {
	if err := h.auth.RevokePasswordlessCredential(ctx, h.auth.ReadSessionToken(ctx), ctx.Params.String("method"), ctx.Params.String("id")); err != nil {
		ctx.Error(err)

		return
	}

	ctx.StatusCode(http.StatusNoContent)
}

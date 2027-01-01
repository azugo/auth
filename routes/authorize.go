package routes

import (
	"azugo.io/auth"

	"azugo.io/azugo"
)

// authorizeCode implements GET /authorize: the OIDC authorization-code flow endpoint.
func (h *Handler) authorizeCode(ctx *azugo.Context) {
	req := auth.AuthorizeRequest{
		SessionToken: h.auth.ReadCookie(ctx, h.auth.Config().CookieName),
	}

	if v := ctx.Query.StringOptional("response_type"); v != nil {
		req.ResponseType = *v
	}

	if v := ctx.Query.StringOptional("client_id"); v != nil {
		req.ClientID = *v
	}

	if v := ctx.Query.StringOptional("redirect_uri"); v != nil {
		req.RedirectURI = *v
	}

	if v := ctx.Query.StringOptional("scope"); v != nil {
		req.Scope = *v
	}

	if v := ctx.Query.StringOptional("state"); v != nil {
		req.State = *v
	}

	if v := ctx.Query.StringOptional("nonce"); v != nil {
		req.Nonce = *v
	}

	if v := ctx.Query.StringOptional("acr_values"); v != nil {
		req.ACRValues = *v
	}

	if v := ctx.Query.StringOptional("claims"); v != nil {
		req.Claims = *v
	}

	if v := ctx.Query.StringOptional("code_challenge"); v != nil {
		req.CodeChallenge = *v
	}

	if v := ctx.Query.StringOptional("code_challenge_method"); v != nil {
		req.CodeChallengeMethod = *v
	}

	if v := ctx.Query.StringOptional("max_age"); v != nil {
		req.MaxAge = *v
	}

	if v := ctx.Query.StringOptional("prompt"); v != nil {
		req.Prompt = *v
	}

	if v := ctx.Query.StringOptional("request"); v != nil {
		req.Request = *v
	}

	if v := ctx.Query.StringOptional("request_uri"); v != nil {
		req.RequestURI = *v
	}

	if v := ctx.Query.StringOptional("dpop_jkt"); v != nil {
		req.DPoPJKT = *v
	}

	res, err := h.auth.Authorize(ctx, req)
	if err != nil {
		ctx.Error(err)

		return
	}

	ctx.RedirectUnsafe(authorizeTarget(ctx, res))
}

// authorizeTarget returns where res sends the browser, with the app's base path on a local page.
func authorizeTarget(ctx *azugo.Context, res auth.AuthorizeResult) string {
	if res.Local {
		return ctx.BasePath() + res.Redirect
	}

	return res.Redirect
}

// authorize implements POST /authorize: the portal's silent re-authentication over the
// existing session cookie.
func (h *Handler) authorize(ctx *azugo.Context) {
	returnTo := ""
	if v := ctx.Query.StringOptional("return_to"); v != nil {
		returnTo = *v
	}

	proof, err := h.auth.ReadDPoPProof(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	creds, err := h.clientCredentials(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	res, err := h.auth.Refresh(ctx, auth.RefreshRequest{
		Token:       h.auth.ReadCookie(ctx, h.auth.Config().CookieName),
		Credentials: creds,
		DPoP:        proof,
		ReturnTo:    returnTo,
		BaseURL:     ctx.BaseURL(),
		MountPath:   h.mountPrefix,
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	h.writeLoginResult(ctx, res)
}

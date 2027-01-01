package routes

import (
	"azugo.io/auth"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// consentScope is one requested scope and the user's claims it releases.
type consentScope struct {
	Name   string   `json:"name"`
	Claims []string `json:"claims,omitempty"`
}

// consentPrompt implements GET /authorize/consent: what the client asks the signed-in user for.
func (h *Handler) consentPrompt(ctx *azugo.Context) {
	handle, err := ctx.Query.String("consent")
	if err != nil {
		ctx.Error(err)

		return
	}

	res, err := h.auth.PendingConsent(ctx, h.auth.ReadCookie(ctx, h.auth.Config().CookieName), handle)
	if err != nil {
		ctx.Error(err)

		return
	}

	scopes := make([]consentScope, 0, len(res.Scopes))
	for _, s := range res.Scopes {
		scopes = append(scopes, consentScope{Name: s.Name, Claims: s.Claims})
	}

	ctx.JSON(&struct {
		ClientID      string         `json:"client_id"`
		ClientName    string         `json:"client_name,omitempty"`
		RedirectURI   string         `json:"redirect_uri"`
		Scopes        []consentScope `json:"scopes"`
		ContextClaims []string       `json:"context_claims,omitempty"`
	}{ClientID: res.ClientID, ClientName: res.ClientName, RedirectURI: res.RedirectURI, Scopes: scopes, ContextClaims: res.ContextClaims})
}

// resolveConsent implements POST /authorize/consent: a JSON body is answered with the redirect to
// follow, a plain HTML form is redirected.
func (h *Handler) resolveConsent(ctx *azugo.Context) {
	var in struct {
		Consent  string   `json:"consent"`
		Approve  bool     `json:"approve"`
		Scopes   []string `json:"scopes"`
		Remember bool     `json:"remember"`
	}

	isJSON := ctx.IsContentType(http.ContentTypeJSON)

	if isJSON {
		if err := ctx.Body.JSON(&in); err != nil {
			ctx.Error(err)

			return
		}
	} else {
		handle, err := ctx.Form.String("consent")
		if err != nil {
			ctx.Error(err)

			return
		}

		approve, err := ctx.Form.BoolOptional("approve")
		if err != nil {
			ctx.Error(err)

			return
		}

		remember, err := ctx.Form.BoolOptional("remember")
		if err != nil {
			ctx.Error(err)

			return
		}

		scopes, err := ctx.Form.Values("scope")
		if err != nil {
			ctx.Error(err)

			return
		}

		in.Consent = handle
		in.Approve = approve != nil && *approve
		in.Remember = remember != nil && *remember
		in.Scopes = scopes

		// Form.Values splits at commas, which a scope may contain.
		if ctx.IsContentType(http.ContentTypeFormURLEncoded) {
			in.Scopes = nil

			for _, v := range ctx.Request().PostArgs().PeekMulti("scope") {
				in.Scopes = append(in.Scopes, string(v))
			}
		}
	}

	res, err := h.auth.ResolveConsent(ctx, auth.ConsentDecision{
		SessionToken: h.auth.ReadCookie(ctx, h.auth.Config().CookieName),
		Consent:      in.Consent,
		Approve:      in.Approve,
		Scopes:       in.Scopes,
		Remember:     in.Remember,
		IP:           ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	if !isJSON {
		ctx.RedirectUnsafe(authorizeTarget(ctx, res))

		return
	}

	ctx.JSON(&struct {
		RedirectTo string `json:"redirect_to"`
	}{RedirectTo: authorizeTarget(ctx, res)})
}

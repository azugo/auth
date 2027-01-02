package routes

import (
	"example/portal/views"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"azugo.io/templ"
)

// consentPage asks the signed-in user to approve a third-party client; its form is answered by
// POST /auth/authorize/consent.
func (r *router) consentPage(ctx *azugo.Context) {
	handle, err := ctx.Query.String("consent")
	if err != nil {
		ctx.Error(err)

		return
	}

	prompt, err := r.Auth().PendingConsent(ctx, r.Auth().ReadCookie(ctx, r.Auth().Config().CookieName), handle)
	if err != nil {
		ctx.Error(err)

		return
	}

	// A framed page could trick the user into approving.
	ctx.Header.Set(http.HeaderContentSecurityPolicy, "frame-ancestors 'none'")
	ctx.Header.Set(http.HeaderXFrameOptions, "DENY")

	templ.Render(ctx, views.Consent(handle, prompt))
}

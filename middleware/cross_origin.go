package middleware

import (
	"azugo.io/auth"
	"azugo.io/auth/dpop"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// CrossOriginCookie refuses a request without an Authorization credential, which no browser
// attaches on its own, unless the browser proves it same-origin.
func CrossOriginCookie() azugo.RequestHandlerFunc {
	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if tok, _ := dpop.Credential(ctx.Header.Get(http.HeaderAuthorization)); tok == "" && !ctx.IsSameOrigin() {
				ctx.Error(auth.NewOAuthError(http.StatusForbidden, auth.ErrCodeAccessDenied, "cross-site request"))

				return
			}

			next(ctx)
		}
	}
}

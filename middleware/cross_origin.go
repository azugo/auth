package middleware

import (
	"azugo.io/auth/dpop"

	"azugo.io/azugo"
	"azugo.io/azugo/middleware"
	"azugo.io/core/http"
)

// CrossOriginCookie refuses a state-changing request a page of another origin sent with the
// session cookie as its credential, through azugo's middleware.CrossOriginProtection; a request
// carrying an Authorization credential passes, as the browser does not attach one on its own.
func CrossOriginCookie() azugo.RequestHandlerFunc {
	protect := middleware.CrossOriginProtection()

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		guarded := protect(next)

		return func(ctx *azugo.Context) {
			if tok, _ := dpop.Credential(ctx.Header.Get(http.HeaderAuthorization)); tok != "" {
				next(ctx)

				return
			}

			guarded(ctx)
		}
	}
}

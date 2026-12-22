package middleware

import (
	"strings"

	"azugo.io/auth/dpop"

	"azugo.io/azugo"
	"azugo.io/azugo/middleware"
	"azugo.io/core/http"
)

// CrossOriginCookie refuses a request without an Authorization credential, which no browser
// attaches on its own, unless the browser proves it same-origin or it comes from a trusted
// origin, "scheme://host[:port]".
func CrossOriginCookie(trusted ...string) azugo.RequestHandlerFunc {
	origins := make(map[string]struct{}, len(trusted))
	for _, origin := range trusted {
		origins[strings.ToLower(origin)] = struct{}{}
	}

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if tok, _ := dpop.Credential(ctx.Header.Get(http.HeaderAuthorization)); tok == "" && !ctx.IsSameOrigin() {
				if _, ok := origins[strings.ToLower(ctx.Header.Get(http.HeaderOrigin))]; ok {
					next(ctx)

					return
				}

				ctx.Error(middleware.CrossOriginError{})

				return
			}

			next(ctx)
		}
	}
}

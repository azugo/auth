// Package middleware provides azugo HTTP middleware over the transport-free auth service.
package middleware

import (
	"errors"
	"slices"
	"strings"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"go.uber.org/zap"
)

// AuthOption configures Auth.
type AuthOption interface {
	apply(o *authOptions)
}

type authOptions struct {
	useCookie bool
	useAPIKey bool
	// thirdParty accepts user tokens of third-party clients.
	thirdParty bool
	audiences  []string
}

// Cookie enables the session cookie as a credential source.
func Cookie() AuthOption {
	return cookieOption{}
}

type cookieOption struct{}

func (cookieOption) apply(o *authOptions) {
	o.useCookie = true
}

// APIKey enables API key tokens as a credential source when the Auth has an API key store.
func APIKey() AuthOption {
	return apiKeyOption{}
}

type apiKeyOption struct{}

func (apiKeyOption) apply(o *authOptions) {
	o.useAPIKey = true
}

// ThirdPartyClients also accepts the tokens users' consent gave third-party clients; the routes must
// then check the token's scope. Without it only those Audience names are accepted.
func ThirdPartyClients() AuthOption {
	return thirdPartyOption{}
}

type thirdPartyOption struct{}

func (thirdPartyOption) apply(o *authOptions) {
	o.thirdParty = true
}

// Audience restricts Auth to credentials issued to one of the given client IDs.
func Audience(clientIDs ...string) AuthOption {
	return audience(clientIDs)
}

type audience []string

func (o audience) apply(opts *authOptions) {
	opts.audiences = o
}

// Auth resolves the current user from the Authorization if present; a credential failing its
// DPoP binding is answered with the RFC 9449 challenge. A user's token held by a third-party client
// is not accepted unless ThirdPartyClients or Audience allows it and the user's consent stands.
func Auth(a *auth.Auth, opts ...AuthOption) azugo.RequestHandlerFunc {
	var o authOptions
	for _, opt := range opts {
		opt.apply(&o)
	}

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			tok, err := a.ReadAccessToken(ctx)
			header := tok != ""

			if err == nil && tok == "" && o.useCookie {
				tok = a.ReadSessionCookie(ctx)
			}

			// Opaque PASETO tokens validate through the session-store introspection, JWT
			// bearer tokens by signature + revocation deny-list.
			var (
				info   auth.UserInfo
				sess   *session.Session
				claims token.AccessTokenClaims
			)

			switch {
			case err != nil:
				// A credential failing its DPoP binding is answered with the RFC 9449 challenge.
				ctx.Error(err)

				return
			// API keys are Authorization header credentials only.
			case o.useAPIKey && header && strings.HasPrefix(tok, "v4.local."):
				info, sess, err = a.IntrospectWithAPIKey(ctx, tok)
			case strings.HasPrefix(tok, "v4.local."):
				info, sess, err = a.IntrospectToken(ctx, tok)
			case tok != "":
				info, claims, err = a.ValidateJWTAccessToken(ctx, tok)

				// A token that could not be checked is not an invalid one.
				if oe, ok := errors.AsType[*auth.OAuthError](err); ok && oe.StatusCode() >= http.StatusInternalServerError {
					ctx.Error(err)

					return
				}
			default:
				err = token.ErrInvalidToken
			}

			accepted := err == nil && (len(o.audiences) == 0 || slices.Contains(o.audiences, info.ClientID))

			// A client_credentials token or a subject API key acts for no user.
			if accepted && (sess != nil || claims.SessionID != "") {
				cl, err := a.Clients().GetClient(ctx, info.ClientID)
				if err != nil && !errors.Is(err, client.ErrNotFound) {
					a.Log(ctx).Error("failed to look up the client of a token", zap.Error(err))
					ctx.Error(auth.NewOAuthErrorFrom(err))

					return
				}

				// A third-party client's token without a consent is from before it became one.
				accepted = err == nil && (!cl.ThirdParty() || (claims.ConsentID != "" && (o.thirdParty || len(o.audiences) > 0)))
			}

			if accepted {
				ctx.SetUser(info.ToUser())

				// Every accepted request is session activity.
				switch {
				case sess != nil:
					a.RecordActivity(ctx, sess)
				default:
					a.RecordSessionActivity(ctx, claims.SessionID)
				}
			}

			next(ctx)
		}
	}
}

package routes

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"strings"
	"time"

	"example/portal"
	"example/portal/views"

	"azugo.io/auth"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"azugo.io/templ"
)

// partnerCookie holds the state and PKCE verifier of a partner sign-in in progress.
const partnerCookie = "partner_login"

// partnerPage is the partner's own page, offering to sign in with the portal.
func (r *router) partnerPage(ctx *azugo.Context) {
	templ.Render(ctx, views.Partner())
}

// partnerLogin sends the browser to the portal's authorization endpoint.
func (r *router) partnerLogin(ctx *azugo.Context) {
	state := rand.Text()
	// A verifier takes at least 43 characters.
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {portal.PartnerClientID},
		"redirect_uri":          {ctx.BaseURL() + portal.PartnerCallbackPath},
		"scope":                 {"openid profile email"},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}

	if v := ctx.Query.StringOptional("prompt"); v != nil && *v == "consent" {
		q.Set("prompt", *v)
	}

	ctx.Cookie.Set(partnerCookie, state+"."+verifier, azugo.CookieMaxAge(10*time.Minute))
	ctx.Redirect("/auth/authorize?" + q.Encode())
}

// partnerCallback receives the user's answer and shows what the partner learns. A real partner
// calls POST /auth/token and GET /auth/userinfo from its own server instead.
func (r *router) partnerCallback(ctx *azugo.Context) {
	state, verifier, _ := strings.Cut(ctx.Cookie.Get(partnerCookie), ".")
	ctx.Cookie.Clear(partnerCookie)

	got := ctx.Query.StringOptional("state")
	if state == "" || got == nil || subtle.ConstantTimeCompare([]byte(*got), []byte(state)) != 1 {
		ctx.Error(auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "This partner sign-in was not started in this browser or has expired."))

		return
	}

	if v := ctx.Query.StringOptional("error"); v != nil {
		templ.Render(ctx, views.PartnerRefused(*v))

		return
	}

	code, err := ctx.Query.String("code")
	if err != nil {
		ctx.Error(err)

		return
	}

	tok, err := r.Auth().AuthorizationCodeGrant(ctx, auth.AuthorizationCodeGrantRequest{
		Credentials:  auth.ClientCredentials{ClientID: portal.PartnerClientID},
		Code:         code,
		RedirectURI:  ctx.BaseURL() + portal.PartnerCallbackPath,
		CodeVerifier: verifier,
		BaseURL:      ctx.BaseURL(),
		MountPath:    "/auth",
		IP:           ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	info, err := r.Auth().UserInfoClaims(ctx, tok.AccessToken)
	if err != nil {
		ctx.Error(err)

		return
	}

	templ.Render(ctx, views.PartnerSignedIn(tok.Scope, info))
}

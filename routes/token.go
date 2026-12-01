package routes

import (
	"encoding/base64"
	"net/url"
	"strings"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/dpop"

	"azugo.io/azugo"
	"azugo.io/core/http"
)

// token implements POST /token, dispatching on grant_type.
func (h *Handler) token(ctx *azugo.Context) {
	grantType, err := ctx.Form.String("grant_type")
	if err != nil {
		ctx.Error(err)

		return
	}

	proof, err := h.auth.ReadDPoPProof(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	switch grantType {
	case client.GrantTypePassword:
		h.passwordGrant(ctx, proof)
	case client.GrantTypeAuthorizationCode:
		h.authorizationCodeGrant(ctx, proof)
	case client.GrantTypeClientCredentials:
		h.clientCredentialsGrant(ctx, proof)
	default:
		ctx.Error(auth.NewOAuthErrorFrom(auth.ErrUnsupportedGrantType))
	}
}

// clientCredentials collects the client authentication material from the Authorization
// header (client_secret_basic) or the request body (client_secret_post, private_key_jwt).
func (h *Handler) clientCredentials(ctx *azugo.Context) (auth.ClientCredentials, error) {
	var creds auth.ClientCredentials

	if v, err := ctx.Form.StringOptional("client_id"); err != nil {
		return creds, err
	} else if v != nil {
		creds.ClientID = *v
	}

	if v, err := ctx.Form.StringOptional("client_secret"); err != nil {
		return creds, err
	} else if v != nil {
		creds.Secret = *v
	}

	if v, err := ctx.Form.StringOptional("client_assertion_type"); err != nil {
		return creds, err
	} else if v != nil {
		creds.AssertionType = *v
	}

	if v, err := ctx.Form.StringOptional("client_assertion"); err != nil {
		return creds, err
	} else if v != nil {
		creds.Assertion = *v
	}

	basic, ok := strings.CutPrefix(ctx.Header.Get(http.HeaderAuthorization), "Basic ")
	if !ok {
		return creds, nil
	}

	// RFC 6749 §2.3: a request must not use more than one client authentication mechanism.
	if creds.Secret != "" || creds.Assertion != "" {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "multiple client authentication mechanisms")
	}

	raw, err := base64.StdEncoding.DecodeString(basic)
	if err != nil {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "malformed Basic authorization header")
	}

	id, secret, ok := strings.Cut(string(raw), ":")
	if !ok {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "malformed Basic authorization header")
	}

	if id, err = url.QueryUnescape(id); err != nil {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "malformed Basic authorization header")
	}

	if secret, err = url.QueryUnescape(secret); err != nil {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "malformed Basic authorization header")
	}

	if creds.ClientID != "" && creds.ClientID != id {
		return creds, auth.NewOAuthError(http.StatusBadRequest, auth.ErrCodeInvalidRequest, "client_id does not match Basic authorization header")
	}

	creds.ClientID = id
	creds.Secret = secret

	return creds, nil
}

// passwordGrant handles the password grant_type.
func (h *Handler) passwordGrant(ctx *azugo.Context, proof *auth.DPoPProof) {
	creds, err := h.clientCredentials(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	username, err := ctx.Form.String("username")
	if err != nil {
		ctx.Error(err)

		return
	}

	password, err := ctx.Form.String("password")
	if err != nil {
		ctx.Error(err)

		return
	}

	req := auth.LoginRequest{
		Credentials: creds,
		Username:    username,
		Password:    password,
		DPoP:        proof,
		BaseURL:     ctx.BaseURL(),
		MountPath:   h.mountPrefix,
		IP:          ctx.IP().String(),
	}

	if v, err := ctx.Form.StringOptional("return_to"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.ReturnTo = *v
	}

	if v, err := ctx.Form.StringOptional("acr_values"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.ACRValues = *v
	}

	if v, err := ctx.Form.StringOptional("claims"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.Claims = *v
	}

	res, err := h.auth.Login(ctx, req)
	if err != nil {
		ctx.Error(err)

		return
	}

	h.writeLoginResult(ctx, res)
}

// authorizationCodeGrant handles the authorization_code grant_type.
func (h *Handler) authorizationCodeGrant(ctx *azugo.Context, proof *auth.DPoPProof) {
	codeVal, err := ctx.Form.String("code")
	if err != nil {
		ctx.Error(err)

		return
	}

	creds, err := h.clientCredentials(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	req := auth.AuthorizationCodeGrantRequest{
		Credentials: creds,
		Code:        codeVal,
		DPoP:        proof,
		BaseURL:     ctx.BaseURL(),
		MountPath:   h.mountPrefix,
		IP:          ctx.IP().String(),
	}

	if v, err := ctx.Form.StringOptional("redirect_uri"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.RedirectURI = *v
	}

	if v, err := ctx.Form.StringOptional("code_verifier"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.CodeVerifier = *v
	}

	res, err := h.auth.AuthorizationCodeGrant(ctx, req)
	if err != nil {
		ctx.Error(err)

		return
	}

	writeTokenResult(ctx, res)
}

// clientCredentialsGrant handles the client_credentials grant_type.
func (h *Handler) clientCredentialsGrant(ctx *azugo.Context, proof *auth.DPoPProof) {
	creds, err := h.clientCredentials(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	scope := ""

	if v, err := ctx.Form.StringOptional("scope"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		scope = *v
	}

	res, err := h.auth.ClientCredentialsGrant(ctx, auth.ClientCredentialsGrantRequest{
		Credentials: creds,
		Scope:       scope,
		DPoP:        proof,
		BaseURL:     ctx.BaseURL(),
		MountPath:   h.mountPrefix,
		IP:          ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	writeTokenResult(ctx, res)
}

// writeTokenResult writes the access token response with its DPoP-Nonce header.
func writeTokenResult(ctx *azugo.Context, res auth.TokenResult) {
	if res.DPoPNonce != "" {
		ctx.Header.Set(dpop.NonceHeaderName, res.DPoPNonce)
	}

	ctx.JSON(&res)
}

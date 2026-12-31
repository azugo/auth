package routes

import (
	"strings"

	"azugo.io/auth"
	"azugo.io/auth/client"
	"azugo.io/auth/dpop"

	"azugo.io/azugo"
)

// discovery implements GET /.well-known/openid-configuration.
func (h *Handler) discovery(ctx *azugo.Context) {
	issuer := h.auth.Issuer.URL(ctx.BaseURL(), h.mountPrefix)
	kp := h.auth.Keys()

	ep := h.endpoints

	for _, p := range []*string{&ep.Authorize, &ep.Token, &ep.Userinfo, &ep.JWKS, &ep.Revoke, &ep.Introspect, &ep.EndSession} {
		if *p == "" || strings.Contains(*p, "://") {
			continue
		}

		*p = issuer + *p
	}

	confidentialAuthMethods := []string{"client_secret_basic", "client_secret_post", "private_key_jwt"}

	// client_credentials issues signed JWT access tokens, so it is only available - and only
	// advertised - with a key provider.
	grantTypes := []string{client.GrantTypeAuthorizationCode}
	if kp != nil {
		grantTypes = append(grantTypes, client.GrantTypeClientCredentials)
	}

	if _, ok := h.auth.Users().(auth.PasswordAuthenticator); ok {
		grantTypes = append(grantTypes, client.GrantTypePassword)
	}

	// OIDC discovery document (RFC 8414 / OpenID Connect Discovery 1.0).
	doc := struct {
		Issuer                                    string   `json:"issuer"`
		AuthorizationEndpoint                     string   `json:"authorization_endpoint"`
		TokenEndpoint                             string   `json:"token_endpoint"`
		UserinfoEndpoint                          string   `json:"userinfo_endpoint"`
		RevocationEndpoint                        string   `json:"revocation_endpoint"`
		IntrospectionEndpoint                     string   `json:"introspection_endpoint"`
		EndSessionEndpoint                        string   `json:"end_session_endpoint,omitempty"`
		JWKSURI                                   string   `json:"jwks_uri,omitempty"`
		ScopesSupported                           []string `json:"scopes_supported,omitempty"`
		ResponseTypesSupported                    []string `json:"response_types_supported"`
		GrantTypesSupported                       []string `json:"grant_types_supported"`
		CodeChallengeMethodsSupported             []string `json:"code_challenge_methods_supported"`
		TokenEndpointAuthMethodsSupported         []string `json:"token_endpoint_auth_methods_supported"`
		IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported"`
		IDTokenSigningAlgValuesSupported          []string `json:"id_token_signing_alg_values_supported,omitempty"`
		SubjectTypesSupported                     []string `json:"subject_types_supported"`
		ACRValuesSupported                        []string `json:"acr_values_supported,omitempty"`
		DPoPSigningAlgValuesSupported             []string `json:"dpop_signing_alg_values_supported"`
		RequestParameterSupported                 bool     `json:"request_parameter_supported"`
		RequestURIParameterSupported              bool     `json:"request_uri_parameter_supported"`
	}{
		Issuer: issuer,
		// Endpoints
		AuthorizationEndpoint: ep.Authorize,
		TokenEndpoint:         ep.Token,
		UserinfoEndpoint:      ep.Userinfo,
		RevocationEndpoint:    ep.Revoke,
		IntrospectionEndpoint: ep.Introspect,
		EndSessionEndpoint:    ep.EndSession,
		JWKSURI:               ep.JWKS,
		// Supported features
		ResponseTypesSupported:                    []string{"code"},
		GrantTypesSupported:                       grantTypes,
		CodeChallengeMethodsSupported:             []string{"S256"},
		TokenEndpointAuthMethodsSupported:         append([]string{string(client.TokenEndpointAuthNone)}, confidentialAuthMethods...),
		IntrospectionEndpointAuthMethodsSupported: confidentialAuthMethods,
		SubjectTypesSupported:                     []string{"public"},
		DPoPSigningAlgValuesSupported:             dpop.Algorithms,
	}

	for _, lvl := range h.auth.Config().ACRLevels {
		doc.ACRValuesSupported = append(doc.ACRValuesSupported, lvl.Value)
	}

	if kp != nil {
		set, err := kp.KeySet(ctx)
		if err != nil {
			ctx.Error(err)

			return
		}

		doc.ScopesSupported = []string{auth.ScopeOpenID, auth.ScopeProfile, auth.ScopeEmail, auth.ScopePhone}
		doc.IDTokenSigningAlgValuesSupported = set.SigningAlgorithms()
	}

	ctx.JSON(&doc)
}

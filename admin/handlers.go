package admin

import (
	"time"

	"azugo.io/auth"
	"azugo.io/auth/apikey"
	"azugo.io/auth/client"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"github.com/goccy/go-json"
)

// userResponse is User with JSON names; the field set must match User.
type userResponse struct {
	ID                     string                    `json:"id"`
	Name                   string                    `json:"name,omitempty"`
	Contacts               map[string][]auth.Contact `json:"contacts,omitempty"`
	Scope                  string                    `json:"scope,omitempty"`
	Claims                 map[string]any            `json:"claims,omitempty"`
	RequiresPasswordChange bool                      `json:"requires_password_change"`
	Disabled               bool                      `json:"disabled"`
	CreatedAt              time.Time                 `json:"created_at,omitzero"`
	MFAEnabled             bool                      `json:"mfa_enabled"`
	LastAuthenticatedAt    *time.Time                `json:"last_authenticated_at,omitempty"`
}

// listUsers implements GET /users?search=&mfa_enabled=&authenticated_before=.
func (adm *Admin) listUsers(ctx *azugo.Context) {
	q := UserQuery{}

	if v := ctx.Query.StringOptional("search"); v != nil {
		q.Search = *v
	}

	mfaEnabled, err := ctx.Query.BoolOptional("mfa_enabled")
	if err != nil {
		ctx.Error(err)

		return
	}

	q.MFAEnabled = mfaEnabled

	if v := ctx.Query.StringOptional("authenticated_before"); v != nil {
		t, err := time.Parse(time.RFC3339, *v)
		if err != nil {
			ctx.Error(azugo.ParamInvalidError{Name: "authenticated_before", Tag: "datetime", Err: err})

			return
		}

		q.AuthenticatedBefore = &t
	}

	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	users, pages, err := op.ListUsers(ctx, q, ctx.Paging())
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]userResponse, len(users))
	for i, u := range users {
		out[i] = userResponse(u)
	}

	ctx.SetPaging(nil, pages)
	ctx.JSON(out)
}

// getUser implements GET /users/{userID}.
func (adm *Admin) getUser(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	detail, err := op.User(ctx, ctx.Params.String("userID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	ctx.JSON(&struct {
		userResponse

		MFAMethods     []string `json:"mfa_methods,omitempty"`
		ActiveSessions *int     `json:"active_sessions,omitempty"`
	}{
		userResponse:   userResponse(detail.User),
		MFAMethods:     detail.MFAMethods,
		ActiveSessions: detail.ActiveSessions,
	})
}

// disableUser implements POST /users/{userID}/disable.
func (adm *Admin) disableUser(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.DisableUser(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// enableUser implements POST /users/{userID}/enable.
func (adm *Admin) enableUser(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.EnableUser(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// unlockLogin implements POST /users/{userID}/unlock.
func (adm *Admin) unlockLogin(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.UnlockLogin(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// requirePasswordChange implements POST /users/{userID}/require-password-change with an optional
// {"revoke_sessions": bool} body.
func (adm *Admin) requirePasswordChange(ctx *azugo.Context) {
	body, err := ctx.Body.Bytes()
	if err != nil {
		ctx.Error(err)

		return
	}

	var in struct {
		RevokeSessions bool `json:"revoke_sessions"`
	}

	if len(body) > 0 {
		if err := json.Unmarshal(body, &in); err != nil {
			ctx.Error(azugo.BadRequestError{Description: "invalid content", Err: err})

			return
		}
	}

	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RequirePasswordChange(ctx, ctx.Params.String("userID"), in.RevokeSessions)
	}

	writeNoContent(ctx, err)
}

// getSecurity implements GET /users/{userID}/security; a section is left out when its backing
// capability is not configured.
func (adm *Admin) getSecurity(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	sec, err := op.Security(ctx, ctx.Params.String("userID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	type mfaEnrollment struct {
		ID         string     `json:"id"`
		Method     string     `json:"method"`
		Label      string     `json:"label,omitempty"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}

	type identity struct {
		ID         string     `json:"id"`
		Provider   string     `json:"provider"`
		Subject    string     `json:"subject"`
		Email      string     `json:"email,omitempty"`
		LinkedAt   time.Time  `json:"linked_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}

	out := struct {
		Password     *bool           `json:"password,omitempty"`
		MFA          []mfaEnrollment `json:"mfa,omitzero"`
		Identities   []identity      `json:"identities,omitzero"`
		Passwordless []mfaEnrollment `json:"passwordless,omitzero"`
	}{Password: sec.Password}

	if sec.Passwordless != nil {
		out.Passwordless = make([]mfaEnrollment, len(sec.Passwordless))
		for i, c := range sec.Passwordless {
			out.Passwordless[i] = mfaEnrollment(c)
		}
	}

	if sec.MFA != nil {
		out.MFA = make([]mfaEnrollment, len(sec.MFA))
		for i, e := range sec.MFA {
			out.MFA[i] = mfaEnrollment(e)
		}
	}

	if sec.Identities != nil {
		out.Identities = make([]identity, len(sec.Identities))
		for i, l := range sec.Identities {
			out.Identities[i] = identity{ID: l.ID, Provider: l.Provider, Subject: l.Subject, Email: l.Email, LinkedAt: l.LinkedAt, LastUsedAt: l.LastUsedAt}
		}
	}

	ctx.JSON(&out)
}

// sendPasswordReset implements POST /users/{userID}/password-reset: a reset link goes to the user
// only, answering 202 with the method used.
func (adm *Admin) sendPasswordReset(ctx *azugo.Context) {
	var in struct {
		ClientID string `json:"client_id"`
		Method   string `json:"method"`
	}

	if err := ctx.Body.JSON(&in); err != nil {
		ctx.Error(err)

		return
	}

	if in.ClientID == "" {
		ctx.Error(azugo.ParamRequiredError{Name: "client_id"})

		return
	}

	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	method, err := op.SendPasswordReset(ctx, ctx.Params.String("userID"), in.ClientID, in.Method)
	if err != nil {
		writeError(ctx, err)

		return
	}

	ctx.StatusCode(http.StatusAccepted)
	ctx.JSON(&struct {
		Method string `json:"method"`
	}{Method: method})
}

// listSessions implements GET /users/{userID}/sessions?active=.
func (adm *Admin) listSessions(ctx *azugo.Context) {
	activeOnly, err := ctx.Query.BoolOptional("active")
	if err != nil {
		ctx.Error(err)

		return
	}

	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	userID := ctx.Params.String("userID")

	sessions, pages, err := op.ListSessions(ctx, userID, &session.Filter{ActiveOnly: activeOnly != nil && *activeOnly}, ctx.Paging())
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]struct {
		ID           string         `json:"id"`
		ClientID     string         `json:"client_id"`
		Status       session.Status `json:"status"`
		Step         string         `json:"step,omitempty"`
		ACR          string         `json:"acr,omitempty"`
		AMR          []string       `json:"amr,omitempty"`
		AuthProvider string         `json:"auth_provider,omitempty"`
		MFAMethod    string         `json:"mfa_method,omitempty"`
		AuthTime     time.Time      `json:"auth_time,omitzero"`
		CreatedAt    time.Time      `json:"created_at"`
		LastSeen     time.Time      `json:"last_seen"`
		ExpiresAt    time.Time      `json:"expires_at"`
		RevokedAt    *time.Time     `json:"revoked_at,omitempty"`
		Active       bool           `json:"active"`
	}, len(sessions))

	for i, s := range sessions {
		out[i].ID = s.ID
		out[i].ClientID = s.ClientID
		out[i].Status = s.Status
		out[i].Step = s.Step
		out[i].ACR = s.ACR
		out[i].AMR = s.AMR
		out[i].AuthProvider = s.AuthProvider
		out[i].MFAMethod = s.MFAMethod
		out[i].AuthTime = s.AuthTime
		out[i].CreatedAt = s.CreatedAt
		out[i].LastSeen = s.LastSeen
		out[i].ExpiresAt = s.Deadline()
		out[i].RevokedAt = s.RevokedAt
		out[i].Active = s.Active()
	}

	ctx.SetPaging(map[string]string{"userID": userID}, pages)
	ctx.JSON(out)
}

// revokeSession implements DELETE /users/{userID}/sessions/{sessionID}.
func (adm *Admin) revokeSession(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeSession(ctx, ctx.Params.String("userID"), ctx.Params.String("sessionID"))
	}

	writeNoContent(ctx, err)
}

// revokeSessions implements DELETE /users/{userID}/sessions, answering the revoked session IDs.
func (adm *Admin) revokeSessions(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	ids, err := op.RevokeSessions(ctx, ctx.Params.String("userID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	ctx.JSON(&struct {
		Revoked []string `json:"revoked"`
	}{Revoked: ids})
}

// listMFA implements GET /users/{userID}/mfa.
func (adm *Admin) listMFA(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	enrolled, err := op.ListMFA(ctx, ctx.Params.String("userID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]struct {
		ID         string     `json:"id"`
		Method     string     `json:"method"`
		Label      string     `json:"label,omitempty"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}, len(enrolled))

	for i, e := range enrolled {
		out[i].ID = e.ID
		out[i].Method = e.Method
		out[i].Label = e.Label
		out[i].CreatedAt = e.CreatedAt
		out[i].LastUsedAt = e.LastUsedAt
	}

	ctx.JSON(out)
}

// listCredentials implements GET /users/{userID}/authn.
func (adm *Admin) listCredentials(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	creds, err := op.ListCredentials(ctx, ctx.Params.String("userID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]struct {
		ID         string     `json:"id"`
		Method     string     `json:"method"`
		Label      string     `json:"label,omitempty"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}, len(creds))

	for i, c := range creds {
		out[i].ID = c.ID
		out[i].Method = c.Method
		out[i].Label = c.Label
		out[i].CreatedAt = c.CreatedAt
		out[i].LastUsedAt = c.LastUsedAt
	}

	ctx.JSON(out)
}

// revokeAllCredentials implements DELETE /users/{userID}/authn.
func (adm *Admin) revokeAllCredentials(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeAllCredentials(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// revokeCredential implements DELETE /users/{userID}/authn/{method}/{credentialID}.
func (adm *Admin) revokeCredential(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeCredential(ctx, ctx.Params.String("userID"), ctx.Params.String("method"), ctx.Params.String("credentialID"))
	}

	writeNoContent(ctx, err)
}

// revokeAllMFA implements DELETE /users/{userID}/mfa.
func (adm *Admin) revokeAllMFA(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeAllMFA(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// revokeMFA implements DELETE /users/{userID}/mfa/{method}.
func (adm *Admin) revokeMFA(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeMFA(ctx, ctx.Params.String("userID"), ctx.Params.String("method"))
	}

	writeNoContent(ctx, err)
}

// revokeMFAEnrollment implements DELETE /users/{userID}/mfa/{method}/{enrollmentID}.
func (adm *Admin) revokeMFAEnrollment(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeMFAEnrollment(ctx, ctx.Params.String("userID"), ctx.Params.String("method"), ctx.Params.String("enrollmentID"))
	}

	writeNoContent(ctx, err)
}

// listIdentities implements GET /users/{userID}/identities?provider=.
func (adm *Admin) listIdentities(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	providerName := ""
	if v := ctx.Query.StringOptional("provider"); v != nil {
		providerName = *v
	}

	userID := ctx.Params.String("userID")

	links, pages, err := op.ListIdentities(ctx, userID, providerName, ctx.Paging())
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]struct {
		ID         string     `json:"id"`
		Provider   string     `json:"provider"`
		Subject    string     `json:"subject"`
		Email      string     `json:"email,omitempty"`
		LinkedAt   time.Time  `json:"linked_at"`
		LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	}, len(links))

	for i, l := range links {
		out[i].ID = l.ID
		out[i].Provider = l.Provider
		out[i].Subject = l.Subject
		out[i].Email = l.Email
		out[i].LinkedAt = l.LinkedAt
		out[i].LastUsedAt = l.LastUsedAt
	}

	ctx.SetPaging(map[string]string{"userID": userID}, pages)
	ctx.JSON(out)
}

// unlinkIdentity implements DELETE /users/{userID}/identities/{linkID}.
func (adm *Admin) unlinkIdentity(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.UnlinkIdentity(ctx, ctx.Params.String("userID"), ctx.Params.String("linkID"))
	}

	writeNoContent(ctx, err)
}

// unlinkIdentities implements DELETE /users/{userID}/identities.
func (adm *Admin) unlinkIdentities(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.UnlinkIdentities(ctx, ctx.Params.String("userID"))
	}

	writeNoContent(ctx, err)
}

// listAPIKeys implements GET /users/{userID}/apikeys?active=.
func (adm *Admin) listAPIKeys(ctx *azugo.Context) {
	activeOnly, err := ctx.Query.BoolOptional("active")
	if err != nil {
		ctx.Error(err)

		return
	}

	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	userID := ctx.Params.String("userID")

	keys, pages, err := op.ListAPIKeys(ctx, userID, &apikey.Filter{ActiveOnly: activeOnly != nil && *activeOnly}, ctx.Paging())
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]struct {
		ID        string     `json:"id"`
		ClientID  string     `json:"client_id,omitempty"`
		Name      string     `json:"name"`
		Scope     string     `json:"scope"`
		CreatedAt time.Time  `json:"created_at"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
		RevokedAt *time.Time `json:"revoked_at,omitempty"`
		RotatedAt *time.Time `json:"rotated_at,omitempty"`
	}, len(keys))

	for i, k := range keys {
		out[i].ID = k.ID
		out[i].ClientID = k.ClientID
		out[i].Name = k.Name
		out[i].Scope = k.Scope
		out[i].CreatedAt = k.CreatedAt
		out[i].ExpiresAt = k.ExpiresAt
		out[i].RevokedAt = k.RevokedAt
		out[i].RotatedAt = k.RotatedAt
	}

	ctx.SetPaging(map[string]string{"userID": userID}, pages)
	ctx.JSON(out)
}

// revokeAPIKey implements DELETE /users/{userID}/apikeys/{keyID}.
func (adm *Admin) revokeAPIKey(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err == nil {
		err = op.RevokeAPIKey(ctx, ctx.Params.String("userID"), ctx.Params.String("keyID"))
	}

	writeNoContent(ctx, err)
}

type clientResponse struct {
	ID                          string                         `json:"id"`
	Name                        string                         `json:"name,omitempty"`
	Public                      bool                           `json:"public"`
	PublicKey                   string                         `json:"public_key,omitempty"`
	GrantTypes                  []string                       `json:"grant_types,omitempty"`
	Scopes                      []string                       `json:"scopes,omitempty"`
	RedirectURIs                []string                       `json:"redirect_uris,omitempty"`
	RequirePKCE                 bool                           `json:"require_pkce"`
	DPoPPolicy                  client.DPoPPolicy              `json:"dpop_policy,omitempty"`
	ResponseMode                client.ResponseMode            `json:"response_mode,omitempty"`
	StepRedirectURI             string                         `json:"step_redirect_uri,omitempty"`
	AccessTokenType             client.AccessTokenType         `json:"access_token_type,omitempty"`
	TokenEndpointAuthMethod     client.TokenEndpointAuthMethod `json:"token_endpoint_auth_method,omitempty"`
	IDTokenSignedResponseAlg    string                         `json:"id_token_signed_response_alg,omitempty"`
	MFAPolicy                   client.MFAPolicy               `json:"mfa_policy,omitempty"`
	RegistrationPolicy          client.RegistrationPolicy      `json:"registration_policy,omitempty"`
	AllowedMFAMethods           []string                       `json:"allowed_mfa_methods,omitempty"`
	AllowedPasswordResetMethods []string                       `json:"allowed_password_reset_methods,omitempty"`
	AllowedAuthMethods          []string                       `json:"allowed_auth_methods,omitempty"`
	DefaultACR                  string                         `json:"default_acr,omitempty"`
	MinACR                      string                         `json:"min_acr,omitempty"`
	AllowedACRValues            []string                       `json:"allowed_acr_values,omitempty"`
	FederatedLogout             bool                           `json:"federated_logout"`
	PostLogoutRedirectURIs      []string                       `json:"post_logout_redirect_uris,omitempty"`
	ContextClaims               []string                       `json:"context_claims,omitempty"`
}

func newClientResponse(cl *client.Client) clientResponse {
	return clientResponse{
		ID:                          cl.ID,
		Name:                        cl.Name,
		Public:                      cl.Public,
		PublicKey:                   cl.PublicKey,
		GrantTypes:                  cl.GrantTypes,
		Scopes:                      cl.Scopes,
		RedirectURIs:                cl.RedirectURIs,
		RequirePKCE:                 cl.RequirePKCE,
		DPoPPolicy:                  cl.DPoPPolicy,
		ResponseMode:                cl.ResponseMode,
		StepRedirectURI:             cl.StepRedirectURI,
		AccessTokenType:             cl.AccessTokenType,
		TokenEndpointAuthMethod:     cl.TokenEndpointAuthMethod,
		IDTokenSignedResponseAlg:    cl.IDTokenSignedResponseAlg,
		MFAPolicy:                   cl.MFAPolicy,
		RegistrationPolicy:          cl.RegistrationPolicy,
		AllowedMFAMethods:           cl.AllowedMFAMethods,
		AllowedPasswordResetMethods: cl.AllowedPasswordResetMethods,
		AllowedAuthMethods:          cl.AllowedAuthMethods,
		DefaultACR:                  cl.DefaultACR,
		MinACR:                      cl.MinACR,
		AllowedACRValues:            cl.AllowedACRValues,
		FederatedLogout:             cl.FederatedLogout,
		PostLogoutRedirectURIs:      cl.PostLogoutRedirectURIs,
		ContextClaims:               cl.ContextClaims,
	}
}

// listClients implements GET /clients.
func (adm *Admin) listClients(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	clients, pages, err := op.ListClients(ctx, ctx.Paging())
	if err != nil {
		writeError(ctx, err)

		return
	}

	out := make([]clientResponse, len(clients))
	for i, cl := range clients {
		out[i] = newClientResponse(cl)
	}

	ctx.SetPaging(nil, pages)
	ctx.JSON(out)
}

// getClient implements GET /clients/{clientID}.
func (adm *Admin) getClient(ctx *azugo.Context) {
	op, err := adm.operator(ctx)
	if err != nil {
		writeError(ctx, err)

		return
	}

	cl, err := op.Client(ctx, ctx.Params.String("clientID"))
	if err != nil {
		writeError(ctx, err)

		return
	}

	ctx.JSON(newClientResponse(cl))
}

// writeNoContent answers 204, or err when set.
func writeNoContent(ctx *azugo.Context, err error) {
	if err != nil {
		writeError(ctx, err)

		return
	}

	ctx.StatusCode(http.StatusNoContent)
}

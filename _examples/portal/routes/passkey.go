package routes

import (
	"slices"

	"azugo.io/auth"
	"azugo.io/auth/authn/passkey"

	"azugo.io/azugo"
	"github.com/goccy/go-json"
)

// passkeyChallenge is what the page script needs to run a WebAuthn ceremony.
type passkeyChallenge struct {
	State     string `json:"state"`
	PublicKey any    `json:"public_key"`
}

// passkeysOffered reports whether the portal client may sign in with a passkey.
func (r *router) passkeysOffered(ctx *azugo.Context) bool {
	methods, err := r.Auth().LoginMethods(ctx, portalClientID)

	return err == nil && slices.ContainsFunc(methods, func(m auth.LoginMethod) bool { return m.Name == passkey.DriverName })
}

// passkeyResponse reads the WebAuthn response the page script put into the submitted form.
func passkeyResponse(ctx *azugo.Context) (map[string]any, error) {
	raw, err := ctx.Form.StringOptional("response")
	if err != nil || raw == nil {
		return nil, err
	}

	var response map[string]any
	// A malformed response is refused by the library as a failed verification.
	_ = json.Unmarshal([]byte(*raw), &response)

	return response, nil
}

// passkeyBegin opens a passkey sign-in and answers the WebAuthn request options as JSON.
func (r *router) passkeyBegin(ctx *azugo.Context) {
	req := auth.PasswordlessBeginRequest{
		Method:   passkey.DriverName,
		ClientID: portalClientID,
		Binding:  r.Auth().ReadCookie(ctx, r.Auth().PasswordlessBindingCookieName()),
		BaseURL:  ctx.BaseURL(),
		IP:       ctx.IP().String(),
	}

	if v, err := ctx.Form.StringOptional("return_to"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.ReturnTo = *v
	}

	res, err := r.Auth().BeginPasswordless(ctx, req)
	if err != nil {
		ctx.Error(err)

		return
	}

	r.Auth().WriteCookie(ctx, res.Cookie)
	ctx.JSON(&passkeyChallenge{State: res.State, PublicKey: res.Data["publicKey"]})
}

// passkeyLogin finishes a passkey sign-in with the response the page script collected.
func (r *router) passkeyLogin(ctx *azugo.Context) {
	req := auth.PasswordlessFinishRequest{
		Method:  passkey.DriverName,
		Binding: r.Auth().ReadCookie(ctx, r.Auth().PasswordlessBindingCookieName()),
		BaseURL: ctx.BaseURL(),
		IP:      ctx.IP().String(),
	}

	returnTo := ""
	if v, err := ctx.Form.StringOptional("return_to"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		returnTo = *v
	}

	if v, err := ctx.Form.StringOptional("state"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.State = *v
	}

	response, err := passkeyResponse(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	req.Response = response

	res, err := r.Auth().FinishPasswordless(ctx, req)
	if err != nil {
		if r.fatal(ctx, err, returnTo) {
			return
		}

		ctx.Flash.FieldError("passkey", errorMessage(err, "That passkey could not be used to sign in."))
		ctx.Redirect(pageURL("/login", returnTo))

		return
	}

	r.Auth().WriteCookie(ctx, res.ClearCookie)
	r.finishStep(ctx, res.Login, returnTo)
}

// passkeyEnrollBegin opens a passkey enrollment and answers the WebAuthn creation options as JSON.
func (r *router) passkeyEnrollBegin(ctx *azugo.Context) {
	res, err := r.Auth().BeginPasswordlessEnroll(ctx, auth.PasswordlessEnrollRequest{
		Token:  r.Auth().ReadSessionToken(ctx),
		Method: passkey.DriverName,
		IP:     ctx.IP().String(),
	})
	if err != nil {
		ctx.Error(err)

		return
	}

	ctx.JSON(&passkeyChallenge{State: res.State, PublicKey: res.Data["publicKey"]})
}

// passkeyEnroll stores the passkey the page script created.
func (r *router) passkeyEnroll(ctx *azugo.Context) {
	req := auth.PasswordlessEnrollRequest{
		Token:  r.Auth().ReadSessionToken(ctx),
		Method: passkey.DriverName,
		IP:     ctx.IP().String(),
	}

	if v, err := ctx.Form.StringOptional("state"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.State = *v
	}

	if v, err := ctx.Form.StringOptional("label"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		req.Label = *v
	}

	response, err := passkeyResponse(ctx)
	if err != nil {
		ctx.Error(err)

		return
	}

	req.Response = response

	if _, err := r.Auth().FinishPasswordlessEnroll(ctx, req); err != nil {
		if r.fatal(ctx, err, "/security") {
			return
		}

		ctx.Flash.FieldError("passkey", errorMessage(err, "The passkey could not be added."))
	}

	ctx.Redirect("/security")
}

// passkeyRename labels one of the caller's passkeys.
func (r *router) passkeyRename(ctx *azugo.Context) {
	label := ""
	if v, err := ctx.Form.StringOptional("label"); err != nil {
		ctx.Error(err)

		return
	} else if v != nil {
		label = *v
	}

	if err := r.Auth().RenamePasswordlessCredential(ctx, r.Auth().ReadSessionToken(ctx), passkey.DriverName, ctx.Params.String("id"), label); err != nil {
		if r.fatal(ctx, err, "/security") {
			return
		}

		ctx.Flash.FieldError("passkey", errorMessage(err, "The passkey could not be renamed."))
	}

	ctx.Redirect("/security")
}

// passkeyRevoke removes one of the caller's passkeys.
func (r *router) passkeyRevoke(ctx *azugo.Context) {
	if err := r.Auth().RevokePasswordlessCredential(ctx, r.Auth().ReadSessionToken(ctx), passkey.DriverName, ctx.Params.String("id")); err != nil {
		if r.fatal(ctx, err, "/security") {
			return
		}

		ctx.Flash.FieldError("passkey", errorMessage(err, "The passkey could not be removed."))
	}

	ctx.Redirect("/security")
}

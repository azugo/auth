package routes

import (
	"context"
	"net/url"
	"testing"
	"time"

	"azugo.io/auth"
	"azugo.io/auth/authn"
	"azugo.io/auth/authn/maglink"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// linkMailer hands each sent link to the test.
type linkMailer chan maglink.Message

func (m linkMailer) Send(_ context.Context, msg maglink.Message) error {
	m <- msg

	return nil
}

func sameOrigin(tc *azugo.TestClient) azugo.TestClientOption {
	return tc.WithHeader("Sec-Fetch-Site", "same-origin")
}

func TestAuthnBeginRefusesCrossSite(t *testing.T) {
	mailer := make(linkMailer, 1)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	resp, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "attacker@example.com"}, tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 403))

	// An Authorization header the routes never read does not lift the check.
	bearer, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "attacker@example.com"}, tc.WithHeader("Sec-Fetch-Site", "cross-site"), tc.WithHeader("Authorization", "Bearer x"))
	defer fasthttp.ReleaseResponse(bearer)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(bearer.StatusCode(), 403))
	qt.Check(t, qt.HasLen(mailer, 0))
	qt.Check(t, qt.HasLen(tc.Cookies(), 0))

	// A non-browser client sends no origin headers and may begin.
	native, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com"})
	defer fasthttp.ReleaseResponse(native)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(native.StatusCode(), 200))
	<-mailer
}

func TestAuthnLinkSignIn(t *testing.T) {
	mailer := make(linkMailer, 1)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	resp, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com", "return_to": "/home"}, sameOrigin(tc))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	begin := decodeJSON[struct {
		State       string `json:"state"`
		Interaction string `json:"interaction"`
	}](t, resp)
	qt.Check(t, qt.Equals(begin.Interaction, authn.InteractionLink))

	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)

	qt.Assert(t, qt.IsNil(c.ParseBytes(resp.Header.Peek("Set-Cookie"))))
	qt.Check(t, qt.Equals(string(c.Key()), "__Secure-session_authn"))

	var msg maglink.Message

	select {
	case msg = <-mailer:
	case <-time.After(5 * time.Second):
		t.Fatal("no link was sent")
	}

	qt.Check(t, qt.Equals(msg.State, begin.State))

	link, err := url.Parse(msg.URL)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(link.Path, "/auth/authn/email/finish"))

	// The link opened in another browser, such as a mail scanner, does not sign in and leaves the flow usable.
	resp2, err := app.TestClient().Get(link.RequestURI())
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 400))

	// The browser that asked for it signs in, once.
	resp5, err := tc.Get(link.RequestURI())
	defer fasthttp.ReleaseResponse(resp5)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp5.StatusCode(), 302))
	qt.Check(t, qt.Equals(string(resp5.Header.Peek("Location")), "/home"))
	qt.Check(t, qt.StringContains(resp5.Header.String(), "__Secure-session="))

	resp6, err := tc.Get(link.RequestURI())
	defer fasthttp.ReleaseResponse(resp6)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp6.StatusCode(), 400))
}

func TestAuthnPostFinish(t *testing.T) {
	mailer := make(linkMailer, 1)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	resp, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com", "return_to": "/home"}, sameOrigin(tc))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))

	msg := <-mailer

	// An application page completes the link itself.
	resp2, err := tc.PostJSON("/auth/authn/email/finish", map[string]any{"state": msg.State, "response": map[string]any{"token": msg.Token}}, sameOrigin(tc))
	defer fasthttp.ReleaseResponse(resp2)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp2.StatusCode(), 303))
	qt.Check(t, qt.Equals(string(resp2.Header.Peek("Location")), "/home"))
	qt.Check(t, qt.StringContains(resp2.Header.String(), "__Secure-session="))
}

func TestAuthnUnknownMethod(t *testing.T) {
	a := newExternalTestAuth(t)
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	resp, err := tc.PostJSON("/auth/authn/nope/begin", map[string]any{"client_id": "ssr"}, tc.WithHeader("Sec-Fetch-Site", "same-origin"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 404))
}

// sentMail is one send with the context it ran on.
type sentMail struct {
	ctx context.Context
	msg maglink.Message
}

// ctxMailer hands each send and its context to the test.
type ctxMailer chan sentMail

func (m ctxMailer) Send(ctx context.Context, msg maglink.Message) error {
	m <- sentMail{ctx: ctx, msg: msg}

	return nil
}

func TestAuthnDeliveryOutlivesRequest(t *testing.T) {
	mailer := make(ctxMailer, 1)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	resp, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com"}, sameOrigin(tc), tc.WithHeader("Accept-Language", "lv"), tc.WithHeader("User-Agent", "test/1.0"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

	// The send runs off the request, which it learns about from the origin.
	sent := <-mailer
	qt.Check(t, qt.IsNil(azugo.RequestContext(sent.ctx)))
	qt.Check(t, qt.IsNil(sent.ctx.Err()))
	qt.Check(t, qt.Not(qt.Equals(sent.msg.Origin.RequestID, "")))
	qt.Check(t, qt.Equals(sent.msg.Origin.AcceptLanguage, "lv"))
	qt.Check(t, qt.Equals(sent.msg.Origin.UserAgent, "test/1.0"))
	qt.Check(t, qt.Not(qt.Equals(sent.msg.Origin.BaseURL, "")))
}

func TestAuthnResendKeepsEarlierLink(t *testing.T) {
	mailer := make(linkMailer, 2)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a)

	tc := app.TestClient()

	var sent []maglink.Message

	for range 2 {
		resp, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com", "return_to": "/home"}, sameOrigin(tc))
		defer fasthttp.ReleaseResponse(resp)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), 200))

		sent = append(sent, <-mailer)
	}

	first := sent[0]

	link, err := url.Parse(first.URL)
	qt.Assert(t, qt.IsNil(err))

	resp, err := tc.Get(link.RequestURI())
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 302))
	qt.Check(t, qt.Equals(string(resp.Header.Peek("Location")), "/home"))
}

func TestAuthnBeginTrustedOrigin(t *testing.T) {
	mailer := make(linkMailer, 1)
	a := newExternalTestAuth(t, auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)})))
	app := newTestApp(t)
	Bind(app, "/auth", a, TrustedOrigins{"https://app.example.com"})

	tc := app.TestClient()
	sameSite := tc.WithHeader("Sec-Fetch-Site", "same-site")

	// A page of a trusted origin may begin; any other origin is still refused.
	other, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com"}, sameSite, tc.WithHeader("Origin", "https://evil.example.com"))
	defer fasthttp.ReleaseResponse(other)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(other.StatusCode(), 403))

	trusted, err := tc.PostJSON("/auth/authn/email/begin", map[string]any{"client_id": "ssr", "hint": "alice@example.com"}, sameSite, tc.WithHeader("Origin", "https://app.example.com"))
	defer fasthttp.ReleaseResponse(trusted)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(trusted.StatusCode(), 200))
	<-mailer

	// The trusted origin also reaches the session-cookie routes a sign-in may need next.
	step, err := tc.Post("/auth/session/activity", nil, sameSite, tc.WithHeader("Origin", "https://app.example.com"))
	defer fasthttp.ReleaseResponse(step)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(step.StatusCode(), 403)))

	refused, err := tc.Post("/auth/session/activity", nil, sameSite, tc.WithHeader("Origin", "https://evil.example.com"))
	defer fasthttp.ReleaseResponse(refused)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(refused.StatusCode(), 403))
}

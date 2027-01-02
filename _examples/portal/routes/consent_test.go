package routes

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"example/portal"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/joho/godotenv"
	"github.com/spf13/cobra"
	"github.com/valyala/fasthttp"
)

// browser follows the portal like a browser would, keeping cookies.
type browser struct {
	t  *testing.T
	tc *azugo.TestClient
}

func newBrowser(t *testing.T) *browser {
	t.Helper()

	env, err := godotenv.Read("../.env")
	qt.Assert(t, qt.IsNil(err))

	for k, v := range env {
		t.Setenv(k, v)
	}

	a, err := portal.New(&cobra.Command{}, "test")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(Init(a)))

	app := azugo.NewTestApp(a.App)
	app.Start(t)
	t.Cleanup(app.Stop)

	return &browser{t: t, tc: app.TestClient()}
}

// follow opens target and every redirect after it, returning the last path and page.
func (b *browser) follow(target string) (string, string) {
	b.t.Helper()

	for range 10 {
		target = strings.TrimPrefix(target, "http://portal.example:9000")

		resp, err := b.tc.Get(target, b.tc.WithHost("portal.example:9000"))
		qt.Assert(b.t, qt.IsNil(err))

		location := string(resp.Header.Peek("Location"))
		body := string(resp.Body())
		status := resp.StatusCode()
		fasthttp.ReleaseResponse(resp)

		if location == "" {
			qt.Assert(b.t, qt.Equals(status, 200), qt.Commentf("%s: %s", target, body))

			return target, body
		}

		target = location
	}

	b.t.Fatal("too many redirects")

	return "", ""
}

// submit posts form and follows the answer.
func (b *browser) submit(target string, form url.Values) (string, string) {
	b.t.Helper()

	resp, err := b.tc.Post(target, []byte(form.Encode()), b.tc.WithHost("portal.example:9000"),
		b.tc.WithHeader("Origin", "http://portal.example:9000"), b.tc.WithHeader("Content-Type", "application/x-www-form-urlencoded"))
	qt.Assert(b.t, qt.IsNil(err))

	location := string(resp.Header.Peek("Location"))
	body := string(resp.Body())
	fasthttp.ReleaseResponse(resp)
	qt.Assert(b.t, qt.Not(qt.Equals(location, "")), qt.Commentf("%s: %s", target, body))

	return b.follow(location)
}

func returnTo(t *testing.T, target string) string {
	t.Helper()

	u, err := url.Parse(target)
	qt.Assert(t, qt.IsNil(err))

	return u.Query().Get("return_to")
}

var consentField = regexp.MustCompile(`name="consent" value="([^"]+)"`)

func consentHandle(t *testing.T, page string) string {
	t.Helper()

	m := consentField.FindStringSubmatch(page)
	qt.Assert(t, qt.HasLen(m, 2), qt.Commentf("%s", page))

	return m[1]
}

func TestPartnerConsent(t *testing.T) {
	b := newBrowser(t)

	// Signing in and the portal rules come first, then the same request continues.
	at, _ := b.follow("/partner/login")
	qt.Assert(t, qt.IsTrue(strings.HasPrefix(at, "/login?")), qt.Commentf("%s", at))

	at, _ = b.submit("/login", url.Values{"username": {"user"}, "password": {"user123"}, "return_to": {returnTo(t, at)}})
	qt.Assert(t, qt.IsTrue(strings.HasPrefix(at, "/rules?")), qt.Commentf("%s", at))

	at, page := b.submit("/rules", url.Values{"accept": {"1"}, "version": {portal.RulesVersion}, "return_to": {returnTo(t, at)}})
	qt.Assert(t, qt.IsTrue(strings.HasPrefix(at, "/consent?")), qt.Commentf("%s", at))
	qt.Check(t, qt.StringContains(page, "Example Partner"))
	qt.Check(t, qt.StringContains(page, "rules_version"))

	// The partner is returned to on the portal's own address only.
	qt.Check(t, qt.StringContains(page, "http://portal.example:9000/partner/callback"))

	resp, err := b.tc.Get("/auth/authorize?response_type=code&client_id=partner&redirect_uri=http%3A%2F%2Fevil.example%2Fpartner%2Fcallback", b.tc.WithHost("portal.example:9000"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), 400))
	fasthttp.ReleaseResponse(resp)

	// Denied.
	_, page = b.submit("/auth/authorize/consent", url.Values{"consent": {consentHandle(t, page)}, "scope": {"openid", "email"}, "approve": {"false"}})
	qt.Check(t, qt.StringContains(page, "You did not allow access"))

	// The partner learns only what was approved.
	_, page = b.follow("/partner/login")
	_, page = b.submit("/auth/authorize/consent", url.Values{"consent": {consentHandle(t, page)}, "scope": {"openid", "profile"}, "approve": {"true"}, "remember": {"true"}})
	qt.Check(t, qt.StringContains(page, "Portal User"))
	qt.Check(t, qt.Not(qt.StringContains(page, "user@example.com")))

	// The partner still asks for the email left out, so the user is asked again.
	_, page = b.follow("/partner/login")
	_, page = b.submit("/auth/authorize/consent", url.Values{"consent": {consentHandle(t, page)}, "scope": {"openid", "profile", "email"}, "approve": {"true"}, "remember": {"true"}})
	qt.Check(t, qt.StringContains(page, "user@example.com"))

	// Remembered.
	at, page = b.follow("/partner/login")
	qt.Check(t, qt.IsTrue(strings.HasPrefix(at, "/partner/callback?")), qt.Commentf("%s", at))
	qt.Check(t, qt.StringContains(page, "user@example.com"))

	at, _ = b.follow("/partner/login?prompt=consent")
	qt.Check(t, qt.IsTrue(strings.HasPrefix(at, "/consent?")), qt.Commentf("%s", at))
}

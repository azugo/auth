package middleware

import (
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

func TestCrossOriginCookie(t *testing.T) {
	app := newTestApp(t)
	app.Use(CrossOriginCookie("https://app.example.com"))
	app.Post("/", func(ctx *azugo.Context) { ctx.Text("ok") })
	app.Get("/", func(ctx *azugo.Context) { ctx.Text("ok") })

	tc := app.TestClient()
	crossSite := tc.WithHeader("Sec-Fetch-Site", "cross-site")

	for name, tt := range map[string]struct {
		get  bool
		opts []azugo.TestClientOption
		want int
	}{
		"cross-site cookie change": {opts: []azugo.TestClientOption{crossSite}, want: 403},
		"same-origin change":       {opts: []azugo.TestClientOption{tc.WithHeader("Sec-Fetch-Site", "same-origin")}, want: 200},
		"unproven origin change":   {want: 403},
		"cross-site bearer change": {opts: []azugo.TestClientOption{crossSite, tc.WithHeader("Authorization", "Bearer tok")}, want: 200},
		"cross-site read":          {get: true, opts: []azugo.TestClientOption{crossSite}, want: 403},
		"trusted origin change":    {opts: []azugo.TestClientOption{tc.WithHeader("Sec-Fetch-Site", "same-site"), tc.WithHeader("Origin", "https://App.example.com")}, want: 200},
		"untrusted origin change":  {opts: []azugo.TestClientOption{tc.WithHeader("Sec-Fetch-Site", "same-site"), tc.WithHeader("Origin", "https://evil.example.com")}, want: 403},
		"same-origin read":         {get: true, opts: []azugo.TestClientOption{tc.WithHeader("Sec-Fetch-Site", "same-origin")}, want: 200},
	} {
		t.Run(name, func(t *testing.T) {
			var (
				resp *fasthttp.Response
				err  error
			)

			if tt.get {
				resp, err = tc.Get("/", tt.opts...)
			} else {
				resp, err = tc.Post("/", nil, tt.opts...)
			}

			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(resp.StatusCode(), tt.want))

			// A refusal answers like azugo's CrossOriginProtection.
			if tt.want == 403 {
				qt.Check(t, qt.StringContains(string(resp.Body()), "cross-origin request"))
			}
		})
	}
}

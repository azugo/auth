package auth

import (
	"context"
	"net"
	"testing"

	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"azugo.io/azugo"
	"azugo.io/core/http"
	"azugo.io/core/test"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

func newEventsTestAuth(t *testing.T, opts ...Option) *Auth {
	t.Helper()

	a, err := New(newApp(t), validConfig(), fakeUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(portalClient()), opts...)
	qt.Assert(t, qt.IsNil(err))

	return a
}

// serveEmit emits e from a request to path on a test app that marks the request as traced.
func serveEmit(t *testing.T, a *Auth, e event.Event) *azugo.TestApp {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	app.Get("/emit", func(ctx *azugo.Context) {
		ctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP("203.0.113.7")})
		ctx.SetTraceContext("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7")
		a.Emit(ctx, e)
		ctx.StatusCode(http.StatusNoContent)
	})

	return app
}

func TestEmitFillsRequestContext(t *testing.T) {
	var got []event.Event

	a := newEventsTestAuth(t, Events(event.SinkFunc(func(_ context.Context, e event.Event) {
		got = append(got, e)
	})))

	app := serveEmit(t, a, event.Event{Type: event.TypeLoginFailure})
	tc := app.TestClient()

	resp, err := tc.Get("/emit", tc.WithHeader(http.HeaderUserAgent, "browser/1.0"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(got, 1))

	qt.Check(t, qt.Equals(got[0].IP, "203.0.113.7"))
	qt.Check(t, qt.Not(qt.Equals(got[0].RequestID, "")))
	qt.Check(t, qt.Equals(got[0].UserAgent, "browser/1.0"))
	qt.Check(t, qt.Equals(got[0].TraceID, "4bf92f3577b34da6a3ce929d0e0e4736"))
	qt.Check(t, qt.Equals(got[0].SpanID, "00f067aa0ba902b7"))
	qt.Check(t, qt.IsFalse(got[0].At.IsZero()))
}

func TestEmitKeepsExplicitRequestContext(t *testing.T) {
	var got []event.Event

	a := newEventsTestAuth(t, Events(event.SinkFunc(func(_ context.Context, e event.Event) {
		got = append(got, e)
	})))

	app := serveEmit(t, a, event.Event{Type: event.TypeLoginFailure, IP: "198.51.100.1", RequestID: "upstream-1", UserAgent: "job/1.0"})

	resp, err := app.TestClient().Get("/emit")
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].IP, "198.51.100.1"))
	qt.Check(t, qt.Equals(got[0].RequestID, "upstream-1"))
	qt.Check(t, qt.Equals(got[0].UserAgent, "job/1.0"))
	qt.Check(t, qt.Equals(got[0].TraceID, "4bf92f3577b34da6a3ce929d0e0e4736"))
}

func TestEmitOutsideRequestLeavesRequestContextEmpty(t *testing.T) {
	var got []event.Event

	a := newEventsTestAuth(t, Events(event.SinkFunc(func(_ context.Context, e event.Event) {
		got = append(got, e)
	})))

	a.Emit(context.Background(), event.Event{Type: event.TypeLoginFailure})

	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].IP, ""))
	qt.Check(t, qt.Equals(got[0].RequestID, ""))
	qt.Check(t, qt.Equals(got[0].UserAgent, ""))
	qt.Check(t, qt.Equals(got[0].TraceID, ""))
	qt.Check(t, qt.Equals(got[0].SpanID, ""))
}

func TestDefaultEventSinkInRequest(t *testing.T) {
	a := newEventsTestAuth(t)
	app := serveEmit(t, a, event.Event{Type: event.TypeLoginFailure})
	observed := test.ObservedLogs(app.App.App)
	tc := app.TestClient()

	resp, err := tc.Get("/emit", tc.WithHeader(http.HeaderUserAgent, "browser/1.0"))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsNil(err))

	entries := observed.FilterMessage("auth event").All()
	qt.Assert(t, qt.HasLen(entries, 1))

	fields := entries[0].ContextMap()
	qt.Check(t, qt.Equals(fields["user_agent.original"], any("browser/1.0")))
	// The request logger carries the request ID; the sink does not repeat it.
	qt.Check(t, qt.Not(qt.Equals(fields["http.request.id"], any(""))))

	requestIDs := 0

	for _, f := range entries[0].Context {
		if f.Key == "http.request.id" {
			requestIDs++
		}
	}

	qt.Check(t, qt.Equals(requestIDs, 1))
}

func TestDefaultEventSinkOutsideRequest(t *testing.T) {
	app := newApp(t)
	observed := test.ObservedLogs(app)

	a, err := New(app, validConfig(), fakeUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(portalClient()))
	qt.Assert(t, qt.IsNil(err))

	a.Emit(context.Background(), event.Event{
		Type: event.TypeLoginFailure, RequestID: "req-1", UserAgent: "job/1.0", TraceID: "t1", SpanID: "s1",
	})

	entries := observed.FilterMessage("auth event").All()
	qt.Assert(t, qt.HasLen(entries, 1))

	fields := entries[0].ContextMap()
	qt.Check(t, qt.Equals(fields["http.request.id"], any("req-1")))
	qt.Check(t, qt.Equals(fields["user_agent.original"], any("job/1.0")))
	qt.Check(t, qt.Equals(fields["trace.id"], any("t1")))
	qt.Check(t, qt.Equals(fields["span.id"], any("s1")))
}

func TestEmitDetachesEvent(t *testing.T) {
	var got event.Event

	a := newEventsTestAuth(t, Events(event.SinkFunc(func(_ context.Context, e event.Event) {
		got = e
	})))

	detail := map[string]any{"search": "alice"}

	a.Emit(context.Background(), event.Event{Type: event.TypeAdminRead, UserID: "u1", Detail: detail})

	// The sink's copy does not change with the caller's map.
	detail["search"] = "bob"

	qt.Check(t, qt.Equals(got.Detail["search"], any("alice")))
}

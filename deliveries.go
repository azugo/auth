package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"azugo.io/auth/contract"

	"azugo.io/azugo"
	"go.uber.org/zap"
)

// sender is a reset.Delivery or authn.Delivery.
type sender interface {
	Send(ctx context.Context, origin contract.DeliveryOrigin) error
}

// deliveryTask runs background deliveries and lets app shutdown wait for them.
type deliveryTask struct {
	timeout time.Duration

	mu sync.Mutex
	// wg, ctx and cancel belong to one run of the app.
	wg      *sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
	stopped bool
}

func newDeliveryTask(timeout time.Duration) *deliveryTask {
	ctx, cancel := context.WithCancel(context.Background())

	return &deliveryTask{timeout: timeout, wg: &sync.WaitGroup{}, ctx: ctx, cancel: cancel}
}

// Name implements core.Tasker.
func (t *deliveryTask) Name() string {
	return "auth-deliveries"
}

// Start implements core.Tasker: sends see the app context's values, but only Stop cancels them,
// since the app cancels its context before stopping tasks.
func (t *deliveryTask) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.stopped {
		t.wg = &sync.WaitGroup{}
		t.stopped = false
	}

	// Sends begun before Start keep their context, and Stop cancels them too.
	prev := t.cancel
	sendCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	t.ctx = sendCtx
	t.cancel = func() {
		cancel()
		prev()
	}

	return nil
}

// Stop implements core.Tasker: it waits up to the timeout for sends in flight, then cancels them.
func (t *deliveryTask) Stop() {
	t.mu.Lock()
	t.stopped = true
	wg := t.wg
	cancel := t.cancel
	t.mu.Unlock()

	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	timer := time.NewTimer(t.timeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
	}

	cancel()
}

// deliver sends d in the background with what the request offers about itself, and logs a failed send.
func (a *Auth) deliver(ctx context.Context, d sender, kind string) { //nolint:contextcheck // the send outlives the request
	var origin contract.DeliveryOrigin

	// The request ends before the send, so its values are copied out of its reused buffer.
	if actx := azugo.RequestContext(ctx); actx != nil {
		origin = contract.DeliveryOrigin{
			RequestID:      strings.Clone(actx.ID()),
			TraceID:        strings.Clone(actx.TraceID()),
			SpanID:         strings.Clone(actx.SpanID()),
			IP:             actx.IP().String(),
			UserAgent:      strings.Clone(actx.UserAgent()),
			AcceptLanguage: strings.Clone(actx.Header.Get("Accept-Language")),
			BaseURL:        strings.Clone(actx.BaseURL()),
		}
	}

	log := a.app.Log().Named("auth").With(zap.String("http.request.id", origin.RequestID))
	t := a.background

	t.mu.Lock()

	if t.stopped {
		t.mu.Unlock()
		log.Error("failed to deliver "+kind, zap.Error(errors.New("shutting down")))

		return
	}

	wg := t.wg
	wg.Add(1)

	sendCtx := t.ctx
	t.mu.Unlock()

	go func() {
		defer wg.Done()

		if err := d.Send(sendCtx, origin); err != nil {
			log.Error("failed to deliver "+kind, zap.Error(err))
		}
	}()
}

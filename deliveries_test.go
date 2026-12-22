package auth

import (
	"context"
	"testing"
	"time"

	"azugo.io/auth/contract"

	"github.com/go-quicktest/qt"
)

// blockingSender holds each send until released, or until its context ends.
type blockingSender struct {
	started  chan struct{}
	release  chan struct{}
	finished chan error
}

func (s blockingSender) Send(ctx context.Context, _ contract.DeliveryOrigin) error {
	s.started <- struct{}{}

	var err error

	select {
	case <-s.release:
	case <-ctx.Done():
		err = ctx.Err()
	}

	s.finished <- err

	return err
}

func newBlockingSender() blockingSender {
	return blockingSender{started: make(chan struct{}, 1), release: make(chan struct{}), finished: make(chan error, 1)}
}

func TestDeliveryShutdownWaitsForSends(t *testing.T) {
	a := &Auth{app: newApp(t), background: newDeliveryTask(time.Minute)}
	s := newBlockingSender()

	a.deliver(context.Background(), s, "test")
	<-s.started

	stopped := make(chan struct{})

	go func() {
		a.background.Stop()
		close(stopped)
	}()

	// Stop waits while the send is in flight, and the send completes normally.
	select {
	case <-stopped:
		t.Fatal("stop returned before the send finished")
	case <-time.After(50 * time.Millisecond):
	}

	close(s.release)
	<-stopped
	qt.Check(t, qt.IsNil(<-s.finished))

	// A delivery after shutdown is not sent.
	late := newBlockingSender()
	a.deliver(context.Background(), late, "test")

	select {
	case <-late.started:
		t.Fatal("delivered after shutdown")
	case <-time.After(20 * time.Millisecond):
	}
}

func TestDeliveryShutdownCancelsAfterTimeout(t *testing.T) {
	a := &Auth{app: newApp(t), background: newDeliveryTask(20 * time.Millisecond)}
	s := newBlockingSender()

	a.deliver(context.Background(), s, "test")
	<-s.started

	a.background.Stop()
	qt.Check(t, qt.ErrorIs(<-s.finished, context.Canceled))

	// A restarted app delivers again.
	qt.Assert(t, qt.IsNil(a.background.Start(context.Background())))

	again := newBlockingSender()
	a.deliver(context.Background(), again, "test")
	<-again.started
	close(again.release)
	qt.Check(t, qt.IsNil(<-again.finished))
}

// ctxKey keys a test value on the app context.
type ctxKey struct{}

// valueSender reports the value its send context carries.
type valueSender chan any

func (s valueSender) Send(ctx context.Context, _ contract.DeliveryOrigin) error {
	s <- ctx.Value(ctxKey{})

	return nil
}

func TestDeliveryUsesAppContextValuesNotCancellation(t *testing.T) {
	a := &Auth{app: newApp(t), background: newDeliveryTask(time.Minute)}

	// A send begun before Start is still cancelled by Stop.
	early := newBlockingSender()
	a.deliver(context.Background(), early, "test")
	<-early.started

	appCtx, cancelApp := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "app"))
	qt.Assert(t, qt.IsNil(a.background.Start(appCtx)))

	s := make(valueSender, 1)
	a.deliver(context.Background(), s, "test")
	qt.Check(t, qt.Equals(<-s, any("app")))

	// The app cancels its context first; a send in flight carries on until Stop.
	cancelApp()

	late := newBlockingSender()
	a.deliver(context.Background(), late, "test")
	<-late.started

	select {
	case err := <-late.finished:
		t.Fatalf("send ended with the app context: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	a.background.timeout = 20 * time.Millisecond
	a.background.Stop()
	qt.Check(t, qt.ErrorIs(<-late.finished, context.Canceled))
	qt.Check(t, qt.ErrorIs(<-early.finished, context.Canceled))
}

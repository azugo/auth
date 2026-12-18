package event

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

// batchRecorder records delivered batches, failing the first fails calls.
type batchRecorder struct {
	mu      sync.Mutex
	fails   int
	calls   int
	batches [][]Event
	block   chan struct{}
}

func (r *batchRecorder) EmitBatch(ctx context.Context, events []Event) error {
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.calls++
	if r.calls <= r.fails {
		return errors.New("sink down")
	}

	r.batches = append(r.batches, events)

	return nil
}

func (r *batchRecorder) delivered() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	var all []Event
	for _, b := range r.batches {
		all = append(all, b...)
	}

	return all
}

func TestBufferedBatches(t *testing.T) {
	rec := &batchRecorder{}
	b := NewBuffered(rec, BufferBatchSize(2), BufferFlushInterval(time.Hour))

	for _, typ := range []string{"a", "b", "c"} {
		b.Emit(context.Background(), Event{Type: typ})
	}

	qt.Assert(t, qt.IsNil(b.Close(context.Background())))

	// A full batch goes out at once, the rest on Close.
	qt.Check(t, qt.HasLen(rec.batches, 2))
	qt.Check(t, qt.HasLen(rec.batches[0], 2))
	qt.Check(t, qt.HasLen(rec.delivered(), 3))
	qt.Check(t, qt.Equals(b.Dropped(), uint64(0)))
}

func TestBufferedFlushInterval(t *testing.T) {
	rec := &batchRecorder{}
	b := NewBuffered(rec, BufferFlushInterval(10*time.Millisecond))
	t.Cleanup(func() { _ = b.Close(context.Background()) })

	b.Emit(context.Background(), Event{Type: "a"})

	deadline := time.Now().Add(2 * time.Second)
	for len(rec.delivered()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	qt.Check(t, qt.HasLen(rec.delivered(), 1))
}

func TestBufferedRetries(t *testing.T) {
	rec := &batchRecorder{fails: 2}
	b := NewBuffered(rec, BufferMaxRetryDelay(time.Millisecond))

	b.Emit(context.Background(), Event{Type: "a"})

	qt.Assert(t, qt.IsNil(b.Close(context.Background())))
	qt.Check(t, qt.Equals(rec.calls, 3))
	qt.Check(t, qt.HasLen(rec.delivered(), 1))
	qt.Check(t, qt.Equals(b.Dropped(), uint64(0)))
}

func TestBufferedCloseGivesUp(t *testing.T) {
	rec := &batchRecorder{fails: 1 << 30}
	b := NewBuffered(rec, BufferMaxRetryDelay(time.Millisecond))

	b.Emit(context.Background(), Event{Type: "a"})
	b.Emit(context.Background(), Event{Type: "b"})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	qt.Check(t, qt.ErrorIs(b.Close(ctx), context.DeadlineExceeded))

	// The canceled delivery drops its batch in the background.
	<-b.stopped
	qt.Check(t, qt.Equals(b.Dropped(), uint64(2)))

	// A closed sink drops what it is given.
	b.Emit(context.Background(), Event{Type: "c"})
	qt.Check(t, qt.Equals(b.Dropped(), uint64(3)))
}

// stuckSink blocks in EmitBatch until released, ignoring its ctx.
type stuckSink struct {
	release chan struct{}
}

func (s stuckSink) EmitBatch(context.Context, []Event) error {
	<-s.release

	return nil
}

func TestBufferedCloseReturnsOnStuckSink(t *testing.T) {
	sink := stuckSink{release: make(chan struct{})}
	defer close(sink.release)

	b := NewBuffered(sink)
	b.Emit(context.Background(), Event{Type: "a"})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)

	go func() { done <- b.Close(ctx) }()

	select {
	case err := <-done:
		qt.Check(t, qt.ErrorIs(err, context.DeadlineExceeded))
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return once its context ended")
	}
}

func TestBufferedDropsWhenFull(t *testing.T) {
	rec := &batchRecorder{block: make(chan struct{})}
	b := NewBuffered(rec, BufferSize(1), BufferBatchSize(1))

	// The first event is taken into delivery, the second fills the queue.
	b.Emit(context.Background(), Event{Type: "a"})

	deadline := time.Now().Add(2 * time.Second)
	for len(b.queue) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	b.Emit(context.Background(), Event{Type: "b"})
	b.Emit(context.Background(), Event{Type: "c"})
	qt.Check(t, qt.Equals(b.Dropped(), uint64(1)))

	close(rec.block)
	qt.Assert(t, qt.IsNil(b.Close(context.Background())))
	qt.Check(t, qt.HasLen(rec.delivered(), 2))
}

func TestBufferedDetachesEvent(t *testing.T) {
	rec := &batchRecorder{}
	b := NewBuffered(rec)

	buf := []byte("agent/1.0")
	detail := map[string]any{"key": "v"}

	b.Emit(context.Background(), Event{Type: "a", UserAgent: string(buf), Detail: detail})

	detail["key"] = "changed"

	qt.Assert(t, qt.IsNil(b.Close(context.Background())))

	got := rec.delivered()
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].UserAgent, "agent/1.0"))
	qt.Check(t, qt.Equals(got[0].Detail["key"], any("v")))
}

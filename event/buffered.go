package event

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// BatchSink delivers a batch of events, returning an error to have the whole batch retried.
type BatchSink interface {
	EmitBatch(ctx context.Context, events []Event) error
}

// BufferedOption configures NewBuffered.
type BufferedOption interface {
	apply(b *Buffered)
}

// BufferSize is how many events Buffered queues before dropping new ones; default 1024.
type BufferSize int

func (o BufferSize) apply(b *Buffered) {
	if o > 0 {
		b.size = int(o)
	}
}

// BufferBatchSize is the most events Buffered delivers in one batch; default 100.
type BufferBatchSize int

func (o BufferBatchSize) apply(b *Buffered) {
	if o > 0 {
		b.batchSize = int(o)
	}
}

// BufferFlushInterval is how long Buffered waits to fill a batch before delivering it; default 1s.
type BufferFlushInterval time.Duration

func (o BufferFlushInterval) apply(b *Buffered) {
	if o > 0 {
		b.interval = time.Duration(o)
	}
}

// BufferMaxRetryDelay caps the exponential backoff between delivery retries; default 30s.
type BufferMaxRetryDelay time.Duration

func (o BufferMaxRetryDelay) apply(b *Buffered) {
	if o > 0 {
		b.maxDelay = time.Duration(o)
	}
}

// Buffered is a Sink that queues events in memory and delivers them to a BatchSink in batches,
// retrying a failed batch with exponential backoff until it succeeds or Close gives up. It covers
// sink outages, not a process crash; use a TxSink outbox for that.
type Buffered struct {
	sink      BatchSink
	size      int
	batchSize int
	interval  time.Duration
	maxDelay  time.Duration

	queue   chan Event
	mu      sync.RWMutex
	closed  bool
	dropped atomic.Uint64
	done    chan struct{}
	stopped chan struct{}
	once    sync.Once
	ctx     context.Context //nolint:containedctx // cancels retries when Close gives up
	cancel  context.CancelFunc
}

// NewBuffered starts a Buffered sink delivering to sink; call Close to flush and stop it.
func NewBuffered(sink BatchSink, opts ...BufferedOption) *Buffered {
	b := &Buffered{
		sink:      sink,
		size:      1024,
		batchSize: 100,
		interval:  time.Second,
		maxDelay:  30 * time.Second,
		done:      make(chan struct{}),
		stopped:   make(chan struct{}),
	}

	for _, opt := range opts {
		opt.apply(b)
	}

	b.queue = make(chan Event, b.size)
	b.ctx, b.cancel = context.WithCancel(context.Background())

	go b.run()

	return b
}

// Emit queues a copy of e without blocking; a full queue or a closed sink drops it.
func (b *Buffered) Emit(_ context.Context, e Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		b.dropped.Add(1)

		return
	}

	select {
	case b.queue <- e.Clone():
	default:
		b.dropped.Add(1)
	}
}

// Dropped returns how many events were dropped: queued past a full buffer or after Close, or left
// undelivered when Close gave up.
func (b *Buffered) Dropped() uint64 {
	return b.dropped.Load()
}

// Close stops accepting events and delivers the queued ones, giving up when ctx ends: it then
// cancels delivery and returns at once, though a BatchSink that ignores its ctx finishes its
// current batch in the background.
func (b *Buffered) Close(ctx context.Context) error {
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		close(b.done)
	})

	select {
	case <-b.stopped:
		return nil
	case <-ctx.Done():
		b.cancel()

		return ctx.Err()
	}
}

func (b *Buffered) run() {
	defer close(b.stopped)
	defer b.cancel()

	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()

	batch := make([]Event, 0, b.batchSize)

	for {
		select {
		case e := <-b.queue:
			if batch = append(batch, e); len(batch) >= b.batchSize {
				batch = b.deliver(batch)
			}
		case <-ticker.C:
			batch = b.deliver(batch)
		case <-b.done:
			for {
				select {
				case e := <-b.queue:
					if batch = append(batch, e); len(batch) >= b.batchSize {
						batch = b.deliver(batch)
					}
				default:
					b.deliver(batch)

					return
				}
			}
		}
	}
}

// deliver sends batch until it succeeds or Close gives up, and returns it emptied.
func (b *Buffered) deliver(batch []Event) []Event {
	if len(batch) == 0 {
		return batch
	}

	delay := 100 * time.Millisecond

	for b.sink.EmitBatch(b.ctx, batch) != nil {
		timer := time.NewTimer(delay)

		select {
		case <-timer.C:
		case <-b.ctx.Done():
			timer.Stop()
			b.dropped.Add(uint64(len(batch)))

			return batch[:0]
		}

		delay = min(delay*2, b.maxDelay)
	}

	return make([]Event, 0, b.batchSize)
}

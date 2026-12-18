package auth

import (
	"context"
	"errors"
	"testing"

	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"

	"github.com/go-quicktest/qt"
)

func TestTransactionRun(t *testing.T) {
	ctx := context.Background()

	// Without a Transactor, fn runs directly.
	a, err := New(newApp(t), validConfig(), stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry())
	qt.Assert(t, qt.IsNil(err))

	ran := false
	qt.Assert(t, qt.IsNil(a.Transaction.Run(ctx, func(context.Context) error { ran = true; return nil })))
	qt.Check(t, qt.IsTrue(ran))

	// With a Transactor, fn runs inside the unit of work.
	wrapped := false
	tx := TransactorFunc(func(ctx context.Context, fn func(context.Context) error) error {
		wrapped = true
		return fn(ctx)
	})

	a2, err := New(newApp(t), validConfig(), stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(), Transactor(tx))
	qt.Assert(t, qt.IsNil(err))

	ran2 := false
	qt.Assert(t, qt.IsNil(a2.Transaction.Run(ctx, func(context.Context) error { ran2 = true; return nil })))
	qt.Check(t, qt.IsTrue(wrapped))
	qt.Check(t, qt.IsTrue(ran2))
}

// txEventSink records events emitted after commit and, through EmitTx, inside the transaction.
type txEventSink struct {
	inTx    *bool
	emitted []event.Event
	tx      []event.Event
	txErr   error
}

func (s *txEventSink) Emit(_ context.Context, e event.Event) {
	s.emitted = append(s.emitted, e)
}

func (s *txEventSink) EmitTx(_ context.Context, events []event.Event) error {
	if *s.inTx {
		s.tx = append(s.tx, events...)
	}

	return s.txErr
}

func TestRunAuditedTxSink(t *testing.T) {
	ctx := context.Background()

	inTx := false
	committed := false
	tx := TransactorFunc(func(ctx context.Context, fn func(context.Context) error) error {
		inTx = true
		defer func() { inTx = false }()

		if err := fn(ctx); err != nil {
			return err
		}

		committed = true

		return nil
	})

	sink := &txEventSink{inTx: &inTx}
	a, err := New(newApp(t), validConfig(), stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(), Transactor(tx), Events(sink))
	qt.Assert(t, qt.IsNil(err))

	unit := func(context.Context) ([]event.Event, error) {
		return []event.Event{{Type: event.TypeUserEnabled, UserID: "u1"}}, nil
	}

	// The events are written inside the transaction and not emitted again.
	qt.Assert(t, qt.IsNil(a.RunAudited(ctx, unit)))
	qt.Check(t, qt.IsTrue(committed))
	qt.Assert(t, qt.HasLen(sink.tx, 1))
	qt.Check(t, qt.Equals(sink.tx[0].UserID, "u1"))
	qt.Check(t, qt.IsFalse(sink.tx[0].At.IsZero()))
	qt.Check(t, qt.HasLen(sink.emitted, 0))

	// A failing write rolls the change back.
	committed = false
	sink.txErr = errors.New("outbox down")

	err = a.RunAudited(ctx, unit)
	qt.Check(t, qt.ErrorIs(err, sink.txErr))
	qt.Check(t, qt.IsFalse(committed))
	qt.Check(t, qt.HasLen(sink.emitted, 0))
}

func TestRunAuditedPlainSink(t *testing.T) {
	ctx := context.Background()

	var got []event.Event

	committed := false
	tx := TransactorFunc(func(ctx context.Context, fn func(context.Context) error) error {
		if err := fn(ctx); err != nil {
			return err
		}

		committed = true

		return nil
	})

	sink := event.SinkFunc(func(_ context.Context, e event.Event) {
		qt.Check(t, qt.IsTrue(committed))

		got = append(got, e)
	})

	a, err := New(newApp(t), validConfig(), stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(), Transactor(tx), Events(sink))
	qt.Assert(t, qt.IsNil(err))

	// Events are emitted once the unit commits.
	qt.Assert(t, qt.IsNil(a.RunAudited(ctx, func(context.Context) ([]event.Event, error) {
		return []event.Event{{Type: event.TypeUserEnabled}, {Type: event.TypeSessionRevoked}}, nil
	})))
	qt.Assert(t, qt.HasLen(got, 2))
	qt.Check(t, qt.Equals(got[1].Type, event.TypeSessionRevoked))

	// A failed unit emits nothing.
	got = nil
	committed = false
	failure := errors.New("store down")

	err = a.RunAudited(ctx, func(context.Context) ([]event.Event, error) {
		return []event.Event{{Type: event.TypeUserEnabled}}, failure
	})
	qt.Check(t, qt.ErrorIs(err, failure))
	qt.Check(t, qt.HasLen(got, 0))
}

func TestRunAuditedNestedWaitsForOuterCommit(t *testing.T) {
	ctx := context.Background()

	var got []event.Event

	a, err := New(newApp(t), validConfig(), stubUsers{}, session.NewMemoryStore(), client.NewMemoryRegistry(), Events(event.SinkFunc(func(_ context.Context, e event.Event) {
		got = append(got, e)
	})))
	qt.Assert(t, qt.IsNil(err))

	inner := func(context.Context) ([]event.Event, error) {
		return []event.Event{{Type: event.TypeSessionRevoked}}, nil
	}

	// An outer unit that fails takes the inner events with it.
	failure := errors.New("later write failed")

	err = a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := a.RunAudited(ctx, inner); err != nil {
			return nil, err
		}

		qt.Check(t, qt.HasLen(got, 0))

		return nil, failure
	})
	qt.Check(t, qt.ErrorIs(err, failure))
	qt.Check(t, qt.HasLen(got, 0))

	// A committed outer unit emits the inner events, then its own.
	qt.Assert(t, qt.IsNil(a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := a.RunAudited(ctx, inner); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeUserDisabled}}, nil
	})))
	qt.Assert(t, qt.HasLen(got, 2))
	qt.Check(t, qt.Equals(got[0].Type, event.TypeSessionRevoked))
	qt.Check(t, qt.Equals(got[1].Type, event.TypeUserDisabled))
}

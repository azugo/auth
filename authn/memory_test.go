package authn

import (
	"context"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	qt.Assert(t, qt.IsNil(s.Create(ctx, &Credential{ID: "c1", UserID: "u1", Method: "passkey", Label: "laptop", Secret: []byte("k1")})))
	qt.Assert(t, qt.IsNil(s.Create(ctx, &Credential{ID: "c2", UserID: "u1", Method: "card", Secret: []byte("k2")})))
	// A credential ID belongs to one user per method, and may repeat across methods.
	qt.Check(t, qt.ErrorIs(s.Create(ctx, &Credential{ID: "c1", UserID: "u2", Method: "passkey"}), ErrCredentialExists))
	qt.Assert(t, qt.IsNil(s.Create(ctx, &Credential{ID: "c1", UserID: "u2", Method: "card"})))

	c, err := s.Get(ctx, "passkey", "c1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(c.UserID, "u1"))

	_, err = s.Get(ctx, "passkey", "c2")
	qt.Check(t, qt.ErrorIs(err, ErrCredentialNotFound))

	all, err := s.List(ctx, "u1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(all, 2))

	passkeys, err := Enrolled(ctx, s, "u1", "passkey")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(passkeys, 1))
	qt.Check(t, qt.Equals(passkeys[0].ID, "c1"))

	// The secret moves only from the value the caller read.
	ok, err := s.CompareAndSwap(ctx, "passkey", "c1", []byte("stale"), []byte("k3"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(ok))

	ok, err = s.CompareAndSwap(ctx, "passkey", "c1", []byte("k1"), []byte("k3"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(ok))

	at := time.Now()
	qt.Assert(t, qt.IsNil(s.Touch(ctx, "passkey", "c1", at)))
	qt.Check(t, qt.ErrorIs(s.Touch(ctx, "passkey", "nope", at), ErrCredentialNotFound))

	// Only the owner renames or deletes.
	qt.Check(t, qt.ErrorIs(s.Rename(ctx, "u2", "passkey", "c1", "mine"), ErrCredentialNotFound))
	qt.Assert(t, qt.IsNil(s.Rename(ctx, "u1", "passkey", "c1", "desk")))

	c, err = s.Get(ctx, "passkey", "c1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(c.Label, "desk"))
	qt.Check(t, qt.DeepEquals(c.Secret, []byte("k3")))
	qt.Check(t, qt.IsTrue(c.LastUsedAt.Equal(at)))

	qt.Check(t, qt.ErrorIs(s.Delete(ctx, "u2", "passkey", "c1"), ErrCredentialNotFound))
	qt.Assert(t, qt.IsNil(s.Delete(ctx, "u1", "passkey", "c1")))

	_, err = s.Get(ctx, "passkey", "c1")
	qt.Check(t, qt.ErrorIs(err, ErrCredentialNotFound))
}

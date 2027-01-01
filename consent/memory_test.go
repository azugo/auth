package consent

import (
	"context"
	"testing"
	"time"
	"unsafe"

	"azugo.io/core/paginator"
	"github.com/go-quicktest/qt"
)

func TestGrantCovers(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Minute)

	for name, tc := range map[string]struct {
		grant  Grant
		scopes []string
		claims []string
		want   bool
	}{
		"same":     {Grant{Scopes: []string{"openid", "email"}}, []string{"email", "openid"}, nil, true},
		"narrower": {Grant{Scopes: []string{"openid", "email"}}, []string{"openid"}, nil, true},
		"wider":    {Grant{Scopes: []string{"openid"}}, []string{"openid", "email"}, nil, false},
		"live":     {Grant{Scopes: []string{"openid"}, ExpiresAt: &future}, []string{"openid"}, nil, true},
		"expired":  {Grant{Scopes: []string{"openid"}, ExpiresAt: &past}, []string{"openid"}, nil, false},
		"claims":   {Grant{ContextClaims: []string{"org", "unit"}}, nil, []string{"org"}, true},
		"unasked":  {Grant{ContextClaims: []string{"org"}}, nil, []string{"org", "unit"}, false},
		"revoked":  {Grant{Scopes: []string{"openid"}, RevokedAt: &past}, []string{"openid"}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			qt.Check(t, qt.Equals(tc.grant.Covers(tc.scopes, tc.claims), tc.want))
		})
	}
}

func TestMemoryStoreGrantReplacesAndRevokes(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	_, err := s.Lookup(ctx, "u1", "app")
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
	qt.Check(t, qt.ErrorIs(s.Revoke(ctx, "u1", "app"), ErrNotFound))
	qt.Check(t, qt.IsNotNil(s.Grant(ctx, &Grant{ID: "c1", UserID: "u1"})))

	qt.Assert(t, qt.IsNil(s.Grant(ctx, &Grant{ID: "c1", UserID: "u1", ClientID: "app", Scopes: []string{"openid"}})))
	qt.Assert(t, qt.IsNil(s.Revoke(ctx, "u1", "app")))
	qt.Check(t, qt.ErrorIs(s.Revoke(ctx, "u1", "app"), ErrNotFound))

	g, err := s.Lookup(ctx, "u1", "app")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(g.Live()))

	// Consenting again brings the access back with the new scopes only.
	qt.Assert(t, qt.IsNil(s.Grant(ctx, &Grant{ID: "c2", Version: g.Version, UserID: "u1", ClientID: "app", Scopes: []string{"email"}})))

	g, err = s.Lookup(ctx, "u1", "app")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(g.Live()))
	qt.Check(t, qt.DeepEquals(g.Scopes, []string{"email"}))

	_, err = s.Lookup(ctx, "u2", "app")
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
}

func TestMemoryStoreRefusesAStaleGrant(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	grant := func(version int) error {
		return s.Grant(ctx, &Grant{ID: "c1", Version: version, UserID: "u1", ClientID: "app"})
	}

	qt.Check(t, qt.ErrorIs(grant(1), ErrConflict))
	qt.Assert(t, qt.IsNil(grant(0)))
	qt.Check(t, qt.ErrorIs(grant(0), ErrConflict))

	g, err := s.Lookup(ctx, "u1", "app")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(s.Revoke(ctx, "u1", "app")))
	qt.Check(t, qt.ErrorIs(grant(g.Version), ErrConflict))

	g, err = s.Lookup(ctx, "u1", "app")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(g.Live()))
	qt.Check(t, qt.IsNil(grant(g.Version)))
}

func TestMemoryStoreListOrdersFiltersAndPages(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	now := time.Now()

	qt.Assert(t, qt.IsNil(s.Grant(ctx, &Grant{ID: "c1", UserID: "u1", ClientID: "old", GrantedAt: now.Add(-time.Hour)})))
	qt.Assert(t, qt.IsNil(s.Grant(ctx, &Grant{ID: "c2", UserID: "u1", ClientID: "new", GrantedAt: now})))
	qt.Assert(t, qt.IsNil(s.Grant(ctx, &Grant{ID: "c3", UserID: "u2", ClientID: "new", GrantedAt: now})))
	qt.Assert(t, qt.IsNil(s.Revoke(ctx, "u1", "old")))

	grants, pages, err := s.List(ctx, "u1", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(grants, 2))
	qt.Check(t, qt.Equals(grants[0].ClientID, "new"))
	qt.Check(t, qt.Equals(pages.Total(), 2))

	active, _, err := s.List(ctx, "u1", &Filter{ActiveOnly: true}, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(active, 1))
	qt.Check(t, qt.Equals(active[0].ClientID, "new"))

	paged, _, err := s.List(ctx, "u1", nil, paginator.New(2, 1, 2))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(paged, 1))
	qt.Check(t, qt.Equals(paged[0].ClientID, "old"))
}

func TestMemoryStoreSharesNothing(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	buf := []byte("app")
	expires := time.Now().Add(time.Hour)
	g := &Grant{ID: "c1", UserID: "u1", ClientID: unsafe.String(&buf[0], len(buf)), Scopes: []string{"openid"}, ExpiresAt: &expires}

	qt.Assert(t, qt.IsNil(s.Grant(ctx, g)))
	copy(buf, "xxx")
	g.Scopes[0] = "admin"
	expires = time.Time{}

	got, err := s.Lookup(ctx, "u1", "app")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.ClientID, "app"))
	qt.Check(t, qt.IsTrue(got.Covers([]string{"openid"}, nil)))
}

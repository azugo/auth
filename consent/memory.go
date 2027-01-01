package consent

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"azugo.io/core/paginator"
)

type grantKey struct {
	userID   string
	clientID string
}

type memoryStore struct {
	mu     sync.RWMutex
	grants map[grantKey]*Grant
}

// NewMemoryStore creates an empty in-memory Store.
//
// Warning: Use it only for development and/or testing.
func NewMemoryStore() Store {
	return &memoryStore{grants: make(map[grantKey]*Grant)}
}

// clone copies g without sharing its strings, which may alias a request buffer, or its times.
func clone(g *Grant) *Grant {
	c := *g
	c.ID = strings.Clone(g.ID)
	c.UserID = strings.Clone(g.UserID)
	c.ClientID = strings.Clone(g.ClientID)
	c.ExpiresAt = cloneTime(g.ExpiresAt)
	c.RevokedAt = cloneTime(g.RevokedAt)
	c.Scopes = cloneStrings(g.Scopes)
	c.ContextClaims = cloneStrings(g.ContextClaims)

	return &c
}

func cloneStrings(ss []string) []string {
	c := make([]string, len(ss))
	for i, s := range ss {
		c[i] = strings.Clone(s)
	}

	return c
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}

	c := *t

	return &c
}

// Lookup returns the user's grant for the client.
func (m *memoryStore) Lookup(_ context.Context, userID, clientID string) (*Grant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	g, ok := m.grants[grantKey{userID, clientID}]
	if !ok {
		return nil, ErrNotFound
	}

	return clone(g), nil
}

// Grant stores g in place of the earlier grant of its user for its client.
func (m *memoryStore) Grant(_ context.Context, g *Grant) error {
	if g.ID == "" || g.UserID == "" || g.ClientID == "" {
		return errors.New("consent grant ID, user and client are required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cp := clone(g)
	key := grantKey{cp.UserID, cp.ClientID}

	var version int
	if earlier, ok := m.grants[key]; ok {
		version = earlier.Version
	}

	if g.Version != version {
		return ErrConflict
	}

	cp.Version++
	m.grants[key] = cp

	return nil
}

// Revoke marks the grant as revoked.
func (m *memoryStore) Revoke(_ context.Context, userID, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	g, ok := m.grants[grantKey{userID, clientID}]
	if !ok || g.RevokedAt != nil {
		return ErrNotFound
	}

	now := time.Now()
	g.RevokedAt = &now
	g.Version++

	return nil
}

// List returns userID's grants matching filter ordered by GrantedAt descending.
func (m *memoryStore) List(_ context.Context, userID string, filter *Filter, page *paginator.Paginator) ([]*Grant, *paginator.Paginator, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	grants := make([]*Grant, 0)

	for _, g := range m.grants {
		if g.UserID != userID || (filter != nil && filter.ActiveOnly && !g.Live()) {
			continue
		}

		grants = append(grants, clone(g))
	}

	slices.SortFunc(grants, func(x, y *Grant) int {
		return cmp.Or(y.GrantedAt.Compare(x.GrantedAt), strings.Compare(x.ClientID, y.ClientID))
	})

	total := len(grants)

	if page == nil {
		return grants, paginator.New(total, max(total, 1), 1), nil
	}

	pages := paginator.New(total, page.PageSize(), page.Current())

	offset := (pages.Current() - 1) * pages.PageSize()
	if offset >= total {
		return []*Grant{}, pages, nil
	}

	return grants[offset:min(offset+pages.PageSize(), total)], pages, nil
}

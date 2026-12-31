package session

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"azugo.io/core/paginator"
	"github.com/oklog/ulid/v2"
)

type memoryStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	entropy  ulid.MonotonicReader
}

// memoryStore also implements the optional Lister capability.
var _ Lister = (*memoryStore)(nil)

// clone copies s without sharing its strings, which may alias a request buffer.
func clone(s *Session) *Session {
	c := *s
	c.ID = strings.Clone(s.ID)
	c.UserID = strings.Clone(s.UserID)
	c.ClientID = strings.Clone(s.ClientID)
	c.Scope = strings.Clone(s.Scope)
	c.Status = Status(strings.Clone(string(s.Status)))
	c.Step = strings.Clone(s.Step)
	c.MFAMethod = strings.Clone(s.MFAMethod)
	c.MFAEnrollmentID = strings.Clone(s.MFAEnrollmentID)
	c.AuthProvider = strings.Clone(s.AuthProvider)
	c.Authenticator = strings.Clone(s.Authenticator)
	c.CredentialID = strings.Clone(s.CredentialID)
	c.ACR = strings.Clone(s.ACR)
	c.AuthACR = strings.Clone(s.AuthACR)
	c.DPoPJKT = strings.Clone(s.DPoPJKT)
	c.AMR = cloneStrings(s.AMR)
	c.AuthMethods = cloneStrings(s.AuthMethods)
	c.ReauthEnrollmentIDs = cloneStrings(s.ReauthEnrollmentIDs)
	c.ReauthCredentials = slices.Clone(s.ReauthCredentials)

	for i, ref := range c.ReauthCredentials {
		c.ReauthCredentials[i] = CredentialRef{Method: strings.Clone(ref.Method), ID: strings.Clone(ref.ID)}
	}

	if s.Context != nil {
		c.Context = make(map[string]any, len(s.Context))

		for k, v := range s.Context {
			switch t := v.(type) {
			case string:
				v = strings.Clone(t)
			case []string:
				v = cloneStrings(t)
			}

			c.Context[strings.Clone(k)] = v
		}
	}

	return &c
}

func cloneStrings(ss []string) []string {
	if ss == nil {
		return nil
	}

	out := make([]string, len(ss))
	for i, v := range ss {
		out[i] = strings.Clone(v)
	}

	return out
}

// NewMemoryStore creates an empty in-memory session Store.
//
// Warning: Use it only for development and/or testing.
func NewMemoryStore() Store {
	return &memoryStore{
		sessions: make(map[string]*Session),
		entropy:  newEntropy(),
	}
}

// Create a new session.
// If session ID is empty a new ULID is assigned.
func (m *memoryStore) Create(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s.ID == "" {
		id, err := newID(m.entropy)
		if err != nil {
			return err
		}

		s.ID = id
	}

	if !s.Valid() {
		return errors.New("session already expired")
	}

	cp := clone(s)
	m.sessions[cp.ID] = cp

	return nil
}

// Get session by ID.
func (m *memoryStore) Get(_ context.Context, id string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}

	cp := *s

	return &cp, nil
}

// Update replaces the stored session.
func (m *memoryStore) Update(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if stored, ok := m.sessions[s.ID]; !ok || stored.RevokedAt != nil {
		return ErrNotFound
	}

	cp := clone(s)
	m.sessions[cp.ID] = cp

	return nil
}

// Touch records activity on an active session.
func (m *memoryStore) Touch(_ context.Context, id string, idleExpiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrNotFound
	}

	if !s.Active() {
		return ErrNotFound
	}

	s.LastSeen = time.Now()
	s.IdleExpiresAt = idleExpiresAt

	return nil
}

// Revoke session and invalidate it.
func (m *memoryStore) Revoke(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrNotFound
	}

	if s.RevokedAt == nil {
		now := time.Now()
		s.RevokedAt = &now
	}

	return nil
}

// List returns userID's sessions matching filter ordered by LastSeen descending.
func (m *memoryStore) List(_ context.Context, userID string, filter *Filter, page *paginator.Paginator) ([]*Session, *paginator.Paginator, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sessions := make([]*Session, 0)

	for _, s := range m.sessions {
		if s.UserID != userID {
			continue
		}

		if filter != nil && filter.ActiveOnly && !s.Active() {
			continue
		}

		cp := *s
		sessions = append(sessions, &cp)
	}

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].LastSeen.After(sessions[j].LastSeen)
	})

	total := len(sessions)

	if page == nil {
		return sessions, paginator.New(total, max(total, 1), 1), nil
	}

	pages := paginator.New(total, page.PageSize(), page.Current())

	offset := (pages.Current() - 1) * pages.PageSize()
	if offset >= total {
		return []*Session{}, pages, nil
	}

	return sessions[offset:min(offset+pages.PageSize(), total)], pages, nil
}

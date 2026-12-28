package authn

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

type memoryStore struct {
	mu          sync.RWMutex
	credentials []*Credential
}

// NewMemoryStore creates an empty in-memory Store.
//
// Warning: Use it only for development and/or testing.
func NewMemoryStore() Store {
	return &memoryStore{}
}

func (m *memoryStore) index(method, id string) int {
	return slices.IndexFunc(m.credentials, func(c *Credential) bool { return c.Method == method && c.ID == id })
}

// clone copies c without sharing its strings, which may alias a request buffer.
func clone(c *Credential) *Credential {
	out := *c
	out.ID = strings.Clone(c.ID)
	out.UserID = strings.Clone(c.UserID)
	out.Method = strings.Clone(c.Method)
	out.Label = strings.Clone(c.Label)
	out.Secret = slices.Clone(c.Secret)

	return &out
}

// Get returns the credential id of method.
func (m *memoryStore) Get(_ context.Context, method, id string) (*Credential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	i := m.index(method, id)
	if i < 0 {
		return nil, ErrCredentialNotFound
	}

	return clone(m.credentials[i]), nil
}

// List returns userID's credentials, oldest first.
func (m *memoryStore) List(_ context.Context, userID string) ([]*Credential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Credential, 0)

	for _, c := range m.credentials {
		if c.UserID == userID {
			out = append(out, clone(c))
		}
	}

	return out, nil
}

// Create persists c unless its method already holds the ID.
func (m *memoryStore) Create(_ context.Context, c *Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.index(c.Method, c.ID) >= 0 {
		return ErrCredentialExists
	}

	m.credentials = append(m.credentials, clone(c))

	return nil
}

// CompareAndSwap atomically replaces a credential secret when it has not changed.
func (m *memoryStore) CompareAndSwap(_ context.Context, method, id string, expected, replacement []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.index(method, id)
	if i < 0 || !bytes.Equal(m.credentials[i].Secret, expected) {
		return false, nil
	}

	m.credentials[i].Secret = slices.Clone(replacement)

	return true, nil
}

// Touch records that credential id of method signed in at at.
func (m *memoryStore) Touch(_ context.Context, method, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.index(method, id)
	if i < 0 {
		return ErrCredentialNotFound
	}

	m.credentials[i].LastUsedAt = &at

	return nil
}

// Rename labels userID's credential id of method.
func (m *memoryStore) Rename(_ context.Context, userID, method, id, label string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.index(method, id)
	if i < 0 || m.credentials[i].UserID != userID {
		return ErrCredentialNotFound
	}

	m.credentials[i].Label = strings.Clone(label)

	return nil
}

// Delete removes userID's credential id of method.
func (m *memoryStore) Delete(_ context.Context, userID, method, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.index(method, id)
	if i < 0 || m.credentials[i].UserID != userID {
		return ErrCredentialNotFound
	}

	m.credentials = slices.Delete(m.credentials, i, i+1)

	return nil
}

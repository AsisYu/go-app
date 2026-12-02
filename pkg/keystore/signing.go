package keystore

import (
	"crypto/ed25519"
	"fmt"
	"sort"
	"sync"
	"time"
)

// SigningStore is a thread-safe store of Ed25519 signing keys.  It owns only
// signing root material; encryption epoch keys live in EncryptionStore.
type SigningStore struct {
	mu            sync.RWMutex
	entries       map[string]*SigningEntry
	preferred     string
	audit         *AuditLog
	allowUnrevoke bool
}

// NewSigningStore returns an empty signing store.
func NewSigningStore(opts ...Option) *SigningStore {
	var cfg config
	for _, o := range opts {
		o(&cfg)
	}
	return &SigningStore{
		entries:       make(map[string]*SigningEntry),
		audit:         cfg.audit,
		allowUnrevoke: cfg.allowUnrevoke,
	}
}

// Generate creates a new active Ed25519 signing key.  It rejects an existing
// kid; use Rotate to atomically retire the old kid and create a new one.
func (s *SigningStore) Generate(kid string) (*SigningEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.entries[kid]; exists {
		return nil, fmt.Errorf("%w: %s", ErrKeyExists, kid)
	}
	e := &SigningEntry{
		KID:       kid,
		Key:       append([]byte(nil), priv...),
		State:     SigningActive,
		CreatedAt: time.Now(),
	}
	s.entries[kid] = e
	if s.preferred == "" {
		s.preferred = kid
	}
	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditGenerate, KID: kid})
	}
	return cloneSigningEntry(e), nil
}

// Import installs an externally supplied signing key.  It rejects existing
// kids so an accidental overwrite cannot silently swap a live signing key.
func (s *SigningStore) Import(kid string, key []byte) error {
	if err := validateKID(kid); err != nil {
		return err
	}
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: ed25519 private key must be %d bytes", ErrInvalidKey, ed25519.PrivateKeySize)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.entries[kid]; exists {
		return fmt.Errorf("%w: %s", ErrKeyExists, kid)
	}
	e := &SigningEntry{
		KID:       kid,
		Key:       append([]byte(nil), key...),
		State:     SigningActive,
		CreatedAt: time.Now(),
	}
	s.entries[kid] = e
	if s.preferred == "" {
		s.preferred = kid
	}
	return nil
}

// Active returns the preferred active signing key.  Revoked or unknown kids
// yield ErrNoActiveKey.
func (s *SigningStore) Active() (*SigningEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.preferred == "" {
		return nil, ErrNoActiveKey
	}
	e, ok := s.entries[s.preferred]
	if !ok || e.State != SigningActive {
		return nil, ErrNoActiveKey
	}
	return cloneSigningEntry(e), nil
}

// Get returns a signing key by kid.  Revoked kids are rejected.
func (s *SigningStore) Get(kid string) (*SigningEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	e, ok := s.entries[kid]
	if !ok {
		return nil, ErrNoSuchKey
	}
	if e.State == SigningRevoked {
		return nil, ErrRevoked
	}
	if e.State != SigningActive {
		return nil, ErrRevoked
	}
	return cloneSigningEntry(e), nil
}

// State reports the lifecycle state for a signing kid.
func (s *SigningStore) State(kid string) (SigningState, error) {
	if err := validateKID(kid); err != nil {
		return 0, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	e, ok := s.entries[kid]
	if !ok {
		return 0, ErrNoSuchKey
	}
	return e.State, nil
}

// Rotate atomically retires the current preferred signing kid and creates a
// new active kid.  Old signing keys are revoked immediately.  When no active
// kid remains (for example after the preferred kid was revoked), Rotate falls
// back to generating a fresh kid so the store can always recover.
func (s *SigningStore) Rotate(newKID string) (*SigningEntry, error) {
	if err := validateKID(newKID); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Choose the kid to retire.  Keep the operator's SetPreferred choice when it
	// is still active; only fall back to a deterministic active kid when the
	// stored pointer is empty or stale (for example after a revoke).
	oldKID := s.preferred
	if oldKID != "" {
		if old, ok := s.entries[oldKID]; !ok || old.State != SigningActive {
			oldKID = ""
		}
	}
	if oldKID == "" {
		oldKID = s.pickActiveLocked()
	}

	if oldKID != "" && oldKID == newKID {
		return nil, fmt.Errorf("%w: new kid equals current kid", ErrInvalidKey)
	}
	if _, exists := s.entries[newKID]; exists {
		return nil, fmt.Errorf("%w: %s", ErrKeyExists, newKID)
	}

	note := ""
	if oldKID != "" {
		old := s.entries[oldKID]
		old.State = SigningRevoked
		if old.RevokedAt.IsZero() {
			old.RevokedAt = time.Now()
		}
		note = fmt.Sprintf("revoked old kid %s", oldKID)
	}

	next := &SigningEntry{
		KID:       newKID,
		Key:       append([]byte(nil), priv...),
		State:     SigningActive,
		CreatedAt: time.Now(),
	}
	s.entries[newKID] = next
	s.preferred = newKID

	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditRotate, KID: newKID, Note: note})
	}
	return cloneSigningEntry(next), nil
}

// SetState changes the lifecycle state of a signing kid.  Revocation is
// one-way: a revoked kid cannot be moved back to active through this method.
// Recovery is a separate, audited Unrevoke that is disabled by default.
func (s *SigningStore) SetState(kid string, st SigningState) error {
	if err := validateKID(kid); err != nil {
		return err
	}
	if err := validateSigningState(st); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[kid]
	if !ok {
		return ErrNoSuchKey
	}
	if e.State == SigningRevoked && st != SigningRevoked {
		return ErrRevokedTerminal
	}
	e.State = st
	if st == SigningRevoked && e.RevokedAt.IsZero() {
		e.RevokedAt = time.Now()
	}
	// Preserve the operator's SetPreferred choice: only recompute when the
	// preferred kid itself just stopped being active.  Revoking another kid
	// must not silently reset the preferred pointer.
	if s.preferred == kid && e.State != SigningActive {
		s.recomputePreferredLocked()
	}
	if s.audit != nil && st == SigningRevoked {
		s.audit.Record(AuditEvent{Kind: AuditRevoke, KID: kid})
	}
	return nil
}

// Revoke immediately revokes a signing kid.
func (s *SigningStore) Revoke(kid string) error {
	return s.SetState(kid, SigningRevoked)
}

// Unrevoke restores a revoked signing kid to active.  It is the explicit,
// audited escape hatch for one-way revocation, and it is disabled unless the
// store was constructed with WithUnrevoke.
func (s *SigningStore) Unrevoke(kid string) error {
	if err := validateKID(kid); err != nil {
		return err
	}
	if !s.allowUnrevoke {
		return ErrUnrevokeDisabled
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[kid]
	if !ok {
		return ErrNoSuchKey
	}
	if e.State != SigningRevoked {
		return nil
	}
	e.State = SigningActive
	e.RevokedAt = time.Time{}
	// If the store was left without a preferred kid (the revoked kid was the
	// only one), point preferred back at the recovered kid.  When another
	// active preferred already exists, leave the operator's choice untouched.
	if s.preferred == "" {
		s.preferred = kid
	}
	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditUnrevoke, KID: kid})
	}
	return nil
}

// SetPreferred marks an active signing kid as the one Active and Rotate use.
// It is the operator recovery path after an unexpected revoke or manual state
// change has left the store without a usable preferred kid.
func (s *SigningStore) SetPreferred(kid string) error {
	if err := validateKID(kid); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[kid]
	if !ok {
		return ErrNoSuchKey
	}
	if e.State != SigningActive {
		return ErrRevoked
	}
	s.preferred = kid
	return nil
}

// pickActiveLocked returns the lexicographically smallest active kid, or ""
// when no active kid remains.  It must be called with the write lock held.
func (s *SigningStore) pickActiveLocked() string {
	best := ""
	for kid, e := range s.entries {
		if e.State != SigningActive {
			continue
		}
		if best == "" || kid < best {
			best = kid
		}
	}
	return best
}

// recomputePreferredLocked points preferred at the lexicographically smallest
// active kid, or clears it when no active kid remains.  It must be called with
// the write lock held.
func (s *SigningStore) recomputePreferredLocked() {
	s.preferred = s.pickActiveLocked()
}

// SigningInfo is safe, key-free metadata for a signing key.
type SigningInfo struct {
	KID       string `json:"kid"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
	RevokedAt string `json:"revoked_at,omitempty"`
	Note      string `json:"note,omitempty"`
}

// List returns all signing metadata in deterministic kid order.
func (s *SigningStore) List() []SigningInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]SigningInfo, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, signingInfoFromEntry(e))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out
}

func signingInfoFromEntry(e *SigningEntry) SigningInfo {
	i := SigningInfo{
		KID:       e.KID,
		State:     e.State.String(),
		CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339),
		Note:      e.Note,
	}
	if !e.RevokedAt.IsZero() {
		i.RevokedAt = e.RevokedAt.UTC().Format(time.RFC3339)
	}
	return i
}

func cloneSigningEntry(e *SigningEntry) *SigningEntry {
	out := *e
	out.Key = append([]byte(nil), e.Key...)
	return &out
}

func validateSigningState(st SigningState) error {
	switch st {
	case SigningActive, SigningRevoked:
		return nil
	default:
		return fmt.Errorf("%w: invalid signing state %d", ErrInvalidKey, st)
	}
}

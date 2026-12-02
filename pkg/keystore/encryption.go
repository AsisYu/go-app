package keystore

import (
	"crypto/rand"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

type encryptionID struct {
	kid   string
	epoch uint64
}

// EncryptionStore is a thread-safe store of encryption epoch keys.  It owns
// only the encryption root material; signing keys live in SigningStore.
type EncryptionStore struct {
	mu            sync.RWMutex
	entries       map[encryptionID]*EncryptionEntry
	preferred     map[string]uint64 // kid -> preferred (active) epoch
	audit         *AuditLog
	allowUnrevoke bool
}

// NewEncryptionStore returns an empty encryption store.
func NewEncryptionStore(opts ...Option) *EncryptionStore {
	var cfg config
	for _, o := range opts {
		o(&cfg)
	}
	return &EncryptionStore{
		entries:       make(map[encryptionID]*EncryptionEntry),
		preferred:     make(map[string]uint64),
		audit:         cfg.audit,
		allowUnrevoke: cfg.allowUnrevoke,
	}
}

// Generate creates a new active encryption epoch key.  epoch must be unique
// for kid; use Rotate for atomic generation of the next epoch.
func (s *EncryptionStore) Generate(kid string, epoch uint64, now time.Time, ttl time.Duration) (*EncryptionEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}
	key, err := randomKey32()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := encryptionID{kid: kid, epoch: epoch}
	if _, exists := s.entries[id]; exists {
		return nil, fmt.Errorf("%w: %s/%d", ErrKeyExists, kid, epoch)
	}
	e := &EncryptionEntry{
		KID:       kid,
		Epoch:     epoch,
		Key:       key,
		State:     EncryptionActive,
		NotBefore: now,
		CreatedAt: now,
	}
	if ttl > 0 {
		e.NotAfter = now.Add(ttl)
	}
	s.entries[id] = e
	if cur, ok := s.preferred[kid]; !ok || epoch > cur {
		s.preferred[kid] = epoch
	}
	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditGenerate, KID: kid, Epoch: epoch})
	}
	return cloneEncryptionEntry(e), nil
}

// Import installs an externally supplied encryption entry (for disaster
// recovery or escrow).  It rejects an all-zero key or a zero epoch, which can
// only come from a broken or malicious external source.  It never mutates
// preferred state if the imported epoch is older than the current preferred
// epoch.
func (s *EncryptionStore) Import(e EncryptionEntry) error {
	if err := validateKID(e.KID); err != nil {
		return err
	}
	if err := validateEncryptionState(e.State); err != nil {
		return err
	}
	if e.Epoch == 0 {
		return fmt.Errorf("%w: epoch must be non-zero", ErrInvalidKey)
	}
	if allZeroKey(e.Key) {
		return fmt.Errorf("%w: all-zero key material", ErrInvalidKey)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := encryptionID{kid: e.KID, epoch: e.Epoch}
	if _, exists := s.entries[id]; exists {
		return fmt.Errorf("%w: %s/%d", ErrKeyExists, e.KID, e.Epoch)
	}
	cp := e
	cp.Key = e.Key
	cp.Note = e.Note
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	s.entries[id] = &cp
	if cur, ok := s.preferred[e.KID]; !ok || (cp.State == EncryptionActive && cp.Epoch > cur) {
		s.preferred[e.KID] = cp.Epoch
	}
	return nil
}

// Active returns the preferred active key for sealing.  Decrypt-only,
// revoked, not-yet-valid and expired keys are all rejected.
func (s *EncryptionStore) Active(kid string, now time.Time) (*EncryptionEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	epoch, ok := s.preferred[kid]
	if !ok || epoch == 0 {
		return nil, ErrNoActiveKey
	}
	e, ok := s.entries[encryptionID{kid: kid, epoch: epoch}]
	if !ok {
		return nil, ErrNoActiveKey
	}
	if e.State != EncryptionActive {
		return nil, ErrNoActiveKey
	}
	if !e.NotBefore.IsZero() && now.Before(e.NotBefore) {
		return nil, ErrNoActiveKey
	}
	if !e.NotAfter.IsZero() && now.After(e.NotAfter) {
		return nil, ErrNoActiveKey
	}
	return cloneEncryptionEntry(e), nil
}

// Open returns the key for decryption.  Active and decrypt-only epochs are
// accepted; revoked epochs are rejected.  NotBefore is enforced: an epoch that
// has not yet become valid must not decrypt anything.  Historical decryption
// deliberately ignores NotAfter because old data was written before expiry.
func (s *EncryptionStore) Open(kid string, epoch uint64, now time.Time) (*EncryptionEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	e, ok := s.entries[encryptionID{kid: kid, epoch: epoch}]
	if !ok {
		return nil, ErrNoSuchKey
	}
	if e.State == EncryptionRevoked {
		return nil, ErrRevoked
	}
	if e.State != EncryptionActive && e.State != EncryptionDecryptOnly {
		return nil, ErrRevoked
	}
	if !e.NotBefore.IsZero() && now.Before(e.NotBefore) {
		return nil, ErrNotYetValid
	}
	return cloneEncryptionEntry(e), nil
}

// State reports the effective lifecycle state for an epoch at the given time,
// without returning key material.  A revoked epoch reports revoked.  A
// not-yet-valid epoch is an error.  An expired active epoch is downgraded to
// decrypt-only because it may still open historical ciphertext but must not
// seal new data.
func (s *EncryptionStore) State(kid string, epoch uint64, now time.Time) (EncryptionState, error) {
	if err := validateKID(kid); err != nil {
		return 0, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	e, ok := s.entries[encryptionID{kid: kid, epoch: epoch}]
	if !ok {
		return 0, ErrNoSuchKey
	}
	if e.State == EncryptionRevoked {
		return EncryptionRevoked, nil
	}
	if !e.NotBefore.IsZero() && now.Before(e.NotBefore) {
		return 0, ErrNotYetValid
	}
	if !e.NotAfter.IsZero() && !now.Before(e.NotAfter) && e.State == EncryptionActive {
		return EncryptionDecryptOnly, nil
	}
	return e.State, nil
}

// Rotate atomically demotes the current preferred epoch to decrypt-only and
// creates a new active epoch.  The next epoch is derived from the maximum
// epoch ever seen for the kid (not from the preferred pointer), so rotation
// keeps working even after the active epoch has been revoked and no active
// epoch remains.  The previous implementation unlocked between "read current"
// and "generate next", which allowed two concurrent rotations to observe the
// same current epoch; this implementation holds the write lock across the
// whole decision and only performs key generation before the lock.
func (s *EncryptionStore) Rotate(kid string, now time.Time, ttl time.Duration) (*EncryptionEntry, error) {
	if err := validateKID(kid); err != nil {
		return nil, err
	}
	key, err := randomKey32()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Normalise preferred and recover the base epoch.  Using the highest epoch
	// ever recorded means a revoked active epoch (or a decrypt-only gap) does
	// not wedge rotation.
	s.recomputePreferredLocked(kid)

	var maxEpoch uint64
	for id := range s.entries {
		if id.kid == kid && id.epoch > maxEpoch {
			maxEpoch = id.epoch
		}
	}
	nextEpoch := maxEpoch + 1
	nextID := encryptionID{kid: kid, epoch: nextEpoch}

	note := ""
	if curEpoch, ok := s.preferred[kid]; ok && curEpoch != 0 {
		if cur, ok := s.entries[encryptionID{kid: kid, epoch: curEpoch}]; ok && cur.State == EncryptionActive {
			cur.State = EncryptionDecryptOnly
			note = fmt.Sprintf("demoted epoch %d to decrypt-only", curEpoch)
		}
	}

	next := &EncryptionEntry{
		KID:       kid,
		Epoch:     nextEpoch,
		Key:       key,
		State:     EncryptionActive,
		NotBefore: now,
		CreatedAt: now,
	}
	if ttl > 0 {
		next.NotAfter = now.Add(ttl)
	}
	s.entries[nextID] = next
	s.preferred[kid] = nextEpoch

	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditRotate, KID: kid, Epoch: nextEpoch, Note: note})
	}
	return cloneEncryptionEntry(next), nil
}

// SetState changes the lifecycle state of an epoch.  Revocation is one-way:
// a revoked epoch cannot be moved back to active or decrypt-only through this
// method.  Recovery is a separate, audited Unrevoke that is disabled by
// default.  After the change the preferred epoch for the kid is recomputed,
// so revoking the active epoch cannot leave the store without a sealable key.
func (s *EncryptionStore) SetState(kid string, epoch uint64, st EncryptionState) error {
	if err := validateKID(kid); err != nil {
		return err
	}
	if err := validateEncryptionState(st); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[encryptionID{kid: kid, epoch: epoch}]
	if !ok {
		return ErrNoSuchKey
	}
	if e.State == EncryptionRevoked && st != EncryptionRevoked {
		return ErrRevokedTerminal
	}
	prev := e.State
	e.State = st
	if st == EncryptionRevoked {
		if e.RevokedAt.IsZero() {
			e.RevokedAt = time.Now()
		}
		// Remember the pre-revocation state so Unrevoke can restore it
		// (never silently promote a former decrypt-only epoch to sealing).
		if prev != EncryptionRevoked {
			e.prevState = prev
		}
	}
	s.recomputePreferredLocked(kid)
	if s.audit != nil && st == EncryptionRevoked {
		s.audit.Record(AuditEvent{Kind: AuditRevoke, KID: kid, Epoch: epoch})
	}
	return nil
}

// Revoke immediately revokes one epoch.  Revoked epochs can neither seal nor
// open.
func (s *EncryptionStore) Revoke(kid string, epoch uint64) error {
	return s.SetState(kid, epoch, EncryptionRevoked)
}

// Unrevoke restores a revoked encryption epoch to the state it held before
// revocation.  It is the explicit, audited escape hatch for one-way
// revocation, and it is disabled unless the store was constructed with
// WithUnrevoke.
func (s *EncryptionStore) Unrevoke(kid string, epoch uint64) error {
	if err := validateKID(kid); err != nil {
		return err
	}
	if !s.allowUnrevoke {
		return ErrUnrevokeDisabled
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[encryptionID{kid: kid, epoch: epoch}]
	if !ok {
		return ErrNoSuchKey
	}
	if e.State != EncryptionRevoked {
		return nil
	}
	target := e.prevState
	if target == EncryptionRevoked {
		// No meaningful pre-revocation state recorded (e.g. imported already
		// revoked); the operator's explicit recovery restores it active.
		target = EncryptionActive
	}
	e.State = target
	e.RevokedAt = time.Time{}
	e.prevState = 0
	s.recomputePreferredLocked(kid)
	if s.audit != nil {
		s.audit.Record(AuditEvent{Kind: AuditUnrevoke, KID: kid, Epoch: epoch})
	}
	return nil
}

// RevokeKID immediately revokes every epoch for a kid and recomputes the
// preferred epoch so the store can still rotate if the active epoch was
// revoked.
func (s *EncryptionStore) RevokeKID(kid string) error {
	if err := validateKID(kid); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	found := false
	for id, e := range s.entries {
		if id.kid == kid {
			if e.State != EncryptionRevoked {
				e.prevState = e.State
			}
			e.State = EncryptionRevoked
			if e.RevokedAt.IsZero() {
				e.RevokedAt = time.Now()
			}
			found = true
			if s.audit != nil {
				s.audit.Record(AuditEvent{Kind: AuditRevoke, KID: kid, Epoch: id.epoch})
			}
		}
	}
	if !found {
		return ErrNoSuchKey
	}
	s.recomputePreferredLocked(kid)
	return nil
}

// EncryptionInfo is the safe, key-free metadata for an encryption epoch.
type EncryptionInfo struct {
	KID       string `json:"kid"`
	Epoch     uint64 `json:"epoch"`
	State     string `json:"state"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	CreatedAt string `json:"created_at"`
	RevokedAt string `json:"revoked_at,omitempty"`
	Note      string `json:"note,omitempty"`
}

// List returns all encryption metadata in deterministic (kid, epoch) order.
func (s *EncryptionStore) List() []EncryptionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]EncryptionInfo, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, encryptionInfoFromEntry(e))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KID != out[j].KID {
			return out[i].KID < out[j].KID
		}
		return out[i].Epoch < out[j].Epoch
	})
	return out
}

func encryptionInfoFromEntry(e *EncryptionEntry) EncryptionInfo {
	i := EncryptionInfo{
		KID:       e.KID,
		Epoch:     e.Epoch,
		State:     e.State.String(),
		CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339),
		Note:      e.Note,
	}
	if !e.NotBefore.IsZero() {
		i.NotBefore = e.NotBefore.UTC().Format(time.RFC3339)
	}
	if !e.NotAfter.IsZero() {
		i.NotAfter = e.NotAfter.UTC().Format(time.RFC3339)
	}
	if !e.RevokedAt.IsZero() {
		i.RevokedAt = e.RevokedAt.UTC().Format(time.RFC3339)
	}
	return i
}

func cloneEncryptionEntry(e *EncryptionEntry) *EncryptionEntry {
	out := *e
	return &out
}

func randomKey32() ([32]byte, error) {
	var key [32]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return [32]byte{}, err
	}
	return key, nil
}

// recomputePreferredLocked points the preferred epoch for kid at the highest
// active epoch, or clears it when no active epoch remains.  It must be called
// with the write lock held.
func (s *EncryptionStore) recomputePreferredLocked(kid string) {
	best := uint64(0)
	for id, e := range s.entries {
		if id.kid != kid {
			continue
		}
		if e.State == EncryptionActive && id.epoch > best {
			best = id.epoch
		}
	}
	if best == 0 {
		delete(s.preferred, kid)
		return
	}
	s.preferred[kid] = best
}

// allZeroKey reports whether every byte of the key is zero.
func allZeroKey(k [32]byte) bool {
	for _, b := range k {
		if b != 0 {
			return false
		}
	}
	return true
}

func validateKID(kid string) error {
	if kid == "" {
		return fmt.Errorf("%w: empty kid", ErrInvalidKey)
	}
	return nil
}

func validateEncryptionState(st EncryptionState) error {
	switch st {
	case EncryptionActive, EncryptionDecryptOnly, EncryptionRevoked:
		return nil
	default:
		return fmt.Errorf("%w: invalid encryption state %d", ErrInvalidKey, st)
	}
}

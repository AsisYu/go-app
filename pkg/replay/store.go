// Package replay implements the persistent atomic ReplayStore for Envelope v2.
//
// The store enforces at-most-once delivery per (key_kid, key_epoch,
// session_id) identity: each nonce is accepted once and sequence numbers must
// strictly increase within one identity.  A reservation is durable and atomic
// at the moment Reserve returns; a later failure can release it with
// Rollback, and an uncommitted reservation left behind by a crash is released
// automatically after its TTL.
//
// Storage is an append-only, CRC-framed, fsync'd log plus log compaction
// through atomic rename.  A single writer is enforced with an advisory file
// lock (flock on Unix).  There is no silent fallback to memory.
package replay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

// DefaultPendingTTL is how long an uncommitted reservation survives a crash
// before it is released.  It bounds the window in which a retry of a crashed
// envelope is (conservatively) rejected; after expiry the envelope may be
// retried because it was never committed.
const DefaultPendingTTL = time.Minute

// MaxRecordLen bounds a single log record payload.  Identities and nonces are
// already bounded by envelope/v2.MaxBindingLen.
const MaxRecordLen = 1 << 20 // 1 MiB

var (
	// ErrLocked means another process already holds the store's writer lock.
	ErrLocked = errors.New("replay: store already locked")
	// ErrCorrupt means the on-disk log failed integrity validation.
	ErrCorrupt = errors.New("replay: corrupt log record")
	// ErrClosed means the store has been closed.
	ErrClosed = errors.New("replay: store closed")
	// ErrUnknownReservation means Commit/Rollback was given a token that is
	// not a live reservation (already committed, rolled back, or expired).
	ErrUnknownReservation = errors.New("replay: unknown reservation")
)

// Options configures a durable Store.
type Options struct {
	// PendingTTL is the reservation TTL.  Zero means DefaultPendingTTL.
	PendingTTL time.Duration
	// Clock supplies wall time for TTL expiry.  Test-only; defaults to
	// time.Now.
	Clock func() time.Time
	// CompactThreshold triggers log compaction on Open when the log exceeds
	// this many bytes.  Zero means a sane default (1 MiB).
	CompactThreshold int64
}

// committedEntry is a permanently accepted (identity, nonce, seq).
type committedEntry struct {
	idKey    []byte
	nonceKey []byte
	seq      uint64
}

// pendingEntry is a reservation that has not yet been committed.
type pendingEntry struct {
	idKey    []byte
	nonceKey []byte
	seq      uint64
	expires  time.Time
}

// Store is a durable, single-writer ReplayStore.  It satisfies
// envelopev2.ReplayStore.
type Store struct {
	mu   sync.Mutex
	path string
	f    *os.File
	lock *os.File

	clock func() time.Time
	ttl   time.Duration

	committed map[string]committedEntry // key: string(nonceKey)
	seq       map[string]uint64         // key: string(idKey) -> high-water
	pending   map[string]pendingEntry   // key: string(token)

	closed bool
}

// Open opens (creating if necessary) the durable store at path.  It acquires
// an exclusive advisory lock; a second process fails with ErrLocked.
func Open(path string, opts Options) (*Store, error) {
	if opts.PendingTTL <= 0 {
		opts.PendingTTL = DefaultPendingTTL
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.CompactThreshold <= 0 {
		opts.CompactThreshold = 1 << 20
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		_ = unlock(lock)
		return nil, err
	}

	s := &Store{
		path:      path,
		f:         f,
		lock:      lock,
		clock:     opts.Clock,
		ttl:       opts.PendingTTL,
		committed: map[string]committedEntry{},
		seq:       map[string]uint64{},
		pending:   map[string]pendingEntry{},
	}

	if err := s.replayLog(opts.Clock().UnixNano()); err != nil {
		_ = f.Close()
		_ = unlock(lock)
		return nil, err
	}

	if err := s.compactIfNeeded(opts.CompactThreshold); err != nil {
		_ = f.Close()
		_ = unlock(lock)
		return nil, err
	}

	return s, nil
}

// NewMemory returns a non-durable Store for unit tests and callers that
// explicitly opt into memory.  Production code must use Open.
func NewMemory() *Store {
	return &Store{
		clock:     time.Now,
		ttl:       DefaultPendingTTL,
		committed: map[string]committedEntry{},
		seq:       map[string]uint64{},
		pending:   map[string]pendingEntry{},
	}
}

// WithClock injects the TTL clock.  Test-only.
func (s *Store) WithClock(c func() time.Time) *Store {
	if c == nil {
		c = time.Now
	}
	s.clock = c
	return s
}

// WithPendingTTL injects the reservation TTL.  Test-only.
func (s *Store) WithPendingTTL(ttl time.Duration) *Store {
	if ttl > 0 {
		s.ttl = ttl
	}
	return s
}

// Reserve atomically reserves (identity, nonce, seq).  The reservation is
// durable before it returns.  Duplicate nonce returns envelopev2.ErrReplay;
// seq <= high-water returns envelopev2.ErrSeq.  The context is accepted for
// ReplayStore conformance; the operation is synchronous and atomic and is not
// cancellable mid-flight.
func (s *Store) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte, seq uint64) (envelopev2.ReplayReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return envelopev2.ReplayReservation{}, ErrClosed
	}
	s.expireLocked()

	ik := identityKey(id)
	nk := nonceKey(id, nonce)

	if _, ok := s.committed[string(nk)]; ok {
		return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
	}
	high, has := s.seq[string(ik)]
	for _, p := range s.pending {
		if string(p.idKey) != string(ik) {
			continue
		}
		if string(p.nonceKey) == string(nk) {
			return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
		}
		if !has || p.seq > high {
			high = p.seq
			has = true
		}
	}
	if has && seq <= high {
		return envelopev2.ReplayReservation{}, envelopev2.ErrSeq
	}

	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return envelopev2.ReplayReservation{}, fmt.Errorf("replay: random token: %w", err)
	}
	expires := s.clock().Add(s.ttl)

	if err := s.appendReserve(ik, nk, seq, expires, token); err != nil {
		return envelopev2.ReplayReservation{}, err
	}
	s.pending[string(token)] = pendingEntry{idKey: ik, nonceKey: nk, seq: seq, expires: expires}

	return envelopev2.ReplayReservation{Token: token}, nil
}

// Commit makes a pending reservation permanent.  The context is accepted for
// ReplayStore conformance; the operation is synchronous and not cancellable.
func (s *Store) Commit(_ context.Context, r envelopev2.ReplayReservation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	p, ok := s.pending[string(r.Token)]
	if !ok {
		return ErrUnknownReservation
	}
	if err := s.appendCommit(p.idKey, p.nonceKey, p.seq); err != nil {
		return err
	}
	s.applyCommit(string(r.Token), p)
	return nil
}

// applyCommit moves a pending reservation into the committed state.  Caller
// must hold s.mu.
func (s *Store) applyCommit(token string, p pendingEntry) {
	delete(s.pending, token)
	s.applyCommitted(p.idKey, p.nonceKey, p.seq)
}

// applyCommitted records an (identity, nonce, seq) as permanently consumed and
// raises the identity's sequence high-water.  Caller must hold s.mu.
func (s *Store) applyCommitted(ik, nk []byte, seq uint64) {
	s.committed[string(nk)] = committedEntry{idKey: ik, nonceKey: nk, seq: seq}
	if cur, ok := s.seq[string(ik)]; !ok || seq > cur {
		s.seq[string(ik)] = seq
	}
}

// Rollback releases a pending reservation.  It is idempotent: rolling back an
// already-rolled-back or expired reservation is not an error.  The context is
// accepted for ReplayStore conformance; the operation is synchronous and not
// cancellable.
func (s *Store) Rollback(_ context.Context, r envelopev2.ReplayReservation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if _, ok := s.pending[string(r.Token)]; !ok {
		return nil
	}
	if err := s.appendRollback(r.Token); err != nil {
		return err
	}
	delete(s.pending, string(r.Token))
	return nil
}

// expireLocked drops pending reservations whose TTL has elapsed.  Caller must
// hold s.mu.
//
// It releases only the in-memory reservation; the recReserve record stays in
// the log.  That orphan is self-healing and not a correctness risk: replay
// drops a reserve whose expires has already passed, and compaction omits
// expired reservations entirely, so no rollback record is appended on the hot
// Reserve path.
func (s *Store) expireLocked() {
	if len(s.pending) == 0 {
		return
	}
	now := s.clock()
	for tok, p := range s.pending {
		if !p.expires.After(now) {
			delete(s.pending, tok)
		}
	}
}

// deletePendingByNonceLocked removes any live pending reservation for a nonce
// once that nonce has been committed.  Commit records are self-contained
// (they carry the nonce, not the reserve token), so replay matches the
// reservation by nonce key rather than token.  Caller must hold s.mu.
func (s *Store) deletePendingByNonceLocked(nk []byte) {
	for tok, p := range s.pending {
		if string(p.nonceKey) == string(nk) {
			delete(s.pending, tok)
		}
	}
}

// Close flushes and closes the store, releasing the writer lock.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var first error
	if s.f != nil {
		if err := s.f.Sync(); err != nil {
			first = err
		}
		if err := s.f.Close(); err != nil && first == nil {
			first = err
		}
		s.f = nil
	}
	if s.lock != nil {
		if err := unlock(s.lock); err != nil && first == nil {
			first = err
		}
		s.lock = nil
	}
	return first
}

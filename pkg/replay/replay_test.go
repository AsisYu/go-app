package replay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

// ---- helpers ----

func id(kid []byte, epoch uint64, session string) envelopev2.ReplayIdentity {
	return envelopev2.ReplayIdentity{KeyKID: kid, KeyEpoch: epoch, SessionID: session}
}

func testID() envelopev2.ReplayIdentity {
	return id([]byte("key-kid-1"), 7, "session-1")
}

// testResolver implements envelopev2.KeyResolver for integration tests.
type testResolver struct {
	keys  map[string][]byte
	state map[string]envelopev2.KeyState
}

func newTestResolver(ek []byte) *testResolver {
	return &testResolver{
		keys:  map[string][]byte{"key-kid-1": ek},
		state: map[string]envelopev2.KeyState{"key-kid-1": envelopev2.KeyActive},
	}
}

func (r *testResolver) State(ctx context.Context, kid []byte, epoch uint64) (envelopev2.KeyState, error) {
	s, ok := r.state[string(kid)]
	if !ok {
		return envelopev2.KeyRevoked, envelopev2.ErrRevoked
	}
	return s, nil
}

func (r *testResolver) Resolve(ctx context.Context, kid []byte, epoch uint64) ([]byte, error) {
	k, ok := r.keys[string(kid)]
	if !ok {
		return nil, envelopev2.ErrKeyResolve
	}
	return k, nil
}

// testNonceStore implements envelopev2.NonceStore for sealing.
type testNonceStore struct {
	seen map[string]bool
}

func (n *testNonceStore) Reserve(ctx context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	k := string(id.KeyKID) + ":" + fmt.Sprint(id.KeyEpoch) + ":" + id.SessionID + ":" + string(nonce)
	if n.seen[k] {
		return envelopev2.ErrNonce
	}
	n.seen[k] = true
	return nil
}

func testContext(seq uint64) envelopev2.Context {
	return envelopev2.Context{
		SigningKID:   []byte("signing-kid-1"),
		KeyKID:       []byte("key-kid-1"),
		KeyEpoch:     7,
		BuildID:      "build-1",
		ServerID:     "server-1",
		ComponentID:  "component-1",
		ArtifactID:   "artifact-1",
		SessionID:    "session-1",
		DeviceIDHash: []byte{0xde, 0xad, 0xbe, 0xef},
		IssuedAt:     1000,
		NotAfter:     2000,
		Seq:          seq,
		PayloadKind:  "config",
		EngineID:     "engine-1",
		VMOpcodes:    0xCAFE,
		CapsDigest:   []byte{0x01, 0x02, 0x03},
	}
}

// ---- identity key collision ----

func TestIdentityKeyNoDelimiterCollision(t *testing.T) {
	// These two identities collide under the naive "kid:epoch:session" join:
	//   "x:1" + ":" + "2" + ":" + "y" == "x" + ":" + "1" + ":" + "2:y"
	a := id([]byte("x:1"), 2, "y")
	b := id([]byte("x"), 1, "2:y")

	if bytes.Equal(identityKey(a), identityKey(b)) {
		t.Fatalf("identity keys collide")
	}
	nonce := []byte{0xAA, 0xBB}
	if bytes.Equal(nonceKey(a, nonce), nonceKey(b, nonce)) {
		t.Fatalf("nonce keys collide")
	}

	// The two identities must not share a replay slot in a real store.
	s := NewMemory()
	if _, err := s.Reserve(context.Background(), a, nonce, 1); err != nil {
		t.Fatalf("reserve a: %v", err)
	}
	if _, err := s.Reserve(context.Background(), b, nonce, 1); err != nil {
		t.Fatalf("reserve b collided: %v", err)
	}
}

func TestIdentityKeyPrefixStable(t *testing.T) {
	// Empty and edge-length components must still be unambiguous.
	a := id(nil, 0, "")
	b := id([]byte{}, 0, "")
	if !bytes.Equal(identityKey(a), identityKey(b)) {
		t.Fatalf("empty components differ")
	}
	c := id([]byte("a"), math.MaxUint64, "b")
	if bytes.Equal(identityKey(a), identityKey(c)) {
		t.Fatalf("max epoch collides")
	}
}

// ---- reserve/commit/rollback ----

func TestReserveCommitRollbackMemory(t *testing.T) {
	s := NewMemory()
	ctx := context.Background()
	nonce := []byte{1, 2, 3}

	r, err := s.Reserve(ctx, testID(), nonce, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(ctx, testID(), nonce, 11); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("duplicate nonce: got %v, want ErrReplay", err)
	}
	if err := s.Commit(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(ctx, testID(), nonce, 11); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("after commit: got %v, want ErrReplay", err)
	}

	// Rollback of a committed reservation must not release it.
	if err := s.Rollback(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(ctx, testID(), nonce, 11); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("rollback must not release committed: got %v", err)
	}

	// A new nonce rolls back cleanly and can be retried.
	r2, err := s.Reserve(ctx, testID(), []byte{9, 9}, 11)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rollback(ctx, r2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(ctx, testID(), []byte{9, 9}, 11); err != nil {
		t.Fatalf("after rollback: got %v, want success", err)
	}
}

// ---- seq high-water ----

func TestSeqBoundaries(t *testing.T) {
	s := NewMemory()
	ctx := context.Background()

	// 0 is accepted as the first seq for an identity.
	if _, err := s.Reserve(ctx, testID(), []byte{1}, 0); err != nil {
		t.Fatalf("first seq=0: %v", err)
	}
	// Equal seq rejected.
	if _, err := s.Reserve(ctx, testID(), []byte{2}, 0); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("seq=0 equal: got %v, want ErrSeq", err)
	}
	// Increasing accepted.
	if _, err := s.Reserve(ctx, testID(), []byte{3}, 1); err != nil {
		t.Fatalf("seq=1: %v", err)
	}

	// Out-of-order and lower rejected.
	for _, seq := range []uint64{0, 1} {
		if _, err := s.Reserve(ctx, testID(), []byte{4, byte(seq)}, seq); !errors.Is(err, envelopev2.ErrSeq) {
			t.Fatalf("out-of-order seq=%d: got %v, want ErrSeq", seq, err)
		}
	}

	// MaxUint64 boundary: accepted once, then no larger value exists.
	maxID := id([]byte("max"), 1, "s")
	if _, err := s.Reserve(ctx, maxID, []byte{1}, math.MaxUint64); err != nil {
		t.Fatalf("max seq: %v", err)
	}
	if _, err := s.Reserve(ctx, maxID, []byte{2}, math.MaxUint64); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("max seq equal: got %v, want ErrSeq", err)
	}
}

func TestSeqResetOnlyOnNewIdentity(t *testing.T) {
	s := NewMemory()
	ctx := context.Background()

	if _, err := s.Reserve(ctx, testID(), []byte{1}, 42); err != nil {
		t.Fatal(err)
	}
	// Same identity, lower seq rejected.
	if _, err := s.Reserve(ctx, testID(), []byte{2}, 1); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("lower seq: got %v, want ErrSeq", err)
	}
	// New epoch resets.
	if _, err := s.Reserve(ctx, id([]byte("key-kid-1"), 8, "session-1"), []byte{1}, 1); err != nil {
		t.Fatalf("new epoch: %v", err)
	}
	// New session resets.
	if _, err := s.Reserve(ctx, id([]byte("key-kid-1"), 7, "session-2"), []byte{1}, 1); err != nil {
		t.Fatalf("new session: %v", err)
	}
	// New key_kid resets.
	if _, err := s.Reserve(ctx, id([]byte("key-kid-2"), 7, "session-1"), []byte{1}, 1); err != nil {
		t.Fatalf("new kid: %v", err)
	}
}

// ---- concurrency (run with -race) ----

func TestConcurrentSameEnvelopeOnce(t *testing.T) {
	s := NewMemory()
	nonce := []byte("same-nonce")
	const n = 64
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Reserve(context.Background(), testID(), nonce, 10)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	ok := 0
	replay := 0
	for err := range results {
		if err == nil {
			ok++
		} else if errors.Is(err, envelopev2.ErrReplay) {
			replay++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || replay != n-1 {
		t.Fatalf("got ok=%d replay=%d, want 1/%d", ok, replay, n-1)
	}
}

func TestConcurrentSameEnvelopeOnceOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	nonce := []byte("same-nonce")
	const n = 64
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Reserve(context.Background(), testID(), nonce, 10)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	ok := 0
	replay := 0
	for err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, envelopev2.ErrReplay):
			replay++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || replay != n-1 {
		t.Fatalf("got ok=%d replay=%d, want 1/%d", ok, replay, n-1)
	}
}

func TestConcurrentSeqMonotonic(t *testing.T) {
	s := NewMemory()
	const n = 32
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Reserve(context.Background(), testID(), []byte{byte(i)}, 7)
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	ok := 0
	seqErr := 0
	for err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, envelopev2.ErrSeq):
			seqErr++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || seqErr != n-1 {
		t.Fatalf("accepted %d / seqErr %d, want 1/%d", ok, seqErr, n-1)
	}
	// A lower seq must now be rejected.
	if _, err := s.Reserve(context.Background(), testID(), []byte{0xFF}, 6); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("seq after concurrent: got %v, want ErrSeq", err)
	}
}

// ---- durable restart ----

func TestDurableRestartRejectsSameEnvelope(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)

	s, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Reserve(context.Background(), testID(), []byte("n"), 5); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("restart same envelope: got %v, want ErrReplay", err)
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte("m"), 4); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("restart lower seq: got %v, want ErrSeq", err)
	}
}

func TestCommittedNonceSurvivesRestartPastTTL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)
	ttl := time.Minute

	s, err := Open(path, Options{Clock: func() time.Time { return now }, PendingTTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart after the reservation's TTL has elapsed.  The commit is durable
	// and self-contained, so the nonce and sequence high-water must survive
	// even though its original reserve record is now expired.
	now = now.Add(2 * ttl)
	s2, err := Open(path, Options{Clock: func() time.Time { return now }, PendingTTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	if _, err := s2.Reserve(context.Background(), testID(), []byte("n"), 5); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("committed nonce after TTL: got %v, want ErrReplay", err)
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte("m"), 4); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("seq high-water after TTL: got %v, want ErrSeq", err)
	}
}

// ---- crash before commit: TTL release ----

func TestCrashAfterReserveReleasedAfterTTL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)
	ttl := time.Minute

	s, err := Open(path, Options{Clock: func() time.Time { return now }, PendingTTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	_ = r
	// Simulate crash: close without Commit.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Within TTL: still rejected.
	now = now.Add(ttl - time.Second)
	s2, err := Open(path, Options{Clock: func() time.Time { return now }, PendingTTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte("n"), 5); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("within TTL: got %v, want ErrReplay", err)
	}
	s2.Close()

	// After TTL: released.
	now = now.Add(2 * time.Second)
	s3, err := Open(path, Options{Clock: func() time.Time { return now }, PendingTTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if _, err := s3.Reserve(context.Background(), testID(), []byte("n"), 5); err != nil {
		t.Fatalf("after TTL: got %v, want success", err)
	}
}

// ---- partial write / corruption recovery ----

func TestPartialWriteTailIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)

	s, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Append a truncated record (declared length larger than written) to
	// simulate a crash mid-append.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	partial := append([]byte(logMagic), recReserve)
	partial = binary.BigEndian.AppendUint32(partial, 9999)
	partial = append(partial, 0xDE, 0xAD)
	if _, err := f.Write(partial); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: the valid reserve record is still recovered as pending.
	s2, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Commit(context.Background(), r); err != nil {
		t.Fatalf("commit recovered pending: %v", err)
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte("n"), 5); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("after recovered commit: got %v, want ErrReplay", err)
	}
}

func TestCorruptRecordFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)

	s, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Flip a byte in the middle of the first record's payload.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[headerLen+1] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Open(path, Options{Clock: func() time.Time { return now }})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt middle: got %v, want ErrCorrupt", err)
	}
}

// ---- compaction via atomic rename ----

func TestCompactionPreservesState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)

	s, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		r, err := s.Reserve(context.Background(), testID(), []byte{byte(i)}, uint64(i+1))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Commit(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)

	// Reopen with a tiny threshold to force compaction.
	s2, err := Open(path, Options{Clock: func() time.Time { return now }, CompactThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	after, _ := os.Stat(path)
	if before.Size() <= after.Size() {
		t.Fatalf("compaction did not shrink log: before=%d after=%d", before.Size(), after.Size())
	}
	for i := 0; i < 8; i++ {
		if _, err := s2.Reserve(context.Background(), testID(), []byte{byte(i)}, uint64(i+1)); !errors.Is(err, envelopev2.ErrReplay) {
			t.Fatalf("nonce %d lost after compaction: %v", i, err)
		}
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte{0xFF}, 1); !errors.Is(err, envelopev2.ErrSeq) {
		t.Fatalf("seq lost after compaction: %v", err)
	}
}

// ---- envelope integration: AEAD failure does not consume nonce ----

func TestEnvelopeAEADFailureDoesNotConsumeNonce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	clock := func() time.Time { return time.Unix(1500, 0) }

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ek [envelopev2.KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}

	sealer, err := envelopev2.NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	sealer = sealer.WithNonceStore(&testNonceStore{seen: map[string]bool{}})
	c := testContext(42)
	blob, err := sealer.Seal(context.Background(), []byte("hello"), c)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong encryption key: signature verifies, AEAD open fails, replay must
	// not reserve.
	var badEK [envelopev2.KeyLen]byte
	for i := range badEK {
		badEK[i] = byte(0xFF - i)
	}
	rep, err := Open(path, Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	vBad := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(c.SigningKID): {
				ComponentIDs: []string{c.ComponentID},
				ArtifactIDs:  []string{c.ArtifactID},
				EngineIDs:    []string{c.EngineID},
				PayloadKinds: []string{c.PayloadKind},
			},
		},
		Resolver: newTestResolver(badEK[:]),
		Replay:   rep,
	}).WithClock(clock)
	if _, err := vBad.VerifyAndOpen(context.Background(), blob); !errors.Is(err, envelopev2.ErrAEAD) {
		t.Fatalf("wrong key: got %v, want ErrAEAD", err)
	}
	rep.Close()

	// Correct key now succeeds and commits the nonce.
	rep2, err := Open(path, Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	vGood := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(c.SigningKID): {
				ComponentIDs: []string{c.ComponentID},
				ArtifactIDs:  []string{c.ArtifactID},
				EngineIDs:    []string{c.EngineID},
				PayloadKinds: []string{c.PayloadKind},
			},
		},
		Resolver: newTestResolver(ek[:]),
		Replay:   rep2,
	}).WithClock(clock)
	if _, err := vGood.VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("correct key: %v", err)
	}
	// Replay is now rejected.
	if _, err := vGood.VerifyAndOpen(context.Background(), blob); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("replay after success: got %v, want ErrReplay", err)
	}
	rep2.Close()
}

// ---- memory store never durable ----

func TestMemoryStoreHasNoFile(t *testing.T) {
	s := NewMemory()
	if s.f != nil || s.lock != nil {
		t.Fatalf("memory store must not own files")
	}
	if _, err := s.Reserve(context.Background(), testID(), []byte("n"), 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseIdempotentAndLockReleased(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Lock must be free now.
	s2, err := Open(path, Options{})
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	s2.Close()
}

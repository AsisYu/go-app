package envelopev2_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	envelopev2test "github.com/AsisYu/go-app/internal/testutil/envelopev2"
	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/replay"
)

// This file is in the external test package (envelopev2_test) rather than the
// internal package because the durable NT-09 test needs pkg/replay, and
// pkg/replay imports pkg/envelope/v2.  Placing this test in package envelopev2
// would create an import cycle.

type nt09Resolver struct{ ek []byte }

func (r nt09Resolver) State(context.Context, []byte, uint64) (envelopev2.KeyState, error) {
	return envelopev2.KeyActive, nil
}

func (r nt09Resolver) Resolve(context.Context, []byte, uint64) ([]byte, error) {
	return append([]byte(nil), r.ek...), nil
}

type nt09NonceStore struct{ seen map[string]bool }

func (n *nt09NonceStore) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	k := string(id.KeyKID) + ":" + id.SessionID + ":" + string(nonce)
	if n.seen[k] {
		return envelopev2.ErrNonce
	}
	n.seen[k] = true
	return nil
}

func nt09Context() envelopev2.Context {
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
		Seq:          42,
		PayloadKind:  "config",
		EngineID:     "engine-1",
		VMOpcodes:    0xCAFE,
		CapsDigest:   []byte{0x01, 0x02, 0x03},
	}
}

func nt09Seal() ([]byte, ed25519.PublicKey, [envelopev2.KeyLen]byte, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, [envelopev2.KeyLen]byte{}, err
	}
	var ek [envelopev2.KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	sealer, err := envelopev2.NewSealer(priv, ek[:])
	if err != nil {
		return nil, nil, [envelopev2.KeyLen]byte{}, err
	}
	sealer = sealer.WithNonceStore(&nt09NonceStore{seen: map[string]bool{}})
	blob, err := sealer.Seal(context.Background(), []byte("nt09"), nt09Context())
	if err != nil {
		return nil, nil, [envelopev2.KeyLen]byte{}, err
	}
	return blob, pub, ek, nil
}

func nt09Verifier(pub ed25519.PublicKey, ek [envelopev2.KeyLen]byte, rep envelopev2.ReplayStore) *envelopev2.Verifier {
	clock := func() time.Time { return time.Unix(1500, 0) }
	c := nt09Context()
	return envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(c.SigningKID): {
				ComponentIDs: []string{c.ComponentID},
				ArtifactIDs:  []string{c.ArtifactID},
				EngineIDs:    []string{c.EngineID},
				PayloadKinds: []string{c.PayloadKind},
			},
		},
		Resolver: nt09Resolver{ek: ek[:]},
		Replay:   rep,
	}).WithClock(clock)
}

// nt09FreshOpen opens a fresh envelope against a fresh durable store.  It is
// the positive control for the crash/restart negative case.
func nt09FreshOpen() error {
	dir, err := os.MkdirTemp("", "nt09-fresh")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	blob, pub, ek, err := nt09Seal()
	if err != nil {
		return err
	}
	store, err := replay.Open(filepath.Join(dir, "replay.log"), replay.Options{Clock: func() time.Time { return time.Unix(1500, 0) }})
	if err != nil {
		return err
	}
	defer store.Close()
	if _, err := nt09Verifier(pub, ek, store).VerifyAndOpen(context.Background(), blob); err != nil {
		return err
	}
	return nil
}

// nt09CrashRestartReplay commits a fresh envelope to a durable store, closes
// the store (the crash/restart boundary), reopens it, and retries the same
// envelope.  The retry must be rejected to satisfy at-most-once.
func nt09CrashRestartReplay() error {
	dir, err := os.MkdirTemp("", "nt09-restart")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "replay.log")
	clock := func() time.Time { return time.Unix(1500, 0) }

	blob, pub, ek, err := nt09Seal()
	if err != nil {
		return err
	}

	store, err := replay.Open(path, replay.Options{Clock: clock})
	if err != nil {
		return err
	}
	if _, err := nt09Verifier(pub, ek, store).VerifyAndOpen(context.Background(), blob); err != nil {
		_ = store.Close()
		return err
	}
	if err := store.Close(); err != nil { // crash/restart boundary
		return err
	}

	store2, err := replay.Open(path, replay.Options{Clock: clock})
	if err != nil {
		return err
	}
	defer store2.Close()
	_, err = nt09Verifier(pub, ek, store2).VerifyAndOpen(context.Background(), blob)
	return err // must be envelopev2.ErrReplay
}

// TestNT09_DurableCrashRestartAtMostOnce wires NT-09 through the shared
// decision-table runner: a fresh open must succeed (positive control), and the
// same envelope retried after a durable store reopen must be rejected with no
// side effects.
func TestNT09_DurableCrashRestartAtMostOnce(t *testing.T) {
	probe := envelopev2test.NewProbe()
	envelopev2test.RunDecisionTable(t, probe, []envelopev2test.DecisionCase{
		{
			ID: "NT-09/restart", AC: "AC-05",
			Positive: nt09FreshOpen,
			Negative: nt09CrashRestartReplay,
		},
	})
}

// TestNT09_CommittedNonceRejectedAfterRestart is the precise at-most-once
// assertion behind NT-09: after a committed open and a durable-store reopen,
// the same envelope must fail with ErrReplay, not just any rejection.
func TestNT09_CommittedNonceRejectedAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	clock := func() time.Time { return time.Unix(1500, 0) }

	blob, pub, ek, err := nt09Seal()
	if err != nil {
		t.Fatal(err)
	}

	store, err := replay.Open(path, replay.Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nt09Verifier(pub, ek, store).VerifyAndOpen(context.Background(), blob); err != nil {
		_ = store.Close()
		t.Fatalf("first open: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close before restart: %v", err)
	}

	store2, err := replay.Open(path, replay.Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	if _, err := nt09Verifier(pub, ek, store2).VerifyAndOpen(context.Background(), blob); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("retry after restart: got %v, want ErrReplay", err)
	}
}

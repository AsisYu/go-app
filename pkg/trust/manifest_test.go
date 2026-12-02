package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSigningManifestRequiresRootSignatureFreshnessAndKid(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := SigningManifest{
		Version:    SigningManifestVersion,
		Generation: 7,
		IssuedAt:   now.Add(-time.Minute).Unix(),
		NotAfter:   now.Add(time.Minute).Unix(),
		Kids: []SigningManifestKid{{
			KID:       "signing-7",
			PublicKey: base64.RawURLEncoding.EncodeToString(kidPub),
		}},
	}
	m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))

	keys, err := VerifySigningManifest(rootPub, m, now)
	if err != nil {
		t.Fatal(err)
	}
	if !keys["signing-7"].Equal(kidPub) {
		t.Fatal("verified manifest did not return the signed kid")
	}

	badSig := m
	badSig.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := VerifySigningManifest(rootPub, badSig, now); !errors.Is(err, ErrManifestSignature) {
		t.Fatalf("bad signature: got %v, want ErrManifestSignature", err)
	}
	if _, err := VerifySigningManifest(rootPub, m, now.Add(2*time.Minute)); !errors.Is(err, ErrManifestExpired) {
		t.Fatalf("expired manifest: got %v, want ErrManifestExpired", err)
	}
	if _, err := VerifySigningManifest(rootPub, m, time.Unix(m.IssuedAt-1, 0)); !errors.Is(err, ErrManifestNotYetValid) {
		t.Fatalf("future manifest: got %v, want ErrManifestNotYetValid", err)
	}
	empty := m
	empty.Kids = nil
	empty.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(empty)))
	emptyKeys, err := VerifySigningManifest(rootPub, empty, now)
	if err != nil {
		t.Fatalf("signed revocation manifest: %v", err)
	}
	if len(emptyKeys) != 0 {
		t.Fatalf("revocation manifest keys = %v, want none", emptyKeys)
	}
}

func TestVerifySigningManifestRejectsTTLAboveFiveMinutes(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := SigningManifest{
		Version:    SigningManifestVersion,
		Generation: 8,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(DefaultSigningManifestTTL + time.Second).Unix(),
	}
	m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))

	if _, err := VerifySigningManifest(rootPub, m, now); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("manifest TTL above five minutes: got %v, want ErrManifestInvalid", err)
	}
}

func TestManifestStatePersistsGenerationAndRejectsRollback(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	manifest := func(generation uint64) SigningManifest {
		m := SigningManifest{
			Version:    SigningManifestVersion,
			Generation: generation,
			IssuedAt:   now.Unix(),
			NotAfter:   now.Add(5 * time.Minute).Unix(),
			Kids: []SigningManifestKid{{
				KID:       "signing-1",
				PublicKey: base64.RawURLEncoding.EncodeToString(kidPub),
			}},
		}
		m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))
		return m
	}

	path := filepath.Join(t.TempDir(), "manifest-state.json")
	state := NewManifestState(path)
	if _, err := state.Accept(rootPub, manifest(1), now); err != nil {
		t.Fatalf("generation 1: %v", err)
	}
	if _, err := state.Accept(rootPub, manifest(2), now); err != nil {
		t.Fatalf("generation 2: %v", err)
	}
	if _, err := state.Accept(rootPub, manifest(1), now); !errors.Is(err, ErrManifestRollback) {
		t.Fatalf("same-process replay: got %v, want ErrManifestRollback", err)
	}

	restarted := NewManifestState(path)
	if _, err := restarted.Accept(rootPub, manifest(2), now); !errors.Is(err, ErrManifestRollback) {
		t.Fatalf("cross-process replay: got %v, want ErrManifestRollback", err)
	}
	if _, err := restarted.Accept(rootPub, manifest(3), now); err != nil {
		t.Fatalf("generation 3: %v", err)
	}
}

func TestManifestStateReportsParentDirectorySyncFailure(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := SigningManifest{
		Version:    SigningManifestVersion,
		Generation: 1,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(DefaultSigningManifestTTL).Unix(),
	}
	m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.Open(dir); err == nil {
		_ = f.Close()
		t.Skip("platform permits opening an unreadable directory; directory fsync failure cannot be induced")
	}

	_, err = NewManifestState(filepath.Join(dir, "manifest-state.json")).Accept(rootPub, m, now)
	if !errors.Is(err, ErrManifestState) {
		t.Fatalf("parent-directory sync failure: got %v, want ErrManifestState", err)
	}
	if !strings.Contains(err.Error(), "sync parent directory") {
		t.Fatalf("parent-directory sync failure = %v, want sync context", err)
	}
}

func TestManifestStatePersistsRevocationWithoutSigningKeys(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	sign := func(m SigningManifest) SigningManifest {
		m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))
		return m
	}
	active := sign(SigningManifest{
		Version:    SigningManifestVersion,
		Generation: 1,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(5 * time.Minute).Unix(),
		Kids: []SigningManifestKid{{
			KID:       "signing-1",
			PublicKey: base64.RawURLEncoding.EncodeToString(kidPub),
		}},
	})
	revoked := sign(SigningManifest{
		Version:    SigningManifestVersion,
		Generation: 2,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(5 * time.Minute).Unix(),
	})

	path := filepath.Join(t.TempDir(), "manifest-state.json")
	state := NewManifestState(path)
	if _, err := state.Accept(rootPub, active, now); err != nil {
		t.Fatal(err)
	}
	keys, err := state.Accept(rootPub, revoked, now)
	if err != nil {
		t.Fatalf("accept revocation generation: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("revocation keys = %v, want none", keys)
	}

	restarted := NewManifestState(path)
	if _, err := restarted.Accept(rootPub, active, now); !errors.Is(err, ErrManifestRollback) {
		t.Fatalf("pre-revocation manifest after restart: got %v, want ErrManifestRollback", err)
	}
}

func TestManifestStateConcurrentWritersNeverRegressGeneration(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	manifest := func(generation uint64) SigningManifest {
		m := SigningManifest{
			Version:    SigningManifestVersion,
			Generation: generation,
			IssuedAt:   now.Unix(),
			NotAfter:   now.Add(5 * time.Minute).Unix(),
			Kids: []SigningManifestKid{{
				KID:       "signing-1",
				PublicKey: base64.RawURLEncoding.EncodeToString(kidPub),
			}},
		}
		m.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, SigningManifestMessage(m)))
		return m
	}

	const highest = 512
	const rounds = 8
	manifests := make([]SigningManifest, highest+1)
	for generation := uint64(1); generation <= highest; generation++ {
		manifests[generation] = manifest(generation)
	}

	runRound := func() error {
		path := filepath.Join(t.TempDir(), "manifest-state.json")
		if _, err := NewManifestState(path).Accept(rootPub, manifests[1], now); err != nil {
			return err
		}

		start := make(chan struct{})
		errs := make(chan error, highest)
		var wg sync.WaitGroup
		for generation := uint64(2); generation <= highest; generation++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := NewManifestState(path).Accept(rootPub, manifests[generation], now)
				if err != nil && !errors.Is(err, ErrManifestRollback) {
					errs <- err
				}
			}()
		}

		readGeneration := func() (uint64, error) {
			raw, err := os.ReadFile(path)
			if err != nil {
				return 0, err
			}
			var state manifestStateFile
			if err := json.Unmarshal(raw, &state); err != nil {
				return 0, err
			}
			return state.Generation, nil
		}

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		close(start)

		var observed uint64 = 1
		var regressedFrom, regressedTo uint64
	observe:
		for {
			select {
			case <-done:
				break observe
			default:
				generation, err := readGeneration()
				if err != nil {
					wg.Wait()
					return err
				}
				if generation < observed {
					regressedFrom, regressedTo = observed, generation
					break observe
				}
				if generation > observed {
					observed = generation
				}
				if generation > highest {
					wg.Wait()
					return fmt.Errorf("generation %d exceeds tested maximum %d", generation, highest)
				}
			}
		}

		wg.Wait()
		close(errs)
		for err := range errs {
			return err
		}
		if regressedTo != 0 {
			return fmt.Errorf("observed generation regressed from %d to %d", regressedFrom, regressedTo)
		}
		final, err := readGeneration()
		if err != nil {
			return err
		}
		if final != highest {
			return fmt.Errorf("final generation = %d, want %d", final, highest)
		}
		return nil
	}

	for round := 1; round <= rounds; round++ {
		if err := runRound(); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

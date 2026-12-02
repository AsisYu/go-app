package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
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

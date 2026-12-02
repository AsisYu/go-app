package keystore

import (
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestEncryptionGenerateAndActive(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()

	e, err := ks.Generate("kid-a", 1, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if e.KID != "kid-a" || e.Epoch != 1 || e.State != EncryptionActive {
		t.Fatalf("unexpected entry: %+v", e)
	}

	active, err := ks.Active("kid-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Epoch != 1 {
		t.Fatalf("active epoch = %d, want 1", active.Epoch)
	}
}

func TestEncryptionGenerateRejectsDuplicate(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("kid-a", 1, now, 0); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate epoch must be rejected, got %v", err)
	}
}

func TestEncryptionGenerateRejectsEmptyKID(t *testing.T) {
	ks := NewEncryptionStore()
	if _, err := ks.Generate("", 1, time.Now(), 0); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid must be rejected, got %v", err)
	}
}

func TestEncryptionActiveRejectsExpired(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active("kid-a", now.Add(2*time.Hour)); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("expired key must not be active, got %v", err)
	}
}

func TestEncryptionOpenIgnoresExpiryForHistoricalData(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	// Old data is still decryptable even after the key's TTL has passed.
	if _, err := ks.Open("kid-a", 1, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("historical decrypt should ignore NotAfter, got %v", err)
	}
}

func TestEncryptionRotateDemotesOldEpoch(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}

	next, err := ks.Rotate("kid-a", now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if next.Epoch != 2 || next.State != EncryptionActive {
		t.Fatalf("rotated entry should be active epoch 2, got %+v", next)
	}

	old, err := ks.Open("kid-a", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if old.State != EncryptionDecryptOnly {
		t.Fatalf("old epoch should be decrypt-only, got %v", old.State)
	}

	active, err := ks.Active("kid-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Epoch != 2 {
		t.Fatalf("active epoch = %d, want 2", active.Epoch)
	}
}

func TestEncryptionDecryptOnlyCannotBeActive(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetState("kid-a", 1, EncryptionDecryptOnly); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active("kid-a", now); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("decrypt-only must not be active, got %v", err)
	}
	if _, err := ks.Open("kid-a", 1, now); err != nil {
		t.Fatalf("decrypt-only must still open, got %v", err)
	}
}

func TestEncryptionRevokeBlocksOpenAndState(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("kid-a", 2, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Open("kid-a", 1, now); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked epoch must be rejected, got %v", err)
	}
	st, err := ks.State("kid-a", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if st != EncryptionRevoked {
		t.Fatalf("state = %v, want revoked", st)
	}
	// Other epochs stay usable.
	if _, err := ks.Open("kid-a", 2, now); err != nil {
		t.Fatalf("other epoch should still open, got %v", err)
	}
}

func TestEncryptionRevokeKIDBlocksAllEpochs(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	ks.Generate("kid-a", 1, now, 0)
	ks.Generate("kid-a", 2, now, 0)
	ks.Generate("kid-b", 1, now, 0)

	if err := ks.RevokeKID("kid-a"); err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []uint64{1, 2} {
		if _, err := ks.Open("kid-a", epoch, now); !errors.Is(err, ErrRevoked) {
			t.Fatalf("epoch %d should be revoked, got %v", epoch, err)
		}
	}
	if _, err := ks.Open("kid-b", 1, now); err != nil {
		t.Fatalf("kid-b should be unaffected, got %v", err)
	}
}

func TestEncryptionStateUnknown(t *testing.T) {
	ks := NewEncryptionStore()
	if _, err := ks.State("missing", 1, time.Now()); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("unknown kid must be rejected, got %v", err)
	}
}

func TestEncryptionImportAndList(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	if err := ks.Import(EncryptionEntry{KID: "kid-a", Epoch: 1, Key: key, State: EncryptionActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := ks.Import(EncryptionEntry{KID: "kid-a", Epoch: 1, Key: key, State: EncryptionActive}); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate import must be rejected, got %v", err)
	}
	if err := ks.Import(EncryptionEntry{KID: "bad", Epoch: 1, Key: [32]byte{}, State: EncryptionState(99)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid state must be rejected, got %v", err)
	}

	list := ks.List()
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	if list[0].KID != "kid-a" || list[0].Epoch != 1 {
		t.Fatalf("unexpected info: %+v", list[0])
	}
}

func TestEncryptionOpenReturnsDefensiveCopy(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	e1, _ := ks.Open("kid-a", 1, now)
	e1.Key[0] ^= 0xff
	e2, _ := ks.Open("kid-a", 1, now)
	if e1.Key[0] == e2.Key[0] {
		t.Fatal("Open must return a defensive copy")
	}
}

func TestEncryptionRotateConcurrent(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}

	const rotations = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := ks.Rotate("kid-a", now, 0); err != nil {
				t.Errorf("rotate failed: %v", err)
				return
			}
		}()
	}

	readers := 8
	var rwg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < readers; i++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = ks.Active("kid-a", now)
				_, _ = ks.Open("kid-a", 1, now)
				_, _ = ks.State("kid-a", 1, now)
				_ = ks.List()
			}
		}()
	}

	close(start)
	wg.Wait()
	close(stop)
	rwg.Wait()

	active, err := ks.Active("kid-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Epoch != rotations+1 {
		t.Fatalf("active epoch = %d, want %d", active.Epoch, rotations+1)
	}
	old, err := ks.Open("kid-a", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if old.State != EncryptionDecryptOnly {
		t.Fatalf("old epoch state = %v, want decrypt-only", old.State)
	}
}

func TestSigningGenerateAndActive(t *testing.T) {
	ks := NewSigningStore()
	e, err := ks.Generate("signing-1")
	if err != nil {
		t.Fatal(err)
	}
	if e.KID != "signing-1" || e.State != SigningActive {
		t.Fatalf("unexpected entry: %+v", e)
	}
	if len(e.Key) != ed25519.PrivateKeySize {
		t.Fatalf("key length = %d", len(e.Key))
	}
	active, err := ks.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.KID != "signing-1" {
		t.Fatalf("active kid = %s", active.KID)
	}
}

func TestSigningGenerateRejectsDuplicateAndEmptyKID(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-1"); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate kid must be rejected, got %v", err)
	}
	if _, err := ks.Generate(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid must be rejected, got %v", err)
	}
}

func TestSigningImportAndGet(t *testing.T) {
	ks := NewSigningStore()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	if err := ks.Import("imported", priv); err != nil {
		t.Fatal(err)
	}
	if err := ks.Import("imported", priv); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate import must be rejected, got %v", err)
	}
	if err := ks.Import("bad", []byte{1, 2, 3}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key must be rejected, got %v", err)
	}
	e, err := ks.Get("imported")
	if err != nil {
		t.Fatal(err)
	}
	if e.KID != "imported" {
		t.Fatalf("kid = %s", e.KID)
	}
}

func TestSigningRevoke(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active(); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("revoked preferred must not be active, got %v", err)
	}
	if _, err := ks.Get("signing-1"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked kid must be rejected, got %v", err)
	}
	if _, err := ks.Get("missing"); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("unknown kid must be rejected, got %v", err)
	}
}

func TestSigningRotateRevokesOld(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	next, err := ks.Rotate("signing-2")
	if err != nil {
		t.Fatal(err)
	}
	if next.KID != "signing-2" || next.State != SigningActive {
		t.Fatalf("unexpected next: %+v", next)
	}
	active, _ := ks.Active()
	if active.KID != "signing-2" {
		t.Fatalf("active kid = %s", active.KID)
	}
	if _, err := ks.Get("signing-1"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("old signing kid should be revoked, got %v", err)
	}
}

func TestSigningSetStateInvalid(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetState("signing-1", SigningState(99)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid state must be rejected, got %v", err)
	}
}

func TestSigningListHidesKeyMaterial(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	list := ks.List()
	if len(list) != 1 {
		t.Fatalf("list len = %d", len(list))
	}
	if list[0].KID != "signing-1" {
		t.Fatalf("kid = %s", list[0].KID)
	}
}

func TestAuditLogRecordsAndSnapshots(t *testing.T) {
	audit := NewAuditLog()
	ks := NewEncryptionStore(WithAuditLog(audit))
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Rotate("kid-a", now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 2); err != nil {
		t.Fatal(err)
	}

	events := audit.Snapshot()
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}
	if events[0].Kind != AuditGenerate || events[1].Kind != AuditRotate || events[2].Kind != AuditRevoke {
		t.Fatalf("unexpected event kinds: %+v", events)
	}

	// Snapshot must be a copy, not the live slice.
	events[0].KID = "mutated"
	if audit.Snapshot()[0].KID == "mutated" {
		t.Fatal("Snapshot must return a defensive copy")
	}
}

func TestStateStringUnknown(t *testing.T) {
	if got := EncryptionState(99).String(); got != "unknown" {
		t.Fatalf("EncryptionState.String() = %q", got)
	}
	if got := SigningState(99).String(); got != "unknown" {
		t.Fatalf("SigningState.String() = %q", got)
	}
}

func TestEncryptionActiveRejectsNoPreferredOrNotYetValid(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Active("kid-a", now); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("no preferred must be rejected, got %v", err)
	}
	if _, err := ks.Generate("kid-a", 1, now.Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active("kid-a", now); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("not-yet-valid must be rejected, got %v", err)
	}
}

func TestEncryptionRotateFromEmptyCreatesFirstEpoch(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	next, err := ks.Rotate("kid-a", now, 0)
	if err != nil {
		t.Fatalf("rotate without active must generate the first epoch, got %v", err)
	}
	if next.Epoch != 1 || next.State != EncryptionActive {
		t.Fatalf("unexpected first epoch: %+v", next)
	}
	active, err := ks.Active("kid-a", now)
	if err != nil || active.Epoch != 1 {
		t.Fatalf("active = %+v, %v", active, err)
	}
}

func TestEncryptionRotateSkipsExistingDecryptOnlyEpoch(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	// Preferred stays at epoch 1 because epoch 2 is decrypt-only.
	if err := ks.Import(EncryptionEntry{KID: "kid-a", Epoch: 2, Key: key, State: EncryptionDecryptOnly}); err != nil {
		t.Fatal(err)
	}
	next, err := ks.Rotate("kid-a", now, 0)
	if err != nil {
		t.Fatalf("rotate must skip the occupied epoch, got %v", err)
	}
	if next.Epoch != 3 {
		t.Fatalf("rotated epoch = %d, want 3", next.Epoch)
	}
	old, err := ks.Open("kid-a", 1, now)
	if err != nil || old.State != EncryptionDecryptOnly {
		t.Fatalf("epoch 1 should be decrypt-only, got %+v, %v", old, err)
	}
	if _, err := ks.Open("kid-a", 2, now); err != nil {
		t.Fatalf("imported decrypt-only epoch must still open, got %v", err)
	}
}

func TestEncryptionListSortsByKIDAndEpoch(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	ks.Generate("kid-b", 2, now, 0)
	ks.Generate("kid-a", 1, now, 0)
	ks.Generate("kid-b", 1, now, 0)

	list := ks.List()
	if len(list) != 3 {
		t.Fatalf("list len = %d", len(list))
	}
	if list[0].KID != "kid-a" || list[1].KID != "kid-b" || list[1].Epoch != 1 || list[2].Epoch != 2 {
		t.Fatalf("list not sorted: %+v", list)
	}
}

func TestSigningStateAndRotateSeams(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Active(); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("empty store active must fail, got %v", err)
	}
	if next, err := ks.Rotate("next"); err != nil || next.KID != "next" || next.State != SigningActive {
		t.Fatalf("rotate without active must generate a fresh kid, got %+v, %v", next, err)
	}
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	st, err := ks.State("signing-1")
	if err != nil || st != SigningActive {
		t.Fatalf("state = %v, %v", st, err)
	}
	if _, err := ks.Rotate("next"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("same kid rotate must fail, got %v", err)
	}
	if _, err := ks.Generate("signing-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Rotate("signing-2"); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("rotate into existing kid must fail, got %v", err)
	}
	if _, err := ks.State("missing"); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("unknown signing kid must fail, got %v", err)
	}
	if err := ks.SetState("signing-1", SigningRevoked); err != nil {
		t.Fatal(err)
	}
	if st, _ := ks.State("signing-1"); st != SigningRevoked {
		t.Fatalf("revoked state = %v", st)
	}
}

func TestEncryptionOpenRejectsNotYetValid(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now.Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Open("kid-a", 1, now); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("future epoch must not decrypt, got %v", err)
	}
	if _, err := ks.State("kid-a", 1, now); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("future epoch state must be rejected, got %v", err)
	}
	// At its NotBefore the epoch becomes usable.
	if _, err := ks.Open("kid-a", 1, now.Add(time.Hour)); err != nil {
		t.Fatalf("valid epoch should decrypt, got %v", err)
	}
}

func TestEncryptionStateReflectsExpiry(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	// An expired active epoch is downgraded to decrypt-only: it may still open
	// historical data but no longer seals.
	st, err := ks.State("kid-a", 1, now.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if st != EncryptionDecryptOnly {
		t.Fatalf("expired active state = %v, want decrypt-only", st)
	}
	if _, err := ks.Active("kid-a", now.Add(2*time.Hour)); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("expired epoch must not seal, got %v", err)
	}
	if _, err := ks.Open("kid-a", 1, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("historical decrypt must still work, got %v", err)
	}
}

func TestEncryptionImportRejectsZeroKeyAndEpoch(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if err := ks.Import(EncryptionEntry{KID: "kid-a", Epoch: 0, Key: [32]byte{1}, State: EncryptionActive, CreatedAt: now}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("epoch 0 must be rejected, got %v", err)
	}
	if err := ks.Import(EncryptionEntry{KID: "kid-a", Epoch: 1, Key: [32]byte{}, State: EncryptionActive, CreatedAt: now}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("all-zero key must be rejected, got %v", err)
	}
}

func TestSigningListIncludesRevokedAt(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	list := ks.List()
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	if list[0].RevokedAt == "" {
		t.Fatal("List must include RevokedAt for a revoked kid")
	}
}

func TestSigningRevokePreferredThenRotate(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active(); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("revoked preferred must not be active, got %v", err)
	}
	next, err := ks.Rotate("signing-2")
	if err != nil {
		t.Fatalf("rotate after revoke failed: %v", err)
	}
	if next.KID != "signing-2" || next.State != SigningActive {
		t.Fatalf("unexpected next: %+v", next)
	}
	active, err := ks.Active()
	if err != nil || active.KID != "signing-2" {
		t.Fatalf("active = %+v, %v", active, err)
	}
}

func TestSigningRevokePreferredPromotesNextActive(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-b"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-a"); err != nil {
		t.Fatal(err)
	}
	active, err := ks.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.KID != "signing-b" {
		t.Fatalf("active kid = %s, want signing-b", active.KID)
	}
}

func TestSigningSetPreferredRecovery(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-b"); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetPreferred("signing-b"); err != nil {
		t.Fatal(err)
	}
	active, _ := ks.Active()
	if active.KID != "signing-b" {
		t.Fatalf("active kid = %s, want signing-b", active.KID)
	}
	if err := ks.SetPreferred("missing"); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("missing kid must fail, got %v", err)
	}
	if err := ks.Revoke("signing-b"); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetPreferred("signing-b"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked kid must not become preferred, got %v", err)
	}
}

func TestSigningRotateRespectsSetPreferred(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-b"); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetPreferred("signing-b"); err != nil {
		t.Fatal(err)
	}
	next, err := ks.Rotate("signing-c")
	if err != nil {
		t.Fatal(err)
	}
	if next.KID != "signing-c" {
		t.Fatalf("next kid = %s, want signing-c", next.KID)
	}
	// The operator's preferred kid is the one retired; the other active kid is
	// left untouched.
	if _, err := ks.Get("signing-b"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("signing-b must be revoked, got %v", err)
	}
	if _, err := ks.Get("signing-a"); err != nil {
		t.Fatalf("signing-a must remain active, got %v", err)
	}
	active, _ := ks.Active()
	if active.KID != "signing-c" {
		t.Fatalf("active kid = %s, want signing-c", active.KID)
	}
}

func TestEncryptionRevokeActiveThenRotate(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Active("kid-a", now); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("revoked active must not seal, got %v", err)
	}
	next, err := ks.Rotate("kid-a", now, 0)
	if err != nil {
		t.Fatalf("rotate after revoke failed: %v", err)
	}
	if next.Epoch != 2 || next.State != EncryptionActive {
		t.Fatalf("unexpected next: %+v", next)
	}
	active, err := ks.Active("kid-a", now)
	if err != nil || active.Epoch != 2 {
		t.Fatalf("active = %+v, %v", active, err)
	}
}

func TestSigningConcurrentRevokeRotate(t *testing.T) {
	const iters = 200
	for i := 0; i < iters; i++ {
		ks := NewSigningStore()
		if _, err := ks.Generate("signing-1"); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var revokeErr, rotateErr error
		var next *SigningEntry
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			revokeErr = ks.Revoke("signing-1")
		}()
		go func() {
			defer wg.Done()
			<-start
			next, rotateErr = ks.Rotate("signing-2")
		}()
		close(start)
		wg.Wait()

		if revokeErr != nil {
			t.Fatalf("revoke failed: %v", revokeErr)
		}
		if rotateErr != nil {
			t.Fatalf("rotate failed: %v", rotateErr)
		}
		if next == nil || next.KID != "signing-2" || next.State != SigningActive {
			t.Fatalf("next = %+v", next)
		}
		if _, err := ks.Get("signing-1"); !errors.Is(err, ErrRevoked) {
			t.Fatalf("signing-1 must be revoked, got %v", err)
		}
		active, err := ks.Active()
		if err != nil || active.KID != "signing-2" {
			t.Fatalf("active = %+v, %v", active, err)
		}
	}
}

func TestEncryptionConcurrentRevokeRotate(t *testing.T) {
	const iters = 200
	for i := 0; i < iters; i++ {
		ks := NewEncryptionStore()
		now := time.Now()
		if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var revokeErr, rotateErr error
		var next *EncryptionEntry
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			revokeErr = ks.Revoke("kid-a", 1)
		}()
		go func() {
			defer wg.Done()
			<-start
			next, rotateErr = ks.Rotate("kid-a", now, 0)
		}()
		close(start)
		wg.Wait()

		if revokeErr != nil {
			t.Fatalf("revoke failed: %v", revokeErr)
		}
		if rotateErr != nil {
			t.Fatalf("rotate failed: %v", rotateErr)
		}
		if next == nil || next.Epoch != 2 || next.State != EncryptionActive {
			t.Fatalf("next = %+v", next)
		}
		if _, err := ks.Open("kid-a", 1, now); !errors.Is(err, ErrRevoked) {
			t.Fatalf("epoch 1 must be revoked, got %v", err)
		}
		active, err := ks.Active("kid-a", now)
		if err != nil || active.Epoch != 2 {
			t.Fatalf("active = %+v, %v", active, err)
		}
	}
}

func TestEncryptionValidateAndErrorPaths(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()

	if _, err := ks.Open("", 1, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid open must fail, got %v", err)
	}
	if _, err := ks.Active("", now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid active must fail, got %v", err)
	}
	if _, err := ks.Rotate("", now, 0); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid rotate must fail, got %v", err)
	}
	if _, err := ks.State("", 1, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid state must fail, got %v", err)
	}
	if err := ks.SetState("", 1, EncryptionActive); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid set-state must fail, got %v", err)
	}
	if err := ks.SetState("kid-a", 1, EncryptionState(99)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid state must fail, got %v", err)
	}
	if err := ks.RevokeKID(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid revoke-kid must fail, got %v", err)
	}
	if err := ks.RevokeKID("missing"); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("missing kid revoke-kid must fail, got %v", err)
	}
	if _, err := ks.Generate("", 1, now, 0); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid generate must fail, got %v", err)
	}
}

func TestEncryptionListIncludesRevokedAt(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	list := ks.List()
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	if list[0].RevokedAt == "" {
		t.Fatal("List must include RevokedAt for a revoked epoch")
	}
}

func TestSigningValidateAndErrorPaths(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Get(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid get must fail, got %v", err)
	}
	if _, err := ks.State(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid state must fail, got %v", err)
	}
	if err := ks.SetState("", SigningActive); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid set-state must fail, got %v", err)
	}
	if err := ks.SetState("missing", SigningActive); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("missing kid set-state must fail, got %v", err)
	}
	if err := ks.SetPreferred(""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid set-preferred must fail, got %v", err)
	}
	if err := ks.SetPreferred("missing"); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("missing kid set-preferred must fail, got %v", err)
	}
	if err := ks.Import("", make([]byte, ed25519.PrivateKeySize)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid import must fail, got %v", err)
	}
}

func TestAuditLogNilReceiver(t *testing.T) {
	var l *AuditLog
	l.Record(AuditEvent{Kind: AuditGenerate, KID: "kid-a"})
	if got := l.Snapshot(); got != nil {
		t.Fatalf("nil Snapshot = %v, want nil", got)
	}
}

func TestSigningRevokeIsTerminal(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	// A revoked kid must never be revived through SetState.
	if err := ks.SetState("signing-1", SigningActive); !errors.Is(err, ErrRevokedTerminal) {
		t.Fatalf("revoked kid must not return to active via SetState, got %v", err)
	}
	if _, err := ks.Active(); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("revoked kid must remain revoked, Active = %v", err)
	}
}

func TestSigningUnrevokeDisabledByDefault(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Unrevoke("signing-1"); !errors.Is(err, ErrUnrevokeDisabled) {
		t.Fatalf("Unrevoke must be disabled by default, got %v", err)
	}
	if st, _ := ks.State("signing-1"); st != SigningRevoked {
		t.Fatalf("state = %v, want revoked after disabled Unrevoke", st)
	}
}

func TestSigningUnrevokeEnabledAndAudited(t *testing.T) {
	audit := NewAuditLog()
	ks := NewSigningStore(WithAuditLog(audit), WithUnrevoke())
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Unrevoke("signing-1"); err != nil {
		t.Fatal(err)
	}
	active, err := ks.Active()
	if err != nil || active.KID != "signing-1" {
		t.Fatalf("active = %+v, %v; want signing-1", active, err)
	}

	events := audit.Snapshot()
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 (generate/revoke/unrevoke)", len(events))
	}
	if events[2].Kind != AuditUnrevoke {
		t.Fatalf("third event kind = %v, want unrevoke", events[2].Kind)
	}
}

func TestEncryptionRevokeIsTerminal(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	// A revoked epoch must never be revived through SetState.
	if err := ks.SetState("kid-a", 1, EncryptionActive); !errors.Is(err, ErrRevokedTerminal) {
		t.Fatalf("revoked epoch must not return to active via SetState, got %v", err)
	}
	if err := ks.SetState("kid-a", 1, EncryptionDecryptOnly); !errors.Is(err, ErrRevokedTerminal) {
		t.Fatalf("revoked epoch must not return to decrypt-only via SetState, got %v", err)
	}
	if _, err := ks.Open("kid-a", 1, now); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked epoch must stay revoked, Open = %v", err)
	}
}

func TestEncryptionUnrevokeDisabledByDefault(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if err := ks.Unrevoke("kid-a", 1); !errors.Is(err, ErrUnrevokeDisabled) {
		t.Fatalf("Unrevoke must be disabled by default, got %v", err)
	}
	if _, err := ks.Open("kid-a", 1, now); !errors.Is(err, ErrRevoked) {
		t.Fatalf("epoch must stay revoked after disabled Unrevoke, got %v", err)
	}
}

func TestEncryptionUnrevokeRestoresPreviousState(t *testing.T) {
	ks := NewEncryptionStore(WithUnrevoke())
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Rotate("kid-a", now, 0); err != nil {
		t.Fatal(err)
	}
	// epoch 1 is now decrypt-only; revoke it, then unrevoke it back to
	// decrypt-only (never promote a former decrypt-only epoch to sealing).
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if err := ks.Unrevoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	st, err := ks.State("kid-a", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if st != EncryptionDecryptOnly {
		t.Fatalf("unrevoked epoch state = %v, want decrypt-only (its pre-revocation state)", st)
	}
	// The active sealing epoch must still be epoch 2, not the unrevoked 1.
	active, err := ks.Active("kid-a", now)
	if err != nil || active.Epoch != 2 {
		t.Fatalf("active = %+v, %v; want epoch 2", active, err)
	}
}

func TestEncryptionUnrevokeActiveKey(t *testing.T) {
	ks := NewEncryptionStore(WithUnrevoke())
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if err := ks.Unrevoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	st, err := ks.State("kid-a", 1, now)
	if err != nil || st != EncryptionActive {
		t.Fatalf("state = %v, %v; want active", st, err)
	}
}

func TestSigningSetStatePreservesSetPreferred(t *testing.T) {
	ks := NewSigningStore()
	if _, err := ks.Generate("signing-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("signing-c"); err != nil {
		t.Fatal(err)
	}
	// The operator explicitly prefers c even though it is not the smallest.
	if err := ks.SetPreferred("signing-c"); err != nil {
		t.Fatal(err)
	}
	// Revoking an unrelated kid must not reset the operator's choice.
	if err := ks.Revoke("signing-a"); err != nil {
		t.Fatal(err)
	}
	active, err := ks.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.KID != "signing-c" {
		t.Fatalf("active = %s, want signing-c (SetPreferred must be preserved)", active.KID)
	}
}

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
	st, err := ks.State("kid-a", 1)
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
	if _, err := ks.State("missing", 1); !errors.Is(err, ErrNoSuchKey) {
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
				_, _ = ks.State("kid-a", 1)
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

func TestEncryptionRotateRejectsWhenNoActive(t *testing.T) {
	ks := NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Rotate("kid-a", now, 0); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("rotate without active must fail, got %v", err)
	}
}

func TestEncryptionRotateRejectsExistingNextEpoch(t *testing.T) {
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
	if _, err := ks.Rotate("kid-a", now, 0); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("rotate into existing epoch must fail, got %v", err)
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
	if _, err := ks.Rotate("next"); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("rotate without active must fail, got %v", err)
	}
	if _, err := ks.Generate("signing-1"); err != nil {
		t.Fatal(err)
	}
	st, err := ks.State("signing-1")
	if err != nil || st != SigningActive {
		t.Fatalf("state = %v, %v", st, err)
	}
	if _, err := ks.Rotate("signing-1"); !errors.Is(err, ErrInvalidKey) {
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

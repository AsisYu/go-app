package keystore

import (
	"testing"
	"time"
)

func TestGenerateAndActive(t *testing.T) {
	ks := New()
	now := time.Now()

	e, err := ks.Generate(1, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Key) != 32 {
		t.Fatalf("key length %d", len(e.Key))
	}

	active, err := ks.Active(now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Version != 1 {
		t.Fatalf("active version %d", active.Version)
	}
}

func TestDuplicateVersionRejected(t *testing.T) {
	ks := New()
	now := time.Now()
	if _, err := ks.Generate(1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate(1, now, 0); err == nil {
		t.Fatal("duplicate version must be rejected")
	}
}

func TestRotate(t *testing.T) {
	ks := New()
	now := time.Now()
	if _, err := ks.Generate(1, now, 0); err != nil {
		t.Fatal(err)
	}

	e, err := ks.Rotate(now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if e.Version != 2 {
		t.Fatalf("rotated version should be 2, got %d", e.Version)
	}

	// 旧版本降级为仅解密
	old, err := ks.Get(1, now)
	if err != nil {
		t.Fatal(err)
	}
	if old.State != StateDecrypt {
		t.Fatalf("old key should be decrypt-only, got %v", old.State)
	}

	// 活动版本是新版本
	active, _ := ks.Active(now)
	if active.Version != 2 {
		t.Fatalf("active should be 2, got %d", active.Version)
	}
}

func TestRevokeBlocksDecrypt(t *testing.T) {
	ks := New()
	now := time.Now()
	ks.Generate(1, now, 0)
	ks.Generate(2, now, 0)

	if err := ks.Revoke(1); err != nil {
		t.Fatal(err)
	}
	// 吊销后连解密也不允许
	if _, err := ks.Get(1, now); err != ErrRevoked {
		t.Fatalf("revoked key must be rejected, got %v", err)
	}
	// 但新版本仍可用
	if _, err := ks.Get(2, now); err != nil {
		t.Fatalf("other version should still work: %v", err)
	}
}

func TestDecryptOnlyCannotSign(t *testing.T) {
	ks := New()
	now := time.Now()
	ks.Generate(1, now, 0)
	ks.Rotate(now, 0) // v1 -> decrypt-only, v2 active

	// 即使把 v1 设成活动，也必须是 active 才能签发
	ks.SetState(1, StateDecrypt)
	active, err := ks.Active(now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Version == 1 {
		t.Fatal("decrypt-only key must not be used for signing")
	}
}

func TestExpiry(t *testing.T) {
	ks := New()
	now := time.Now()
	ks.Generate(1, now, 1*time.Hour)

	if _, err := ks.Active(now.Add(2 * time.Hour)); err != ErrNoActiveKey {
		t.Fatalf("expired key should not be active, got %v", err)
	}
}

func TestListHidesKeyMaterial(t *testing.T) {
	ks := New()
	now := time.Now()
	e, _ := ks.Generate(1, now, 0)

	list := ks.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(list))
	}
	// Info 结构不含 Key 字段，编译期即保证不泄漏
	if list[0].Version != e.Version {
		t.Fatal("version mismatch")
	}
}

func TestImportRejectsBadLength(t *testing.T) {
	ks := New()
	if err := ks.Import(Entry{Version: 1, Key: make([]byte, 16)}); err == nil {
		t.Fatal("short key must be rejected")
	}
	if err := ks.Import(Entry{Version: 1, Key: make([]byte, 32),
		State: StateActive, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("valid import failed: %v", err)
	}
}

func TestGetReturnsCopy(t *testing.T) {
	ks := New()
	now := time.Now()
	ks.Generate(1, now, 0)

	e1, _ := ks.Get(1, now)
	e1.Key[0] ^= 0xFF // 修改返回值
	e2, _ := ks.Get(1, now)
	if e1.Key[0] == e2.Key[0] {
		t.Fatal("Get must return a defensive copy")
	}
}
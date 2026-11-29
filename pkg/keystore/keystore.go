// Package keystore 管理服务端密钥代：签发、轮换、吊销。
//
// 原产品的坑：key_version 只是个整数，没有吊销机制，旧密钥永久有效。
// 这里把「版本」升级成完整的生命周期管理。
package keystore

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

var (
	ErrNoSuchKey   = errors.New("keystore: key not found")
	ErrRevoked     = errors.New("keystore: key revoked")
	ErrNoActiveKey = errors.New("keystore: no active key")
)

// State 是密钥的可用状态。
type State int

const (
	StateActive  State = iota // 可用于新签发
	StateDecrypt              // 仅用于解密旧数据，不再签发
	StateRevoked              // 完全禁用
)

func (s State) String() string {
	switch s {
	case StateActive:
		return "active"
	case StateDecrypt:
		return "decrypt-only"
	case StateRevoked:
		return "revoked"
	}
	return "unknown"
}

// Entry 是一条密钥记录。
type Entry struct {
	Version    int
	Key        []byte // 32 字节对称密钥，用于信封
	State      State
	NotBefore  time.Time
	NotAfter   time.Time // 零值表示无到期
	CreatedAt  time.Time
	RevokedAt  time.Time
	Note       string
}

// Valid 判断在给定时刻是否可用于指定用途。
func (e *Entry) Valid(now time.Time, forSign bool) bool {
	if e.State == StateRevoked {
		return false
	}
	if forSign && e.State != StateActive {
		return false
	}
	if !e.NotBefore.IsZero() && now.Before(e.NotBefore) {
		return false
	}
	if !e.NotAfter.IsZero() && now.After(e.NotAfter) {
		return false
	}
	return true
}

// KeyStore 是线程安全的密钥集合。
type KeyStore struct {
	mu        sync.RWMutex
	entries   map[int]*Entry
	preferred int // 当前用于新签发的版本
}

// New 创建空的密钥库。
func New() *KeyStore {
	return &KeyStore{entries: make(map[int]*Entry)}
}

// Generate 生成一条新的 32 字节密钥并登记。
func (ks *KeyStore) Generate(version int, now time.Time, ttl time.Duration) (*Entry, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	e := &Entry{
		Version:   version,
		Key:       key,
		State:     StateActive,
		NotBefore: now,
		CreatedAt: now,
	}
	if ttl > 0 {
		e.NotAfter = now.Add(ttl)
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()
	if _, exists := ks.entries[version]; exists {
		return nil, fmt.Errorf("keystore: version %d already exists", version)
	}
	ks.entries[version] = e
	if version > ks.preferred {
		ks.preferred = version
	}
	return e, nil
}

// Import 从外部字节导入密钥（用于密钥托管/灾备恢复）。
func (ks *KeyStore) Import(e Entry) error {
	if len(e.Key) != 32 {
		return fmt.Errorf("keystore: key must be 32 bytes, got %d", len(e.Key))
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	cp := e
	cp.Key = append([]byte(nil), e.Key...)
	ks.entries[e.Version] = &cp
	if e.Version > ks.preferred {
		ks.preferred = e.Version
	}
	return nil
}

// Active 返回当前用于新签发的密钥。
func (ks *KeyStore) Active(now time.Time) (*Entry, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	e, ok := ks.entries[ks.preferred]
	if !ok || !e.Valid(now, true) {
		return nil, ErrNoActiveKey
	}
	out := *e
	out.Key = append([]byte(nil), e.Key...)
	return &out, nil
}

// Get 按版本取密钥，用于解密历史数据。已吊销的返回 ErrRevoked。
// 允许读 decrypt-only 与 active，拒绝 revoked。
func (ks *KeyStore) Get(version int, now time.Time) (*Entry, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	e, ok := ks.entries[version]
	if !ok {
		return nil, ErrNoSuchKey
	}
	if e.State == StateRevoked {
		return nil, ErrRevoked
	}
	// 解密旧数据不受 NotAfter 限制（旧数据必然早于到期时间）
	out := *e
	out.Key = append([]byte(nil), e.Key...)
	return &out, nil
}

// Rotate 把指定版本降为仅解密，并把最新版本设为活动。
func (ks *KeyStore) Rotate(now time.Time, ttl time.Duration) (*Entry, error) {
	ks.mu.Lock()
	current, ok := ks.entries[ks.preferred]
	ks.mu.Unlock()

	if ok {
		if err := ks.SetState(current.Version, StateDecrypt); err != nil {
			return nil, err
		}
	}
	return ks.Generate(ks.nextVersion(), now, ttl)
}

func (ks *KeyStore) nextVersion() int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	max := 0
	for v := range ks.entries {
		if v > max {
			max = v
		}
	}
	return max + 1
}

// SetState 变更密钥状态。
func (ks *KeyStore) SetState(version int, st State) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	e, ok := ks.entries[version]
	if !ok {
		return ErrNoSuchKey
	}
	e.State = st
	if st == StateRevoked && e.RevokedAt.IsZero() {
		e.RevokedAt = time.Now()
	}
	return nil
}

// Revoke 立即吊销一条密钥。吊销后所有依赖它的数据必须重加密或作废。
func (ks *KeyStore) Revoke(version int) error {
	return ks.SetState(version, StateRevoked)
}

// List 返回所有密钥的元信息（不含密钥内容）。
type Info struct {
	Version   int    `json:"version"`
	State     string `json:"state"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	CreatedAt string `json:"created_at"`
	RevokedAt string `json:"revoked_at,omitempty"`
	Note      string `json:"note,omitempty"`
}

// List 列出全部密钥元信息，可安全地暴露给运维接口。
func (ks *KeyStore) List() []Info {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	out := make([]Info, 0, len(ks.entries))
	for _, e := range ks.entries {
		i := Info{
			Version:   e.Version,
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
		out = append(out, i)
	}
	return out
}
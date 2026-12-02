package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// SigningManifestVersion is the canonical wire format for signed signing-key
	// manifests returned by /signing/keys.
	SigningManifestVersion = 1
	// MaxSigningManifestTTL is the hard validity-window limit enforced by both
	// manifest issuance and verification.
	MaxSigningManifestTTL = 5 * time.Minute
	// DefaultSigningManifestTTL bounds how long a previously unseen manifest can
	// authorize signing keys. A client that has accepted a newer generation
	// rejects older manifests even before this deadline.
	DefaultSigningManifestTTL = MaxSigningManifestTTL
	// MaxSigningManifestKids limits malformed manifest amplification.
	MaxSigningManifestKids = 1024

	signingManifestDomain = "goapp.trust.signing-manifest.v1"
)

var (
	ErrManifestInvalid     = errors.New("trust: invalid signing manifest")
	ErrManifestSignature   = errors.New("trust: signing manifest root signature verification failed")
	ErrManifestExpired     = errors.New("trust: signing manifest expired")
	ErrManifestNotYetValid = errors.New("trust: signing manifest not yet valid")
	ErrManifestRollback    = errors.New("trust: signing manifest generation rollback")
	ErrManifestState       = errors.New("trust: signing manifest state")
)

// SigningManifestKid is one active signing key authorized by a root-signed
// manifest. PublicKey is unpadded base64url.
type SigningManifestKid struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// SigningManifest is the complete root-signed trust state. Generation increases
// whenever the server issues a manifest; clients persist the greatest accepted
// generation and reject rollback.
type SigningManifest struct {
	Version    uint32               `json:"version"`
	Generation uint64               `json:"generation"`
	IssuedAt   int64                `json:"issued_at"`
	NotAfter   int64                `json:"not_after"`
	Kids       []SigningManifestKid `json:"kids"`
	Signature  string               `json:"signature"`
}

// SigningManifestMessage returns the SHA-256 digest covered by the root
// signature. Fields are length-prefixed so concatenation is unambiguous.
func SigningManifestMessage(m SigningManifest) []byte {
	h := sha256.New()
	h.Write([]byte(signingManifestDomain))
	h.Write([]byte{0})
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], m.Version)
	h.Write(buf[:4])
	binary.BigEndian.PutUint64(buf[:8], m.Generation)
	h.Write(buf[:8])
	binary.BigEndian.PutUint64(buf[:8], uint64(m.IssuedAt))
	h.Write(buf[:8])
	binary.BigEndian.PutUint64(buf[:8], uint64(m.NotAfter))
	h.Write(buf[:8])
	binary.BigEndian.PutUint32(buf[:4], uint32(len(m.Kids)))
	h.Write(buf[:4])
	for _, kid := range m.Kids {
		binary.BigEndian.PutUint32(buf[:4], uint32(len(kid.KID)))
		h.Write(buf[:4])
		h.Write([]byte(kid.KID))
		pub, _ := base64.RawURLEncoding.DecodeString(kid.PublicKey)
		binary.BigEndian.PutUint32(buf[:4], uint32(len(pub)))
		h.Write(buf[:4])
		h.Write(pub)
	}
	return h.Sum(nil)
}

// VerifySigningManifest authenticates and validates a complete manifest before
// returning its trusted kid -> public key map.
func VerifySigningManifest(rootPub ed25519.PublicKey, m SigningManifest, now time.Time) (map[string]ed25519.PublicKey, error) {
	if len(rootPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: root must be %d bytes", ErrManifestInvalid, ed25519.PublicKeySize)
	}
	if m.Version != SigningManifestVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrManifestInvalid, m.Version)
	}
	if m.Generation == 0 {
		return nil, fmt.Errorf("%w: generation must be positive", ErrManifestInvalid)
	}
	if m.IssuedAt <= 0 || m.NotAfter <= m.IssuedAt {
		return nil, fmt.Errorf("%w: invalid validity window", ErrManifestInvalid)
	}
	if m.NotAfter-m.IssuedAt > int64(MaxSigningManifestTTL/time.Second) {
		return nil, fmt.Errorf("%w: validity window exceeds %s", ErrManifestInvalid, MaxSigningManifestTTL)
	}
	if len(m.Kids) > MaxSigningManifestKids {
		return nil, fmt.Errorf("%w: too many kids", ErrManifestInvalid)
	}

	sig, err := base64.RawURLEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrManifestSignature)
	}
	if !ed25519.Verify(rootPub, SigningManifestMessage(m), sig) {
		return nil, ErrManifestSignature
	}

	nowUnix := now.Unix()
	if nowUnix < m.IssuedAt {
		return nil, ErrManifestNotYetValid
	}
	if nowUnix > m.NotAfter {
		return nil, ErrManifestExpired
	}

	keys := make(map[string]ed25519.PublicKey, len(m.Kids))
	for _, kid := range m.Kids {
		if err := ValidateKID(kid.KID); err != nil {
			return nil, err
		}
		if _, exists := keys[kid.KID]; exists {
			return nil, fmt.Errorf("%w: duplicate kid %q", ErrManifestInvalid, kid.KID)
		}
		pub, err := base64.RawURLEncoding.DecodeString(kid.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: kid %q has invalid public key", ErrManifestInvalid, kid.KID)
		}
		keys[kid.KID] = ed25519.PublicKey(pub)
	}
	return keys, nil
}

// ManifestState persists the greatest accepted generation. Keeping this outside
// the process is what makes rollback rejection survive a client restart.
type ManifestState struct {
	path string
	mu   sync.Mutex
}

// NewManifestState returns a persistent generation store at path.
func NewManifestState(path string) *ManifestState {
	return &ManifestState{path: path}
}

type manifestStateFile struct {
	Generation uint64 `json:"generation"`
}

// Accept verifies a manifest, enforces generation freshness, persists the new
// generation, and returns the newly trusted key set.
func (s *ManifestState) Accept(rootPub ed25519.PublicKey, m SigningManifest, now time.Time) (map[string]ed25519.PublicKey, error) {
	if s == nil || s.path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrManifestState)
	}
	keys, err := VerifySigningManifest(rootPub, m, now)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: create directory: %v", ErrManifestState, err)
	}
	lock, err := acquireManifestStateLock(s.path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("%w: lock: %v", ErrManifestState, err)
	}
	defer unlockManifestState(lock)

	current, err := s.load()
	if err != nil {
		return nil, err
	}
	if m.Generation <= current {
		return nil, fmt.Errorf("%w: got %d, already accepted %d", ErrManifestRollback, m.Generation, current)
	}
	if err := s.save(m.Generation); err != nil {
		return nil, err
	}
	return keys, nil
}

func (s *ManifestState) load() (uint64, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: read: %v", ErrManifestState, err)
	}
	var state manifestStateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return 0, fmt.Errorf("%w: decode: %v", ErrManifestState, err)
	}
	return state.Generation, nil
}

func (s *ManifestState) save(generation uint64) error {
	current, err := s.load()
	if err != nil {
		return err
	}
	if generation < current {
		return fmt.Errorf("%w: refusing to write generation %d below persisted %d", ErrManifestRollback, generation, current)
	}
	if generation == current {
		return nil
	}

	dir := filepath.Dir(s.path)
	raw, err := json.Marshal(manifestStateFile{Generation: generation})
	if err != nil {
		return fmt.Errorf("%w: encode: %v", ErrManifestState, err)
	}
	tmp, err := os.CreateTemp(dir, ".manifest-state-*")
	if err != nil {
		return fmt.Errorf("%w: create temporary file: %v", ErrManifestState, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("%w: chmod: %v", ErrManifestState, err)
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("%w: write: %v", ErrManifestState, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("%w: sync: %v", ErrManifestState, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close: %v", ErrManifestState, err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("%w: commit: %v", ErrManifestState, err)
	}
	if err := syncManifestStateDir(dir); err != nil {
		return fmt.Errorf("%w: sync parent directory: %v", ErrManifestState, err)
	}
	return nil
}

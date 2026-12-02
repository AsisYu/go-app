// Package trust implements the client-side trust decisions for Envelope v2:
// signing-root pinning / kid allowlists and the encryption-root adapter that
// satisfies envelopev2.KeyResolver.
package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/keystore"
)

var (
	ErrNoRootOrPin    = errors.New("trust: no signing root or kid pin configured")
	ErrNoSigningKeys  = errors.New("trust: no trusted signing keys")
	ErrEmptyAllowlist = errors.New("trust: empty key_kid allowlist")
	ErrKidNotAllowed  = errors.New("trust: key_kid not allowed")
	ErrUnknownKid     = errors.New("trust: unknown key_kid")
	ErrRevoked        = errors.New("trust: key revoked")
	ErrNotYetValid    = errors.New("trust: key not yet valid")
	ErrRootSignature  = errors.New("trust: root signature verification failed")
	ErrInvalidKey     = errors.New("trust: invalid key material")
	ErrKidConflict    = errors.New("trust: conflicting public keys for key_kid")
)

const signingDomain = "goapp.trust.signing-kid.v1"

// SignedKid is an offline-root-signed statement that a signing_kid maps to a
// specific Ed25519 public key.
type SignedKid struct {
	KID           string
	PublicKey     ed25519.PublicKey
	RootSignature []byte
}

// SigningKidMessage returns the canonical, domain-separated message that the
// offline issuer signs and the client verifies for a (kid, public-key)
// binding.  It is exported so the separate server-side signing package shares
// a single definition of the message bytes.
func SigningKidMessage(kid string, pub ed25519.PublicKey) []byte {
	h := sha256.New()
	h.Write([]byte(signingDomain))
	h.Write([]byte{0})
	h.Write([]byte(kid))
	h.Write([]byte{0})
	h.Write(pub)
	return h.Sum(nil)
}

// VerifyKid verifies the offline root signature over (kid, public-key).
func VerifyKid(rootPub ed25519.PublicKey, kid string, pub ed25519.PublicKey, sig []byte) error {
	if len(rootPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if err := ValidateKID(kid); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if !ed25519.Verify(rootPub, SigningKidMessage(kid, pub), sig) {
		return ErrRootSignature
	}
	return nil
}

// SigningTrust holds client-side signing trust.  Either the root public key
// or an explicit kid allowlist (or both) may be pinned; an empty trust set is
// always rejected.
type SigningTrust struct {
	root       ed25519.PublicKey
	hasRoot    bool
	pins       map[string]ed25519.PublicKey
	signedKids map[string]ed25519.PublicKey
	scopes     map[string]envelopev2.SigningScope
}

// NewSigningTrust returns an empty signing trust.
func NewSigningTrust() *SigningTrust {
	return &SigningTrust{
		pins:       make(map[string]ed25519.PublicKey),
		signedKids: make(map[string]ed25519.PublicKey),
		scopes:     make(map[string]envelopev2.SigningScope),
	}
}

// PinRoot pins the offline root public key.  Pinning a root alone does not
// trust any kid; signed kids must be added with AddSignedKid.
func (t *SigningTrust) PinRoot(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	t.root = append(ed25519.PublicKey(nil), pub...)
	t.hasRoot = true
	return nil
}

// PinKid directly pins a signing kid to a public key.  This is the
// kid-allowlist mode and does not require a root.
func (t *SigningTrust) PinKid(kid string, pub ed25519.PublicKey) error {
	if err := ValidateKID(kid); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	t.pins[kid] = append(ed25519.PublicKey(nil), pub...)
	return nil
}

// PinKidWithScope pins a signing kid and its mandatory envelope signing scope.
func (t *SigningTrust) PinKidWithScope(kid string, pub ed25519.PublicKey, scope envelopev2.SigningScope) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if err := t.PinKid(kid, pub); err != nil {
		return err
	}
	t.scopes[kid] = cloneSigningScope(scope)
	return nil
}

// AddSignedKid verifies and installs a root-signed kid.  A root must be
// pinned first.
func (t *SigningTrust) AddSignedKid(sk SignedKid) error {
	if !t.hasRoot {
		return ErrNoRootOrPin
	}
	if err := VerifyKid(t.root, sk.KID, sk.PublicKey, sk.RootSignature); err != nil {
		return err
	}
	t.signedKids[sk.KID] = append(ed25519.PublicKey(nil), sk.PublicKey...)
	return nil
}

// AddSignedKidWithScope verifies, installs, and scopes a root-signed kid.
func (t *SigningTrust) AddSignedKidWithScope(sk SignedKid, scope envelopev2.SigningScope) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if err := t.AddSignedKid(sk); err != nil {
		return err
	}
	t.scopes[sk.KID] = cloneSigningScope(scope)
	return nil
}

// SetScope installs the mandatory envelope signing scope for a trusted kid.
func (t *SigningTrust) SetScope(kid string, scope envelopev2.SigningScope) error {
	if err := ValidateKID(kid); err != nil {
		return err
	}
	if err := scope.Validate(); err != nil {
		return err
	}
	if _, ok := t.pins[kid]; !ok {
		if _, ok := t.signedKids[kid]; !ok {
			return fmt.Errorf("%w: %s", ErrUnknownKid, kid)
		}
	}
	t.scopes[kid] = cloneSigningScope(scope)
	return nil
}

// VerifyKeys returns the trusted signing kid -> public key map for an
// envelopev2.TrustBundle.  It rejects an empty or unconfigured trust set, and
// rejects a kid that is pinned to one public key while also being signed to a
// different public key.
func (t *SigningTrust) VerifyKeys() (map[string]ed25519.PublicKey, error) {
	if !t.hasRoot && len(t.pins) == 0 && len(t.signedKids) == 0 {
		return nil, ErrNoRootOrPin
	}
	out := make(map[string]ed25519.PublicKey, len(t.pins)+len(t.signedKids))
	for kid, pub := range t.pins {
		out[kid] = append(ed25519.PublicKey(nil), pub...)
	}
	for kid, pub := range t.signedKids {
		if existing, ok := out[kid]; ok {
			if !bytes.Equal(existing, pub) {
				return nil, fmt.Errorf("%w: %s", ErrKidConflict, kid)
			}
			continue
		}
		out[kid] = append(ed25519.PublicKey(nil), pub...)
	}
	if len(out) == 0 {
		return nil, ErrNoSigningKeys
	}
	return out, nil
}

// SigningScopes returns a complete kid -> scope map suitable for
// envelopev2.TrustBundle. Every trusted signing kid must have a valid scope.
func (t *SigningTrust) SigningScopes() (map[string]envelopev2.SigningScope, error) {
	keys, err := t.VerifyKeys()
	if err != nil {
		return nil, err
	}
	out := make(map[string]envelopev2.SigningScope, len(keys))
	for kid := range keys {
		scope, ok := t.scopes[kid]
		if !ok {
			return nil, fmt.Errorf("%w: signing_kid %q has no scope", envelopev2.ErrScope, kid)
		}
		if err := scope.Validate(); err != nil {
			return nil, err
		}
		out[kid] = cloneSigningScope(scope)
	}
	return out, nil
}

func cloneSigningScope(scope envelopev2.SigningScope) envelopev2.SigningScope {
	return envelopev2.SigningScope{
		ComponentIDs: append([]string(nil), scope.ComponentIDs...),
		ArtifactIDs:  append([]string(nil), scope.ArtifactIDs...),
		EngineIDs:    append([]string(nil), scope.EngineIDs...),
		PayloadKinds: append([]string(nil), scope.PayloadKinds...),
	}
}

// EncryptionTrust adapts keystore.EncryptionStore to envelopev2.KeyResolver
// and enforces the key_kid allowlist.  The allowlist is mandatory; an empty
// allowlist is rejected at construction time.
type EncryptionTrust struct {
	store     *keystore.EncryptionStore
	allowlist map[string]struct{}
	clock     func() time.Time
}

// NewEncryptionTrust builds an encryption trust adapter.  allowlist must
// contain at least one non-empty key_kid.
func NewEncryptionTrust(store *keystore.EncryptionStore, allowlist []string) (*EncryptionTrust, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil encryption store", ErrInvalidKey)
	}
	if len(allowlist) == 0 {
		return nil, ErrEmptyAllowlist
	}
	m := make(map[string]struct{}, len(allowlist))
	for _, kid := range allowlist {
		if err := ValidateKID(kid); err != nil {
			return nil, err
		}
		m[kid] = struct{}{}
	}
	return &EncryptionTrust{store: store, allowlist: m, clock: time.Now}, nil
}

// WithClock injects the clock used for encryption-store purpose checks.
func (t *EncryptionTrust) WithClock(c func() time.Time) *EncryptionTrust {
	if c == nil {
		c = time.Now
	}
	t.clock = c
	return t
}

// Resolver returns the adapter as an envelopev2.KeyResolver.
func (t *EncryptionTrust) Resolver() envelopev2.KeyResolver { return t }

// State implements envelopev2.KeyResolver.
func (t *EncryptionTrust) State(ctx context.Context, keyKID []byte, keyEpoch uint64) (envelopev2.KeyState, error) {
	if t.clock == nil {
		t.clock = time.Now
	}
	if err := t.checkAllowed(keyKID); err != nil {
		return 0, err
	}
	st, err := t.store.State(string(keyKID), keyEpoch, t.clock())
	if err != nil {
		if errors.Is(err, keystore.ErrNoSuchKey) {
			return 0, ErrUnknownKid
		}
		if errors.Is(err, keystore.ErrNotYetValid) {
			return 0, ErrNotYetValid
		}
		return 0, err
	}
	switch st {
	case keystore.EncryptionActive:
		return envelopev2.KeyActive, nil
	case keystore.EncryptionDecryptOnly:
		return envelopev2.KeyDecryptOnly, nil
	case keystore.EncryptionRevoked:
		return envelopev2.KeyRevoked, nil
	default:
		return 0, fmt.Errorf("%w: unknown keystore state %d", ErrInvalidKey, st)
	}
}

// Resolve implements envelopev2.KeyResolver.
func (t *EncryptionTrust) Resolve(ctx context.Context, keyKID []byte, keyEpoch uint64) ([]byte, error) {
	if t.clock == nil {
		t.clock = time.Now
	}
	if err := t.checkAllowed(keyKID); err != nil {
		return nil, err
	}
	e, err := t.store.Open(string(keyKID), keyEpoch, t.clock())
	if err != nil {
		switch {
		case errors.Is(err, keystore.ErrNoSuchKey):
			return nil, ErrUnknownKid
		case errors.Is(err, keystore.ErrRevoked):
			return nil, ErrRevoked
		case errors.Is(err, keystore.ErrNotYetValid):
			return nil, ErrNotYetValid
		default:
			return nil, err
		}
	}
	return append([]byte(nil), e.Key[:]...), nil
}

func (t *EncryptionTrust) checkAllowed(keyKID []byte) error {
	if len(t.allowlist) == 0 {
		return ErrEmptyAllowlist
	}
	if _, ok := t.allowlist[string(keyKID)]; !ok {
		return ErrKidNotAllowed
	}
	return nil
}

// ValidateKID reports whether kid is a non-empty key identifier.
func ValidateKID(kid string) error {
	if kid == "" {
		return fmt.Errorf("%w: empty kid", ErrInvalidKey)
	}
	return nil
}

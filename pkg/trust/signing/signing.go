// Package signing implements the offline/issuing side of signing-kid
// statements.  It is intentionally separate from pkg/trust so that client
// binaries never link the root signing capability; clients only verify.
package signing

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/AsisYu/go-app/pkg/trust"
)

// SignKid signs the (kid, public-key) binding with the offline root private
// key.  This helper is for the offline/issuing side; production root keys
// should stay in a KMS/HSM.
func SignKid(rootPriv ed25519.PrivateKey, kid string, pub ed25519.PublicKey) ([]byte, error) {
	if len(rootPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ed25519 private key must be %d bytes", trust.ErrInvalidKey, ed25519.PrivateKeySize)
	}
	if err := trust.ValidateKID(kid); err != nil {
		return nil, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ed25519 public key must be %d bytes", trust.ErrInvalidKey, ed25519.PublicKeySize)
	}
	return ed25519.Sign(rootPriv, trust.SigningKidMessage(kid, pub)), nil
}

// SignManifest signs the complete monotonic signing-key manifest with the
// offline root. The returned signature belongs in SigningManifest.Signature.
func SignManifest(rootPriv ed25519.PrivateKey, m trust.SigningManifest) ([]byte, error) {
	if len(rootPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ed25519 private key must be %d bytes", trust.ErrInvalidKey, ed25519.PrivateKeySize)
	}
	if m.Version != trust.SigningManifestVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", trust.ErrManifestInvalid, m.Version)
	}
	if m.Generation == 0 {
		return nil, fmt.Errorf("%w: generation must be positive", trust.ErrManifestInvalid)
	}
	if m.IssuedAt <= 0 || m.NotAfter <= m.IssuedAt {
		return nil, fmt.Errorf("%w: invalid validity window", trust.ErrManifestInvalid)
	}
	if m.NotAfter-m.IssuedAt > int64(trust.MaxSigningManifestTTL/time.Second) {
		return nil, fmt.Errorf("%w: validity window exceeds %s", trust.ErrManifestInvalid, trust.MaxSigningManifestTTL)
	}
	if len(m.Kids) > trust.MaxSigningManifestKids {
		return nil, fmt.Errorf("%w: invalid kid count %d", trust.ErrManifestInvalid, len(m.Kids))
	}
	return ed25519.Sign(rootPriv, trust.SigningManifestMessage(m)), nil
}

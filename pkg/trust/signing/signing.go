// Package signing implements the offline/issuing side of signing-kid
// statements.  It is intentionally separate from pkg/trust so that client
// binaries never link the root signing capability; clients only verify.
package signing

import (
	"crypto/ed25519"
	"fmt"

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

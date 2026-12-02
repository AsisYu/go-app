// Package keystore manages server-side key material.
//
// The package deliberately splits signing keys from encryption epoch keys so
// the two roots can never be shared.  Encryption keys live a full lifecycle
// (active / decrypt-only / revoked); signing keys are either active or
// revoked.
package keystore

import (
	"errors"
	"time"
)

var (
	ErrNoSuchKey        = errors.New("keystore: key not found")
	ErrRevoked          = errors.New("keystore: key revoked")
	ErrNoActiveKey      = errors.New("keystore: no active key")
	ErrKeyExists        = errors.New("keystore: key already exists")
	ErrInvalidKey       = errors.New("keystore: invalid key material")
	ErrNotYetValid      = errors.New("keystore: key not yet valid")
	ErrRevokedTerminal  = errors.New("keystore: revoked keys are terminal; use Unrevoke to recover")
	ErrUnrevokeDisabled = errors.New("keystore: unrevoke is disabled; construct the store with WithUnrevoke")
)

// EncryptionState is the lifecycle state of an encryption epoch key.
type EncryptionState uint8

const (
	EncryptionActive      EncryptionState = iota // active: may seal and open
	EncryptionDecryptOnly                        // decrypt-only: may open, never seal
	EncryptionRevoked                            // revoked: rejected
)

func (s EncryptionState) String() string {
	switch s {
	case EncryptionActive:
		return "active"
	case EncryptionDecryptOnly:
		return "decrypt-only"
	case EncryptionRevoked:
		return "revoked"
	default:
		return "unknown"
	}
}

// EncryptionEntry is one K_epoch record.  Key is a fixed-size array so a
// caller cannot accidentally alias the store's internal key material.
type EncryptionEntry struct {
	KID       string
	Epoch     uint64
	Key       [32]byte
	State     EncryptionState
	NotBefore time.Time
	NotAfter  time.Time // zero means no expiry
	CreatedAt time.Time
	RevokedAt time.Time
	Note      string

	// prevState remembers the lifecycle state a revoked epoch held before it
	// was revoked, so Unrevoke can restore it (never silently promote a
	// decrypt-only epoch back to a sealing key).  It is unexported bookkeeping
	// and never appears in List output.
	prevState EncryptionState
}

// SigningState is the lifecycle state of a signing key.
type SigningState uint8

const (
	SigningActive SigningState = iota
	SigningRevoked
)

func (s SigningState) String() string {
	switch s {
	case SigningActive:
		return "active"
	case SigningRevoked:
		return "revoked"
	default:
		return "unknown"
	}
}

// SigningEntry is one signing key record.
type SigningEntry struct {
	KID       string
	Key       []byte // ed25519.PrivateKey, always copied on the way out
	State     SigningState
	CreatedAt time.Time
	RevokedAt time.Time
	Note      string
}

// Option configures a store.  Both stores share this type for the optional
// audit log.
type Option func(*config)

type config struct {
	audit         *AuditLog
	allowUnrevoke bool
}

// WithAuditLog enables optional audit events for generate/rotate/revoke.
func WithAuditLog(l *AuditLog) Option {
	return func(c *config) {
		c.audit = l
	}
}

// WithUnrevoke enables the one-way-revoke escape hatch on the store.  It is
// off by default: a revoked key cannot be revived through SetState, and
// Unrevoke returns ErrUnrevokeDisabled until the operator explicitly opts in
// with this option.
func WithUnrevoke() Option {
	return func(c *config) {
		c.allowUnrevoke = true
	}
}

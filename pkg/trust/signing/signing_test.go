package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/trust"
)

func TestSignKidRoundTrip(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignKid(rootPriv, "signing-1", kidPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.VerifyKid(rootPub, "signing-1", kidPub, sig); err != nil {
		t.Fatalf("valid signature must verify, got %v", err)
	}
	if err := trust.VerifyKid(rootPub, "signing-2", kidPub, sig); !errors.Is(err, trust.ErrRootSignature) {
		t.Fatalf("wrong kid must fail, got %v", err)
	}
}

func TestSignKidValidation(t *testing.T) {
	_, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := SignKid([]byte{1}, "kid", kidPub); !errors.Is(err, trust.ErrInvalidKey) {
		t.Fatalf("short root private key must fail, got %v", err)
	}
	if _, err := SignKid(rootPriv, "", kidPub); !errors.Is(err, trust.ErrInvalidKey) {
		t.Fatalf("empty kid must fail, got %v", err)
	}
	if _, err := SignKid(rootPriv, "kid", []byte{1}); !errors.Is(err, trust.ErrInvalidKey) {
		t.Fatalf("short public key must fail, got %v", err)
	}
}

func TestSignManifestRoundTrip(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := trust.SigningManifest{
		Version:    trust.SigningManifestVersion,
		Generation: 9,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(trust.DefaultSigningManifestTTL).Unix(),
		Kids: []trust.SigningManifestKid{{
			KID:       "signing-9",
			PublicKey: base64.RawURLEncoding.EncodeToString(kidPub),
		}},
	}
	sig, err := SignManifest(rootPriv, m)
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = base64.RawURLEncoding.EncodeToString(sig)
	if _, err := trust.VerifySigningManifest(rootPub, m, now); err != nil {
		t.Fatalf("signed manifest must verify: %v", err)
	}
}

func TestSignManifestRejectsTTLAboveFiveMinutes(t *testing.T) {
	_, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := trust.SigningManifest{
		Version:    trust.SigningManifestVersion,
		Generation: 10,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(trust.DefaultSigningManifestTTL + time.Second).Unix(),
	}

	if _, err := SignManifest(rootPriv, m); !errors.Is(err, trust.ErrManifestInvalid) {
		t.Fatalf("manifest TTL above five minutes: got %v, want ErrManifestInvalid", err)
	}
}

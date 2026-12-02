package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
)

func TestLeaseTrustIgnoresReplacedPubKey(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signingSeed, err := lease.RandomSeed()
	if err != nil {
		t.Fatal(err)
	}
	signingSigner, err := lease.NewSignerWithKID(signingSeed, "signing-active")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	manifestResponse := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 1,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(trust.DefaultSigningManifestTTL).Unix(),
		Kids: []replayManifestKid{{
			KID:       signingSigner.SigningKID(),
			PublicKey: signingSigner.PublicKeyB64(),
		}},
	})
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "manifest.json"))

	attackerPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubkeyHits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/pubkey", func(w http.ResponseWriter, r *http.Request) {
		pubkeyHits++
		_ = json.NewEncoder(w).Encode(map[string]string{
			"public_key": base64.RawURLEncoding.EncodeToString(attackerPub),
		})
	})
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(manifestResponse)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	verifier, err := fetchLeaseVerifier(context.Background(), ts.URL, rootPub)
	if err != nil {
		t.Fatal(err)
	}
	if pubkeyHits != 0 {
		t.Fatalf("trust bootstrap fetched unauthenticated /pubkey %d times", pubkeyHits)
	}

	now = time.Unix(1_800_000_000, 0)
	serverPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signingSigner.Issue(lease.Grant{
		BuildID:      "build-1",
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "server-a",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: serverPair.Public[:],
		Salt:         []byte("0123456789abcdef"),
		Capabilities: []string{"general"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(signed, lease.Expect{
		BuildID:      "build-1",
		SubjectHash:  lease.SubjectHash("card-1"),
		ServerID:     "server-a",
		DeviceID:     "device-1",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: serverPair.Public[:],
	}, now); err != nil {
		t.Fatalf("pinned-root lease verification failed: %v", err)
	}
}

func TestParsePinnedTrustRoot(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(pub)
	got, err := parsePinnedTrustRoot(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(pub) {
		t.Fatal("parsed trust root differs")
	}
	if _, err := parsePinnedTrustRoot(""); err == nil {
		t.Fatal("empty trust root must be rejected")
	}
	if _, err := parsePinnedTrustRoot("not-base64!"); err == nil {
		t.Fatal("invalid trust root encoding must be rejected")
	}
	if _, err := parsePinnedTrustRoot(base64.RawURLEncoding.EncodeToString(pub[:16])); err == nil {
		t.Fatal("short trust root must be rejected")
	}
}

func trustSigningKid(rootPriv ed25519.PrivateKey, kid string, pub ed25519.PublicKey) ([]byte, error) {
	return ed25519.Sign(rootPriv, trust.SigningKidMessage(kid, pub)), nil
}

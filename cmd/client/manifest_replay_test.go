package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/trust"
)

type replayManifestKid struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

type replayManifest struct {
	Version    uint32              `json:"version"`
	Generation uint64              `json:"generation"`
	IssuedAt   int64               `json:"issued_at"`
	NotAfter   int64               `json:"not_after"`
	Kids       []replayManifestKid `json:"kids"`
	Signature  string              `json:"signature"`
}

type replaySigningKeysResponse struct {
	Manifest   replayManifest `json:"manifest"`
	SignedKids []struct {
		KID           string `json:"kid"`
		PublicKey     string `json:"public_key"`
		RootSignature string `json:"root_signature"`
	} `json:"signed_kids"`
}

// TestReplayedRevokedSigningManifestRejected models one client process across
// a signing-key rotation. Generation 1 and generation 2 are both valid when
// fetched; replaying the captured generation 1 afterwards must not reactivate
// the revoked key.
func TestReplayedRevokedSigningManifestRejected(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	oldSigner := newReplaySigner(t, "signing-old")
	newSigner := newReplaySigner(t, "signing-new")
	now := time.Now()
	issuedAt := now.Unix()
	notAfter := now.Add(5 * time.Minute).Unix()

	oldResponse := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 1,
		IssuedAt:   issuedAt,
		NotAfter:   notAfter,
		Kids: []replayManifestKid{{
			KID:       oldSigner.SigningKID(),
			PublicKey: base64.RawURLEncoding.EncodeToString(oldSigner.PublicKey()),
		}},
	})
	newResponse := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 2,
		IssuedAt:   issuedAt,
		NotAfter:   notAfter,
		Kids: []replayManifestKid{{
			KID:       newSigner.SigningKID(),
			PublicKey: base64.RawURLEncoding.EncodeToString(newSigner.PublicKey()),
		}},
	})
	oldBody, err := json.Marshal(oldResponse)
	if err != nil {
		t.Fatal(err)
	}
	newBody, err := json.Marshal(newResponse)
	if err != nil {
		t.Fatal(err)
	}

	var step atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch step.Load() {
		case 0, 2:
			_, _ = w.Write(oldBody)
		case 1:
			_, _ = w.Write(newBody)
		default:
			http.Error(w, "unexpected request", http.StatusInternalServerError)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	statePath := filepath.Join(t.TempDir(), "manifest.json")
	t.Setenv("APP_TRUST_STATE", statePath)

	ctx := context.Background()
	if _, err := fetchLeaseVerifier(ctx, ts.URL, rootPub); err != nil {
		t.Fatalf("initial manifest fetch: %v", err)
	}
	step.Store(1)
	freshVerifier, err := fetchLeaseVerifier(ctx, ts.URL, rootPub)
	if err != nil {
		t.Fatalf("refreshed manifest fetch: %v", err)
	}

	step.Store(2)
	if _, err := fetchLeaseVerifier(ctx, ts.URL, rootPub); err == nil {
		t.Fatal("replayed generation 1 manifest must be rejected")
	}

	persisted, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("manifest generation was not persisted: %v", err)
	}
	if !bytes.Contains(persisted, []byte(`"generation":2`)) {
		t.Fatalf("persisted manifest state = %q, want generation 2", persisted)
	}

	oldLease, err := oldSigner.Issue(lease.Grant{
		BuildID:      "build-1",
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "server-a",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
		Salt:         bytes.Repeat([]byte{0x22}, lease.SaltLen),
		Capabilities: []string{"general"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := freshVerifier.Verify(oldLease, lease.Expect{
		BuildID:      "build-1",
		SubjectHash:  lease.SubjectHash("card-1"),
		ServerID:     "server-a",
		DeviceID:     "device-1",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
	}, now); err == nil {
		t.Fatal("lease signed by revoked manifest key must be rejected")
	}
}

func TestLeaseVerifierRejectsLeaseAfterSigningManifestExpiry(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := newReplaySigner(t, "signing-current")
	now := time.Now()
	notAfter := now.Add(30 * time.Second).Unix()
	response := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 1,
		IssuedAt:   now.Unix(),
		NotAfter:   notAfter,
		Kids: []replayManifestKid{{
			KID:       signer.SigningKID(),
			PublicKey: signer.PublicKeyB64(),
		}},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(response)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "manifest.json"))

	verifier, err := fetchLeaseVerifier(context.Background(), ts.URL, rootPub)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Issue(lease.Grant{
		BuildID:      "build-1",
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "server-a",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
		Salt:         bytes.Repeat([]byte{0x22}, lease.SaltLen),
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	afterManifestExpiry := time.Unix(notAfter+1, 0)
	if _, err := verifier.Verify(signed, lease.Expect{
		BuildID:      "build-1",
		SubjectHash:  lease.SubjectHash("card-1"),
		ServerID:     "server-a",
		DeviceID:     "device-1",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
	}, afterManifestExpiry); err == nil {
		t.Fatal("lease must be rejected once the manifest that authorized its key has expired")
	}
}

func TestFetchLeaseVerifierRejectsExpiredSigningManifest(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := newReplaySigner(t, "signing-expired")
	now := time.Now()
	response := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 1,
		IssuedAt:   now.Add(-2 * time.Minute).Unix(),
		NotAfter:   now.Add(-time.Minute).Unix(),
		Kids: []replayManifestKid{{
			KID:       signer.SigningKID(),
			PublicKey: signer.PublicKeyB64(),
		}},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(response)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "manifest.json"))

	if _, err := fetchLeaseVerifier(context.Background(), ts.URL, rootPub); err == nil {
		t.Fatal("expired signing manifest must be rejected before constructing a lease verifier")
	}
}

func TestLeaseVerificationRefreshesExpiredSigningManifest(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := newReplaySigner(t, "signing-refreshed")
	now := time.Now()
	response := newReplaySigningKeysResponse(t, rootPriv, replayManifest{
		Version:    1,
		Generation: 2,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(trust.DefaultSigningManifestTTL).Unix(),
		Kids: []replayManifestKid{{
			KID:       signer.SigningKID(),
			PublicKey: signer.PublicKeyB64(),
		}},
	})

	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(response)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "manifest.json"))

	expiredVerifier, err := lease.NewVerifierWithKeysUntil(map[string]ed25519.PublicKey{
		signer.SigningKID(): signer.PublicKey(),
	}, now.Add(-time.Second).Unix())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Issue(lease.Grant{
		BuildID:      "build-1",
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "server-a",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
		Salt:         bytes.Repeat([]byte{0x22}, lease.SaltLen),
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	grant, err := verifyLeaseWithRefresh(context.Background(), ts.URL, rootPub, expiredVerifier, signed, lease.Expect{
		BuildID:      "build-1",
		SubjectHash:  lease.SubjectHash("card-1"),
		ServerID:     "server-a",
		DeviceID:     "device-1",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
	})
	if err != nil {
		t.Fatalf("lease verification after manifest refresh: %v", err)
	}
	if grant.SigningKID != signer.SigningKID() {
		t.Fatalf("verified signing kid = %q, want %q", grant.SigningKID, signer.SigningKID())
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("manifest refresh requests = %d, want 1", got)
	}
}

func TestLeaseVerificationRefreshStopsAtRetryLimit(t *testing.T) {
	rootPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := newReplaySigner(t, "signing-refreshed")
	now := time.Now()
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	expiredVerifier, err := lease.NewVerifierWithKeysUntil(map[string]ed25519.PublicKey{
		signer.SigningKID(): signer.PublicKey(),
	}, now.Add(-time.Second).Unix())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Issue(lease.Grant{
		BuildID:      "build-1",
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "server-a",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
		Salt:         bytes.Repeat([]byte{0x22}, lease.SaltLen),
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	_, err = verifyLeaseWithRefresh(context.Background(), ts.URL, rootPub, expiredVerifier, signed, lease.Expect{
		BuildID:      "build-1",
		SubjectHash:  lease.SubjectHash("card-1"),
		ServerID:     "server-a",
		DeviceID:     "device-1",
		Session:      "session-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x11}, lease.EphemeralPubLen),
	})
	if err == nil {
		t.Fatal("expired verifier with unavailable refresh endpoint must fail")
	}
	if got := hits.Load(); got != leaseManifestRefreshAttempts {
		t.Fatalf("manifest refresh requests = %d, want retry limit %d", got, leaseManifestRefreshAttempts)
	}
	if elapsed := time.Since(started); elapsed < 2*leaseManifestRefreshBaseDelay {
		t.Fatalf("refresh retries completed in %v, want exponential backoff", elapsed)
	}
}

func newReplaySigner(t *testing.T, kid string) *lease.Signer {
	t.Helper()
	seed, err := lease.RandomSeed()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := lease.NewSignerWithKID(seed, kid)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newReplaySigningKeysResponse(t *testing.T, rootPriv ed25519.PrivateKey, m replayManifest) replaySigningKeysResponse {
	t.Helper()
	sig := ed25519.Sign(rootPriv, replayManifestMessage(m))
	m.Signature = base64.RawURLEncoding.EncodeToString(sig)

	out := replaySigningKeysResponse{Manifest: m}
	for _, kid := range m.Kids {
		pub, err := base64.RawURLEncoding.DecodeString(kid.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		rootSig := ed25519.Sign(rootPriv, trust.SigningKidMessage(kid.KID, ed25519.PublicKey(pub)))
		out.SignedKids = append(out.SignedKids, struct {
			KID           string `json:"kid"`
			PublicKey     string `json:"public_key"`
			RootSignature string `json:"root_signature"`
		}{
			KID:           kid.KID,
			PublicKey:     kid.PublicKey,
			RootSignature: base64.RawURLEncoding.EncodeToString(rootSig),
		})
	}
	return out
}

func replayManifestMessage(m replayManifest) []byte {
	h := sha256.New()
	h.Write([]byte("goapp.trust.signing-manifest.v1"))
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

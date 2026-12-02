package trust

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/keystore"
)

func TestSigningTrustPinKidOnly(t *testing.T) {
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	st := NewSigningTrust()
	if err := st.PinKid("signing-1", kidPub); err != nil {
		t.Fatal(err)
	}
	keys, err := st.VerifyKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || string(keys["signing-1"]) != string(kidPub) {
		t.Fatalf("unexpected keys: %v", keys)
	}
}

func TestSigningTrustRootMode(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(rootPriv, SigningKidMessage("signing-1", kidPub))

	st := NewSigningTrust()
	if err := st.AddSignedKid(SignedKid{KID: "signing-1", PublicKey: kidPub, RootSignature: sig}); !errors.Is(err, ErrNoRootOrPin) {
		t.Fatalf("AddSignedKid before root must fail, got %v", err)
	}
	if err := st.PinRoot(rootPub); err != nil {
		t.Fatal(err)
	}
	if err := st.AddSignedKid(SignedKid{KID: "signing-1", PublicKey: kidPub, RootSignature: sig}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddSignedKid(SignedKid{KID: "signing-1", PublicKey: kidPub, RootSignature: sig[:len(sig)-1]}); !errors.Is(err, ErrRootSignature) {
		t.Fatalf("bad signature must fail, got %v", err)
	}
	keys, err := st.VerifyKeys()
	if err != nil {
		t.Fatal(err)
	}
	if string(keys["signing-1"]) != string(kidPub) {
		t.Fatalf("unexpected keys: %v", keys)
	}
}

func TestSigningTrustRejectsEmpty(t *testing.T) {
	st := NewSigningTrust()
	if _, err := st.VerifyKeys(); !errors.Is(err, ErrNoRootOrPin) {
		t.Fatalf("empty trust must be rejected, got %v", err)
	}

	rootPub, _, _ := ed25519.GenerateKey(nil)
	if err := st.PinRoot(rootPub); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifyKeys(); !errors.Is(err, ErrNoSigningKeys) {
		t.Fatalf("root without signed kids must be rejected, got %v", err)
	}
}

func TestSigningTrustVerifyKeysDetectsConflict(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pinPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signedPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(pinPub) == string(signedPub) {
		t.Fatal("test keys must differ")
	}

	st := NewSigningTrust()
	if err := st.PinRoot(rootPub); err != nil {
		t.Fatal(err)
	}
	if err := st.PinKid("signing-1", pinPub); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(rootPriv, SigningKidMessage("signing-1", signedPub))
	if err := st.AddSignedKid(SignedKid{KID: "signing-1", PublicKey: signedPub, RootSignature: sig}); err != nil {
		t.Fatal(err)
	}

	if _, err := st.VerifyKeys(); !errors.Is(err, ErrKidConflict) {
		t.Fatalf("pin/signed kid conflict must be rejected, got %v", err)
	}
}

func TestEncryptionTrustRejectsEmptyAllowlist(t *testing.T) {
	ks := keystore.NewEncryptionStore()
	if _, err := NewEncryptionTrust(ks, nil); !errors.Is(err, ErrEmptyAllowlist) {
		t.Fatalf("empty allowlist must be rejected, got %v", err)
	}
	if _, err := NewEncryptionTrust(nil, []string{"kid-a"}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil store must be rejected, got %v", err)
	}
}

func TestEncryptionTrustLifecycle(t *testing.T) {
	ks := keystore.NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate("kid-a", 1, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Generate("kid-a", 2, now, 0); err != nil {
		t.Fatal(err)
	}
	tr, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}

	// Unknown kid, before allowlist: still unknown.
	if _, err := tr.State(context.Background(), []byte("kid-b"), 1); !errors.Is(err, ErrKidNotAllowed) {
		t.Fatalf("kid-b not in allowlist must be rejected, got %v", err)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-b"), 1); !errors.Is(err, ErrKidNotAllowed) {
		t.Fatalf("kid-b not in allowlist must be rejected, got %v", err)
	}

	if st, err := tr.State(context.Background(), []byte("kid-a"), 1); err != nil || st != envelopev2.KeyActive {
		t.Fatalf("active state = %v, %v", st, err)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 1); err != nil {
		t.Fatalf("active resolve failed: %v", err)
	}

	if err := ks.SetState("kid-a", 1, keystore.EncryptionDecryptOnly); err != nil {
		t.Fatal(err)
	}
	if st, _ := tr.State(context.Background(), []byte("kid-a"), 1); st != envelopev2.KeyDecryptOnly {
		t.Fatalf("decrypt-only state = %v", st)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 1); err != nil {
		t.Fatalf("decrypt-only resolve should succeed, got %v", err)
	}

	if err := ks.Revoke("kid-a", 1); err != nil {
		t.Fatal(err)
	}
	if st, _ := tr.State(context.Background(), []byte("kid-a"), 1); st != envelopev2.KeyRevoked {
		t.Fatalf("revoked state = %v", st)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 1); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked resolve must be rejected, got %v", err)
	}
}

func TestEncryptionTrustUnknownEpoch(t *testing.T) {
	ks := keystore.NewEncryptionStore()
	now := time.Now()
	ks.Generate("kid-a", 1, now, 0)
	tr, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.State(context.Background(), []byte("kid-a"), 2); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("unknown epoch must be rejected, got %v", err)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 2); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("unknown epoch resolve must be rejected, got %v", err)
	}
}

func TestEncryptionTrustMapsNotYetValid(t *testing.T) {
	ks := keystore.NewEncryptionStore()
	future := time.Now().Add(time.Hour)
	if _, err := ks.Generate("kid-a", 1, future, 0); err != nil {
		t.Fatal(err)
	}
	tr, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}

	// Before NotBefore, both State and Resolve must surface the trust-level
	// error rather than leaking the keystore internal error.
	if _, err := tr.State(context.Background(), []byte("kid-a"), 1); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("State before NotBefore = %v, want ErrNotYetValid", err)
	}
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 1); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("Resolve before NotBefore = %v, want ErrNotYetValid", err)
	}

	// At NotBefore the epoch becomes resolvable.
	tr.WithClock(func() time.Time { return future })
	if _, err := tr.Resolve(context.Background(), []byte("kid-a"), 1); err != nil {
		t.Fatalf("Resolve at NotBefore failed: %v", err)
	}
}

// ---- integration with envelope v2 ----

type trustReplay struct {
	nonces map[string]bool
	seqs   map[string]uint64
}

func newTrustReplay() *trustReplay {
	return &trustReplay{nonces: map[string]bool{}, seqs: map[string]uint64{}}
}

func (r *trustReplay) idKey(id envelopev2.ReplayIdentity) string {
	return string(id.KeyKID) + ":" + time.Duration(id.KeyEpoch).String() + ":" + id.SessionID
}

func (r *trustReplay) Reserve(ctx context.Context, id envelopev2.ReplayIdentity, nonce []byte, seq uint64) (envelopev2.ReplayReservation, error) {
	k := r.idKey(id)
	nk := k + ":" + string(nonce)
	if r.nonces[nk] {
		return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
	}
	if prev, ok := r.seqs[k]; ok && seq <= prev {
		return envelopev2.ReplayReservation{}, envelopev2.ErrSeq
	}
	r.nonces[nk] = true
	r.seqs[k] = seq
	return envelopev2.ReplayReservation{}, nil
}

func (r *trustReplay) Rollback(ctx context.Context, res envelopev2.ReplayReservation) error {
	return nil
}

func (r *trustReplay) Commit(ctx context.Context, res envelopev2.ReplayReservation) error {
	return nil
}

type trustNonceStore struct {
	seen map[string]bool
}

func newTrustNonceStore() *trustNonceStore {
	return &trustNonceStore{seen: map[string]bool{}}
}

func (r *trustNonceStore) idKey(id envelopev2.ReplayIdentity) string {
	return string(id.KeyKID) + ":" + time.Duration(id.KeyEpoch).String() + ":" + id.SessionID
}

func (r *trustNonceStore) Reserve(ctx context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	k := r.idKey(id) + ":" + string(nonce)
	if r.seen[k] {
		return envelopev2.ErrNonce
	}
	r.seen[k] = true
	return nil
}

func TestEncryptionTrustAdapterDrivesVerifyAndOpen(t *testing.T) {
	signingPub, signingPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ks := keystore.NewEncryptionStore()
	active, err := ks.Generate("kid-a", 1, time.Unix(1000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := envelopev2.NewSealer(signingPriv, active.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	sealer = sealer.WithNonceStore(newTrustNonceStore())

	c := envelopev2.Context{
		SigningKID:   []byte("signing-1"),
		KeyKID:       []byte("kid-a"),
		KeyEpoch:     1,
		BuildID:      "build-1",
		ServerID:     "server-1",
		ComponentID:  "component-1",
		ArtifactID:   "artifact-1",
		SessionID:    "session-1",
		DeviceIDHash: []byte{1, 2, 3, 4},
		IssuedAt:     1000,
		NotAfter:     2000,
		Seq:          7,
		PayloadKind:  "config",
		EngineID:     "engine-1",
		VMOpcodes:    1,
		CapsDigest:   []byte{5, 6, 7, 8},
	}
	blob, err := sealer.Seal(context.Background(), []byte("hello trust"), c)
	if err != nil {
		t.Fatal(err)
	}

	encTrust, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}
	signingTrust := NewSigningTrust()
	if err := signingTrust.PinKidWithScope("signing-1", signingPub, testSigningScope(c)); err != nil {
		t.Fatal(err)
	}
	verifyKeys, err := signingTrust.VerifyKeys()
	if err != nil {
		t.Fatal(err)
	}
	signingScopes, err := signingTrust.SigningScopes()
	if err != nil {
		t.Fatal(err)
	}

	v := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys:    verifyKeys,
		SigningScopes: signingScopes,
		Resolver:      encTrust.Resolver(),
		Replay:        newTrustReplay(),
	}).WithClock(func() time.Time { return time.Unix(1500, 0) })

	out, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Plaintext()) != "hello trust" {
		t.Fatalf("plaintext = %q", out.Plaintext())
	}
}

func TestSigningTrustScopeDeniesCrossComponent(t *testing.T) {
	signingPub, signingPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ks := keystore.NewEncryptionStore()
	active, err := ks.Generate("kid-a", 1, time.Unix(1000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := envelopev2.NewSealer(signingPriv, active.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	sealer = sealer.WithNonceStore(newTrustNonceStore())

	c := envelopev2.Context{
		SigningKID:   []byte("signing-1"),
		KeyKID:       []byte("kid-a"),
		KeyEpoch:     1,
		BuildID:      "build-1",
		ServerID:     "server-1",
		ComponentID:  "component-b",
		ArtifactID:   "artifact-1",
		SessionID:    "session-1",
		DeviceIDHash: []byte{1, 2, 3, 4},
		IssuedAt:     1000,
		NotAfter:     2000,
		Seq:          7,
		PayloadKind:  "config",
		EngineID:     "engine-1",
		VMOpcodes:    1,
		CapsDigest:   []byte{5, 6, 7, 8},
	}
	blob, err := sealer.Seal(context.Background(), []byte("cross component"), c)
	if err != nil {
		t.Fatal(err)
	}

	encTrust, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}
	st := NewSigningTrust()
	scope := testSigningScope(c)
	scope.ComponentIDs = []string{"component-a"}
	if err := st.PinKidWithScope("signing-1", signingPub, scope); err != nil {
		t.Fatal(err)
	}
	keys, err := st.VerifyKeys()
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := st.SigningScopes()
	if err != nil {
		t.Fatal(err)
	}

	v := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys:    keys,
		SigningScopes: scopes,
		Resolver:      encTrust.Resolver(),
		Replay:        newTrustReplay(),
	}).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, envelopev2.ErrScope) {
		t.Fatalf("cross-component signature: got %v, want ErrScope", err)
	}
}

func TestSigningTrustScopesAreMandatoryAndValidated(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := envelopev2.SigningScope{
		ComponentIDs: []string{"component-a"},
		ArtifactIDs:  []string{"artifact-a"},
		EngineIDs:    []string{"engine-a"},
		PayloadKinds: []string{"script"},
	}
	st := NewSigningTrust()
	if err := st.PinKid("signing-a", pub); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SigningScopes(); !errors.Is(err, envelopev2.ErrScope) {
		t.Fatalf("unscoped kid: got %v, want ErrScope", err)
	}
	if err := st.PinKidWithScope("signing-a", pub, envelopev2.SigningScope{}); !errors.Is(err, envelopev2.ErrScope) {
		t.Fatalf("empty scope: got %v, want ErrScope", err)
	}
	if err := st.SetScope("missing", scope); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("unknown kid: got %v, want ErrUnknownKid", err)
	}
	if err := st.SetScope("signing-a", scope); err != nil {
		t.Fatal(err)
	}
	scopes, err := st.SigningScopes()
	if err != nil {
		t.Fatal(err)
	}
	if !scopes["signing-a"].Allows(envelopev2.Context{
		ComponentID: "component-a",
		ArtifactID:  "artifact-a",
		EngineID:    "engine-a",
		PayloadKind: "script",
	}) {
		t.Fatal("installed scope does not allow its exact binding")
	}
}

func TestAddSignedKidWithScope(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kidPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := envelopev2.SigningScope{
		ComponentIDs: []string{"component-a"},
		ArtifactIDs:  []string{"artifact-a"},
		EngineIDs:    []string{"engine-a"},
		PayloadKinds: []string{"config"},
	}
	sk := SignedKid{
		KID:           "signed-a",
		PublicKey:     kidPub,
		RootSignature: ed25519.Sign(rootPriv, SigningKidMessage("signed-a", kidPub)),
	}
	st := NewSigningTrust()
	if err := st.PinRoot(rootPub); err != nil {
		t.Fatal(err)
	}
	if err := st.AddSignedKidWithScope(sk, envelopev2.SigningScope{}); !errors.Is(err, envelopev2.ErrScope) {
		t.Fatalf("empty scope: got %v, want ErrScope", err)
	}
	if err := st.AddSignedKidWithScope(sk, scope); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SigningScopes(); err != nil {
		t.Fatal(err)
	}
}

func testSigningScope(c envelopev2.Context) envelopev2.SigningScope {
	return envelopev2.SigningScope{
		ComponentIDs: []string{c.ComponentID},
		ArtifactIDs:  []string{c.ArtifactID},
		EngineIDs:    []string{c.EngineID},
		PayloadKinds: []string{c.PayloadKind},
	}
}

func TestTrustValidationAndSeams(t *testing.T) {
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	kidPub, _, _ := ed25519.GenerateKey(nil)

	rootPub := rootPriv.Public().(ed25519.PublicKey)
	if err := VerifyKid([]byte{1}, "kid", kidPub, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short root public key must fail, got %v", err)
	}
	if err := VerifyKid(rootPub, "", kidPub, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty kid must fail, got %v", err)
	}
	if err := VerifyKid(rootPub, "kid", []byte{1}, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short public key must fail, got %v", err)
	}

	st := NewSigningTrust()
	if err := st.PinRoot([]byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short root pin must fail, got %v", err)
	}
	if err := st.PinKid("", kidPub); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty pin kid must fail, got %v", err)
	}
	if err := st.PinKid("kid", []byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short pin public key must fail, got %v", err)
	}

	ks := keystore.NewEncryptionStore()
	if _, err := NewEncryptionTrust(ks, []string{""}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty allowlist kid must fail, got %v", err)
	}

	tr, err := NewEncryptionTrust(ks, []string{"kid-a"})
	if err != nil {
		t.Fatal(err)
	}
	tr.WithClock(nil)
	tr.WithClock(func() time.Time { return time.Unix(1000, 0) })

	// Empty-allowlist check is normally prevented by the constructor, but the
	// adapter must still reject it if constructed manually.
	empty := &EncryptionTrust{store: ks, allowlist: map[string]struct{}{}, clock: time.Now}
	if _, err := empty.State(context.Background(), []byte("kid-a"), 1); !errors.Is(err, ErrEmptyAllowlist) {
		t.Fatalf("empty allowlist check must fail, got %v", err)
	}
}

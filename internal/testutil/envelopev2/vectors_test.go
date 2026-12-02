package envelopev2test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"

	"golang.org/x/crypto/hkdf"
)

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("invalid fixed vector hex: %v", err)
	}
	return decoded
}

func TestEd25519RFC8032Vector(t *testing.T) {
	seed := decodeHex(t, Ed25519RFC8032SeedHex)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := decodeHex(t, Ed25519RFC8032PublicKeyHex)
	message := decodeHex(t, Ed25519RFC8032MessageHex)
	wantSignature := decodeHex(t, Ed25519RFC8032SignatureHex)

	if !bytes.Equal(privateKey.Public().(ed25519.PublicKey), publicKey) {
		t.Fatal("Ed25519 public key does not match the RFC vector")
	}
	if got := ed25519.Sign(privateKey, message); !bytes.Equal(got, wantSignature) {
		t.Fatalf("Ed25519 signature = %x, want %x", got, wantSignature)
	}
	if !ed25519.Verify(publicKey, message, wantSignature) {
		t.Fatal("valid Ed25519 vector was rejected")
	}

	tampered := append(bytes.Clone(message), 1)
	if ed25519.Verify(publicKey, tampered, wantSignature) {
		t.Fatal("tampered Ed25519 message was accepted")
	}
}

func TestHKDFSHA256RFC5869Vector(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := decodeHex(t, HKDFRFC5869SaltHex)
	info := decodeHex(t, HKDFRFC5869InfoHex)
	want := decodeHex(t, HKDFRFC5869OKMHex)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, info), got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("HKDF output = %x, want %x", got, want)
	}

	crossContext := make([]byte, len(want))
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, []byte("wrong-component")), crossContext); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(crossContext, want) {
		t.Fatal("different HKDF context unexpectedly produced the same key")
	}
}

func TestAES256GCMNISTVector(t *testing.T) {
	key := decodeHex(t, AES256GCMNISTKeyHex)
	nonce := decodeHex(t, AES256GCMNISTNonceHex)
	plaintext := decodeHex(t, AES256GCMNISTPlaintextHex)
	wantCiphertext := decodeHex(t, AES256GCMNISTCiphertextHex)
	wantTag := decodeHex(t, AES256GCMNISTTagHex)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	want := append(bytes.Clone(wantCiphertext), wantTag...)
	if !bytes.Equal(sealed, want) {
		t.Fatalf("AES-GCM output = %x, want %x", sealed, want)
	}
	opened, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("valid AES-GCM vector failed to open: %v", err)
	}

	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := gcm.Open(nil, nonce, tampered, nil); err == nil {
		t.Fatal("tampered AES-GCM tag was accepted")
	}
}

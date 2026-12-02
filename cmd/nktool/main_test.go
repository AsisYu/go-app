package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestResolveIssueSeedRandomWhenEmpty(t *testing.T) {
	a, err := resolveIssueSeed("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := resolveIssueSeed("")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != ed25519.SeedSize || len(b) != ed25519.SeedSize {
		t.Fatalf("seed lengths = %d, %d", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("empty seed must produce fresh random seeds, not a fixed private key")
	}
}

func TestResolveIssueSeedDeterministicHex(t *testing.T) {
	want := make([]byte, ed25519.SeedSize)
	for i := range want {
		want[i] = byte(i)
	}
	got, err := resolveIssueSeed(hex.EncodeToString(want))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("seed = %x, want %x", got, want)
	}
}

func TestResolveIssueSeedRejectsBadInput(t *testing.T) {
	if _, err := resolveIssueSeed("not-hex!"); err == nil {
		t.Fatal("non-hex seed must fail")
	}
	if _, err := resolveIssueSeed("00"); err == nil {
		t.Fatal("short seed must fail")
	}
}

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	protoa "github.com/AsisYu/go-app/pkg/protect/a"
	"github.com/AsisYu/go-app/pkg/protect/b/b2"
)

func testMaster() []byte {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 1)
	}
	return master
}

func TestDecodeMasterKeyFormats(t *testing.T) {
	master := testMaster()
	inputs := []string{
		base64.RawURLEncoding.EncodeToString(master),
		base64.StdEncoding.EncodeToString(master),
		hex.EncodeToString(master),
	}
	for _, input := range inputs {
		got, err := decodeMasterKey(input)
		if err != nil || !bytes.Equal(got, master) {
			t.Fatalf("decode(%q) = %x, %v", input, got, err)
		}
	}
	if _, err := decodeMasterKey("short"); err == nil {
		t.Fatal("invalid master must fail")
	}
	if !bytes.Equal(mustDecodeKey(inputs[0]), master) {
		t.Fatal("mustDecodeKey returned the wrong key")
	}
}

func TestRunDecryptsPayload(t *testing.T) {
	master := testMaster()
	packed, err := protoa.New().PackWith(master, []byte("hello protected"), "test/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(base64.RawURLEncoding.EncodeToString(master), packed, 0); err != nil {
		t.Fatal(err)
	}
	bad := packed
	bad.Digest[0] ^= 0xFF
	if err := run(base64.RawURLEncoding.EncodeToString(master), bad, 0); err == nil {
		t.Fatal("tampered payload must fail")
	}
}

func TestRunDecryptsB2PayloadWithoutExecutingIt(t *testing.T) {
	master := testMaster()
	compiled, err := b2.NewCompiler().Compile([]byte("hello\nworld\n"))
	if err != nil {
		t.Fatal(err)
	}
	packed, err := protoa.New().PackWith(master, compiled, "test/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(base64.RawURLEncoding.EncodeToString(master), packed, 2); err != nil {
		t.Fatal(err)
	}
}

func TestHelpers(t *testing.T) {
	env := &demoEnv{}
	if _, err := env.Call("x", nil); err != nil {
		t.Fatal(err)
	}
	if err := env.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if env.Now().IsZero() || len(env.calls) != 1 || len(env.writes) != 1 {
		t.Fatal("demo environment did not record calls")
	}
	if got := truncate([]byte("abcdef"), 3); string(got) != "abc" {
		t.Fatalf("truncate = %q", got)
	}
	data := []byte("secret")
	wipeMemory(data)
	if !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatal("wipeMemory did not clear data")
	}
}

package replay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

func writeRawLog(t *testing.T, path string, recs ...[]byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if _, err := f.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRejectsBadMagic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	writeRawLog(t, path, []byte("XXXX"), []byte{0, 0, 0, 0, 0})
	_, err := Open(path, Options{})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("bad magic: got %v, want ErrCorrupt", err)
	}
}

func TestOpenRejectsOversizedRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	hdr := append([]byte(logMagic), recReserve)
	hdr = binary.BigEndian.AppendUint32(hdr, MaxRecordLen+1)
	writeRawLog(t, path, hdr)
	_, err := Open(path, Options{})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("oversized: got %v, want ErrCorrupt", err)
	}
}

func TestOpenRejectsMalformedRecords(t *testing.T) {
	tok := bytes.Repeat([]byte{1}, 16)
	goodID := identityKey(testID())
	goodNonce := nonceKey(testID(), []byte("n"))

	cases := map[string][]byte{
		"unknown type":          frame(0x7F, nil),
		"short reserve token":   frame(recReserve, []byte{1, 2}),
		"short identity":        frame(recReserve, append(tok, 0, 0, 0, 99)),
		"short nonce":           frame(recReserve, append(append(tok, appendLenPrefixed(nil, goodID)...), 0, 0, 0, 99)),
		"bad reserve payload":   frame(recReserve, append(append(tok, appendLenPrefixed(nil, goodID)...), append(appendLenPrefixed(nil, goodNonce), 1, 2)...)),
		"short commit identity": frame(recCommit, []byte{1, 2}),
		"bad commit payload":    frame(recCommit, append(append(appendLenPrefixed(nil, goodID), appendLenPrefixed(nil, goodNonce)...), 1, 2)),
		"short rollback token":  frame(recRollback, []byte{1, 2}),
		"short commit-direct":   frame(recCommitDirect, []byte{1, 2}),
		"bad commit-direct":     frame(recCommitDirect, append(appendLenPrefixed(nil, goodID), 1)),
	}

	for name, rec := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "replay.log")
			writeRawLog(t, path, rec)
			_, err := Open(path, Options{})
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("got %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestSingleWriterLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Open(path, Options{}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second open: got %v, want ErrLocked", err)
	}
}

func TestClosedStoreRejects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve(context.Background(), testID(), []byte("m"), 2); !errors.Is(err, ErrClosed) {
		t.Fatalf("reserve closed: got %v, want ErrClosed", err)
	}
	if err := s.Commit(context.Background(), r); !errors.Is(err, ErrClosed) {
		t.Fatalf("commit closed: got %v, want ErrClosed", err)
	}
	if err := s.Rollback(context.Background(), r); !errors.Is(err, ErrClosed) {
		t.Fatalf("rollback closed: got %v, want ErrClosed", err)
	}
}

func TestCommitRollbackUnknownReservation(t *testing.T) {
	s := NewMemory()
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rollback(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	// Idempotent rollback.
	if err := s.Rollback(context.Background(), r); err != nil {
		t.Fatalf("second rollback: %v", err)
	}
	if err := s.Commit(context.Background(), r); !errors.Is(err, ErrUnknownReservation) {
		t.Fatalf("commit after rollback: got %v, want ErrUnknownReservation", err)
	}
	// Empty token.
	if err := s.Commit(context.Background(), envelopev2.ReplayReservation{}); !errors.Is(err, ErrUnknownReservation) {
		t.Fatalf("commit empty token: got %v, want ErrUnknownReservation", err)
	}
}

func TestWithClockAndTTL(t *testing.T) {
	s := NewMemory()
	now := time.Unix(0, 0)
	s = s.WithClock(func() time.Time { return now })
	if got := s.clock(); !got.Equal(now) {
		t.Fatalf("clock not injected")
	}
	s = s.WithClock(nil)
	if s.clock == nil {
		t.Fatal("nil clock must fall back")
	}
	s = s.WithPendingTTL(time.Hour)
	if s.ttl != time.Hour {
		t.Fatalf("ttl not injected")
	}
	s = s.WithPendingTTL(0)
	if s.ttl != time.Hour {
		t.Fatalf("zero ttl must be ignored")
	}
}

func TestCompactionPreservesPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.log")
	now := time.Unix(1000, 0)

	s, err := Open(path, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reserve(context.Background(), testID(), []byte("n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path, Options{Clock: func() time.Time { return now }, CompactThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Commit(context.Background(), r); err != nil {
		t.Fatalf("commit pending after compaction: %v", err)
	}
	if _, err := s2.Reserve(context.Background(), testID(), []byte("n"), 5); !errors.Is(err, envelopev2.ErrReplay) {
		t.Fatalf("pending nonce lost after compaction: %v", err)
	}
}

func TestMaxSeqResetPerIdentity(t *testing.T) {
	s := NewMemory()
	if _, err := s.Reserve(context.Background(), testID(), []byte{1}, math.MaxUint64); err != nil {
		t.Fatal(err)
	}
	// New epoch can start from 0 again.
	if _, err := s.Reserve(context.Background(), id([]byte("key-kid-1"), 8, "session-1"), []byte{2}, 0); err != nil {
		t.Fatalf("new epoch reset to 0: %v", err)
	}
}

func TestPendingExpiresWhileOpen(t *testing.T) {
	s := NewMemory()
	now := time.Unix(1000, 0)
	s = s.WithClock(func() time.Time { return now }).WithPendingTTL(time.Minute)

	if _, err := s.Reserve(context.Background(), testID(), []byte("n"), 5); err != nil {
		t.Fatal(err)
	}
	// Advance past the TTL without closing the store.
	now = now.Add(2 * time.Minute)
	if _, err := s.Reserve(context.Background(), testID(), []byte("n"), 5); err != nil {
		t.Fatalf("expired pending should be released: %v", err)
	}
}

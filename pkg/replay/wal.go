package replay

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Log record framing:
//
//	magic(4) "RPL1" || type(1) || payloadLen(4) || payload || crc32(4)
//
// crc32 is IEEE, computed over magic..payload.  Each append is followed by an
// fsync.  On recovery, a truncated tail is ignored; corruption in the middle
// of a record is a hard error (fail closed, never silently drop committed
// state).
const (
	logMagic        = "RPL1"
	recReserve      = 1
	recCommit       = 2
	recRollback     = 3
	recCommitDirect = 4

	headerLen = 4 + 1 + 4
	crcLen    = 4
)

var cast = crc32.MakeTable(crc32.IEEE)

// reserveRecord serializes a RESERVE record:
// token(16) || idKey || nonceKey || seq(u64) || expiresAt(u64 unixnano)
func reserveRecord(token, ik, nk []byte, seq uint64, expires time.Time) []byte {
	payload := make([]byte, 0, 16+len(ik)+len(nk)+8+8+8)
	payload = append(payload, token...)
	payload = appendLenPrefixed(payload, ik)
	payload = appendLenPrefixed(payload, nk)
	payload = binary.BigEndian.AppendUint64(payload, seq)
	payload = binary.BigEndian.AppendUint64(payload, uint64(expires.UnixNano()))
	return frame(recReserve, payload)
}

// commitRecord serializes a COMMIT record.  It is self-contained: it carries
// the identity, nonce and sequence rather than a reserve token, so replay can
// restore the committed state even when the matching reserve record has since
// expired.
func commitRecord(ik, nk []byte, seq uint64) []byte {
	payload := make([]byte, 0, len(ik)+len(nk)+8+8)
	payload = appendLenPrefixed(payload, ik)
	payload = appendLenPrefixed(payload, nk)
	payload = binary.BigEndian.AppendUint64(payload, seq)
	return frame(recCommit, payload)
}

func rollbackRecord(token []byte) []byte {
	return frame(recRollback, append([]byte(nil), token...))
}

// commitDirectRecord serializes a COMMIT_DIRECT record used by compaction:
// idKey || nonceKey || seq(u64)
func commitDirectRecord(ik, nk []byte, seq uint64) []byte {
	payload := make([]byte, 0, len(ik)+len(nk)+8+8)
	payload = appendLenPrefixed(payload, ik)
	payload = appendLenPrefixed(payload, nk)
	payload = binary.BigEndian.AppendUint64(payload, seq)
	return frame(recCommitDirect, payload)
}

func frame(typ byte, payload []byte) []byte {
	out := make([]byte, 0, headerLen+len(payload)+crcLen)
	out = append(out, logMagic...)
	out = append(out, typ)
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, payload...)
	sum := crc32.Checksum(out, cast)
	out = binary.BigEndian.AppendUint32(out, sum)
	return out
}

func (s *Store) appendReserve(ik, nk []byte, seq uint64, expires time.Time, token []byte) error {
	return s.appendRaw(reserveRecord(token, ik, nk, seq, expires))
}

func (s *Store) appendCommit(ik, nk []byte, seq uint64) error {
	return s.appendRaw(commitRecord(ik, nk, seq))
}

func (s *Store) appendRollback(token []byte) error {
	return s.appendRaw(rollbackRecord(token))
}

func (s *Store) appendRaw(rec []byte) error {
	if s.f == nil {
		return nil // memory store
	}
	if _, err := s.f.Write(rec); err != nil {
		return fmt.Errorf("replay: append: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("replay: fsync: %w", err)
	}
	return nil
}

// replayLog rebuilds the in-memory state from the durable log.  nowNanos is
// used to drop expired pending reservations.
func (s *Store) replayLog(nowNanos int64) error {
	if s.f == nil {
		return nil
	}
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	defer func() {
		_, _ = s.f.Seek(0, io.SeekEnd)
	}()

	var header [headerLen]byte
	for {
		_, err := io.ReadFull(s.f, header[:])
		if err == io.EOF {
			return nil
		}
		if err == io.ErrUnexpectedEOF {
			// Partial header at the tail: crash during append.  Ignore.
			return nil
		}
		if err != nil {
			return err
		}
		if string(header[:4]) != logMagic {
			return fmt.Errorf("%w: bad magic", ErrCorrupt)
		}
		typ := header[4]
		plen := binary.BigEndian.Uint32(header[5:9])
		if plen > MaxRecordLen {
			return fmt.Errorf("%w: oversized record", ErrCorrupt)
		}
		buf := make([]byte, plen+crcLen)
		if _, err := io.ReadFull(s.f, buf); err != nil {
			if err == io.ErrUnexpectedEOF {
				// Partial record at the tail: crash during append.  Ignore.
				return nil
			}
			return err
		}
		computed := crc32.Checksum(append(append([]byte(nil), header[:]...), buf[:plen]...), cast)
		if got := binary.BigEndian.Uint32(buf[plen:]); got != computed {
			return fmt.Errorf("%w: checksum mismatch", ErrCorrupt)
		}
		if err := s.applyRecord(typ, buf[:plen], nowNanos); err != nil {
			return err
		}
	}
}

func (s *Store) applyRecord(typ byte, payload []byte, nowNanos int64) error {
	switch typ {
	case recReserve:
		token, rest, err := take(payload, 16)
		if err != nil {
			return fmt.Errorf("%w: short reserve token", ErrCorrupt)
		}
		ik, rest, err := takeLP(rest)
		if err != nil {
			return fmt.Errorf("%w: short identity", ErrCorrupt)
		}
		nk, rest, err := takeLP(rest)
		if err != nil {
			return fmt.Errorf("%w: short nonce", ErrCorrupt)
		}
		if len(rest) != 16 {
			return fmt.Errorf("%w: bad reserve payload", ErrCorrupt)
		}
		seq := binary.BigEndian.Uint64(rest[:8])
		expires := time.Unix(0, int64(binary.BigEndian.Uint64(rest[8:])))
		if expires.UnixNano() <= nowNanos {
			// TTL expired while the process was down: release it.
			return nil
		}
		s.pending[string(token)] = pendingEntry{idKey: ik, nonceKey: nk, seq: seq, expires: expires}
		return nil
	case recCommit:
		ik, rest, err := takeLP(payload)
		if err != nil {
			return fmt.Errorf("%w: short identity", ErrCorrupt)
		}
		nk, rest, err := takeLP(rest)
		if err != nil {
			return fmt.Errorf("%w: short nonce", ErrCorrupt)
		}
		if len(rest) != 8 {
			return fmt.Errorf("%w: bad commit payload", ErrCorrupt)
		}
		seq := binary.BigEndian.Uint64(rest)
		s.deletePendingByNonceLocked(nk)
		s.applyCommitted(ik, nk, seq)
		return nil
	case recRollback:
		token, _, err := take(payload, 16)
		if err != nil {
			return fmt.Errorf("%w: short rollback token", ErrCorrupt)
		}
		delete(s.pending, string(token))
		return nil
	case recCommitDirect:
		ik, rest, err := takeLP(payload)
		if err != nil {
			return fmt.Errorf("%w: short identity", ErrCorrupt)
		}
		nk, rest, err := takeLP(rest)
		if err != nil {
			return fmt.Errorf("%w: short nonce", ErrCorrupt)
		}
		if len(rest) != 8 {
			return fmt.Errorf("%w: bad commit-direct payload", ErrCorrupt)
		}
		seq := binary.BigEndian.Uint64(rest)
		s.applyCommitted(ik, nk, seq)
		return nil
	default:
		return fmt.Errorf("%w: unknown record type %d", ErrCorrupt, typ)
	}
}

func take(b []byte, n int) ([]byte, []byte, error) {
	if len(b) < n {
		return nil, nil, fmt.Errorf("short")
	}
	return b[:n], b[n:], nil
}

func takeLP(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("short")
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, fmt.Errorf("short")
	}
	return b[:n], b[n:], nil
}

// compactIfNeeded rewrites the log as a compacted snapshot through a temp
// file plus atomic rename when the log has grown past the threshold.  The
// caller must hold the writer lock and no other process may write.
func (s *Store) compactIfNeeded(threshold int64) error {
	if s.f == nil {
		return nil
	}
	fi, err := s.f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < threshold {
		return nil
	}

	tmp := s.path + ".compact"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}()

	now := s.clock().UnixNano()
	for tok, p := range s.pending {
		if p.expires.UnixNano() <= now {
			continue
		}
		if _, err := f.Write(reserveRecord([]byte(tok), p.idKey, p.nonceKey, p.seq, p.expires)); err != nil {
			return err
		}
	}
	for _, e := range s.committed {
		if _, err := f.Write(commitDirectRecord(e.idKey, e.nonceKey, e.seq)); err != nil {
			return err
		}
	}

	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if err := syncDir(s.path); err != nil {
		return err
	}

	if err := s.f.Close(); err != nil {
		return err
	}
	s.f, err = os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}

	s.committed = map[string]committedEntry{}
	s.seq = map[string]uint64{}
	s.pending = map[string]pendingEntry{}
	return s.replayLog(s.clock().UnixNano())
}

func syncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

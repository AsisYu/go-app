// Package replay (continued) documents the operational boundaries of the
// durable store.
//
// # Single writer and locking
//
// The durable Store is a single-writer store.  Open acquires an exclusive
// advisory lock on "<path>.lock" via flock(LOCK_EX|LOCK_NB) on Unix.  A
// second process opening the same path fails with ErrLocked rather than
// corrupting the log or silently falling back to memory.  On non-Unix
// platforms Open also returns ErrLocked: there is no memory fallback.
//
// # Crash recovery and TTL
//
// Reserve appends a pending reservation and fsyncs it before returning.
// Commit and Rollback append their own records.  A commit record is
// self-contained (it carries identity, nonce and sequence, not a reserve
// token), so a committed envelope stays consumed even when its matching
// reserve record has since expired.  A process crash leaves one of three
// recoverable cases:
//
//   - crash before Reserve: no record, nothing is consumed;
//   - crash after Reserve, before Commit: the pending record is replayed on
//     the next Open and released once its TTL elapses;
//   - crash after Commit: the committed record is replayed and the nonce and
//     sequence high-water remain permanently consumed.
//
// Expiring a reservation releases it in memory only; its reserve record stays
// in the log and is dropped either by replay's TTL check or by compaction, so
// no explicit expire record is appended on the Reserve path.
//
// Partial writes at the tail of the log are ignored; a corrupt record in the
// middle fails Open with ErrCorrupt (fail closed).
//
// # Cross-process limits and external storage (P1)
//
// This implementation is a single-node, filesystem-backed store.  Multi-node
// shared storage, a pluggable external storage seam (e.g. a database or
// distributed lock manager), and log compaction tuning are intentionally
// deferred to P1.  Do not point multiple processes at the same file without
// the advisory lock; they will be refused while another holds the lock.
package replay

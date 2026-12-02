package keystore

import (
	"sync"
	"time"
)

// AuditEventKind labels an optional keystore audit event.  These are
// lightweight, in-memory events intended for an operator hook; no external
// dependency is introduced.
type AuditEventKind string

const (
	AuditGenerate AuditEventKind = "generate"
	AuditRotate   AuditEventKind = "rotate"
	AuditRevoke   AuditEventKind = "revoke"
	AuditUnrevoke AuditEventKind = "unrevoke"
)

// AuditEvent records a key-management event without key material.
type AuditEvent struct {
	Time  time.Time
	Kind  AuditEventKind
	KID   string
	Epoch uint64 // zero for signing keys
	Note  string
}

// AuditLog is a simple thread-safe in-memory audit log.
type AuditLog struct {
	mu     sync.Mutex
	events []AuditEvent
}

// NewAuditLog returns an empty audit log.
func NewAuditLog() *AuditLog {
	return &AuditLog{}
}

// Record appends one event.
func (l *AuditLog) Record(e AuditEvent) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	l.events = append(l.events, e)
}

// Snapshot returns a copy of all events in insertion order.
func (l *AuditLog) Snapshot() []AuditEvent {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AuditEvent, len(l.events))
	copy(out, l.events)
	return out
}

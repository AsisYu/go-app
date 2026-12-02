// Package envelopev2test contains test-only contract harnesses for Envelope v2.
// It is internal so production adapters cannot import these testing seams.
package envelopev2test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

// Effects counts observable side effects that a rejected envelope must not cause.
// Adapters increment the counters; the oracle compares monotonic snapshots.
type Effects struct {
	EngineRuns      uint64
	HostBridgeCalls uint64
	PlaintextFiles  uint64
	SensitiveLogs   uint64
	StateCommits    uint64
}

// Probe is a concurrency-safe execution and side-effect observer.
type Probe struct {
	mu      sync.Mutex
	effects Effects
}

func NewProbe() *Probe { return &Probe{} }

func (p *Probe) Snapshot() Effects {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.effects
}

func (p *Probe) RecordEngineRun()      { p.add(func(e *Effects) { e.EngineRuns++ }) }
func (p *Probe) RecordHostBridgeCall() { p.add(func(e *Effects) { e.HostBridgeCalls++ }) }
func (p *Probe) RecordPlaintextFile()  { p.add(func(e *Effects) { e.PlaintextFiles++ }) }
func (p *Probe) RecordSensitiveLog()   { p.add(func(e *Effects) { e.SensitiveLogs++ }) }
func (p *Probe) RecordStateCommit()    { p.add(func(e *Effects) { e.StateCommits++ }) }

func (p *Probe) add(record func(*Effects)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	record(&p.effects)
}

// ValidateRejection rejects both successful negative cases and every observed
// side effect. Counter regression is an error so resetting an observer cannot
// hide a previous execution.
func ValidateRejection(before, after Effects, rejection error) error {
	if rejection == nil {
		return errors.New("negative case was accepted")
	}
	delta, err := subtractEffects(after, before)
	if err != nil {
		return err
	}
	if delta != (Effects{}) {
		return fmt.Errorf("rejection produced side effects: %+v", delta)
	}
	return nil
}

func subtractEffects(after, before Effects) (Effects, error) {
	if after.EngineRuns < before.EngineRuns ||
		after.HostBridgeCalls < before.HostBridgeCalls ||
		after.PlaintextFiles < before.PlaintextFiles ||
		after.SensitiveLogs < before.SensitiveLogs ||
		after.StateCommits < before.StateCommits {
		return Effects{}, errors.New("observer counters regressed")
	}
	return Effects{
		EngineRuns:      after.EngineRuns - before.EngineRuns,
		HostBridgeCalls: after.HostBridgeCalls - before.HostBridgeCalls,
		PlaintextFiles:  after.PlaintextFiles - before.PlaintextFiles,
		SensitiveLogs:   after.SensitiveLogs - before.SensitiveLogs,
		StateCommits:    after.StateCommits - before.StateCommits,
	}, nil
}

// DecisionCase pairs a fresh valid positive control with one negative input.
// Each closure must use independent state so the positive control cannot make
// the negative case fail for an unrelated reason such as replay.
type DecisionCase struct {
	ID       string
	AC       string
	Positive func() error
	Negative func() error
}

func RunDecisionTable(t *testing.T, probe *Probe, cases []DecisionCase) {
	t.Helper()
	if len(cases) == 0 {
		t.Fatal("empty security decision table")
	}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			if err := runDecisionCase(probe, tc); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func runDecisionCase(probe *Probe, tc DecisionCase) error {
	if tc.ID == "" || tc.AC == "" || tc.Positive == nil || tc.Negative == nil {
		return errors.New("incomplete decision case")
	}
	if err := invoke(tc.Positive); err != nil {
		return fmt.Errorf("%s positive control failed: %w", tc.ID, err)
	}
	before := probe.Snapshot()
	rejection := invoke(tc.Negative)
	var panicErr *panicError
	if errors.As(rejection, &panicErr) {
		return fmt.Errorf("%s negative path failed with %w", tc.ID, panicErr)
	}
	if err := ValidateRejection(before, probe.Snapshot(), rejection); err != nil {
		return fmt.Errorf("%s (%s): %w", tc.ID, tc.AC, err)
	}
	return nil
}

type panicError struct{ value any }

func (e *panicError) Error() string { return fmt.Sprintf("panic: %v", e.value) }

func invoke(fn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = &panicError{value: recovered}
		}
	}()
	return fn()
}

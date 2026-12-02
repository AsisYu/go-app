package envelopev2test

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestValidateRejectionRequiresError(t *testing.T) {
	if err := ValidateRejection(Effects{}, Effects{}, nil); err == nil {
		t.Fatal("an accepted negative case must fail validation")
	}
}

func TestValidateRejectionAcceptsCleanFailure(t *testing.T) {
	if err := ValidateRejection(Effects{}, Effects{}, errors.New("denied")); err != nil {
		t.Fatalf("clean rejection failed validation: %v", err)
	}
}

func TestValidateRejectionRejectsEverySideEffect(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Effects)
	}{
		{"engine", func(e *Effects) { e.EngineRuns++ }},
		{"host bridge", func(e *Effects) { e.HostBridgeCalls++ }},
		{"plaintext file", func(e *Effects) { e.PlaintextFiles++ }},
		{"sensitive log", func(e *Effects) { e.SensitiveLogs++ }},
		{"state commit", func(e *Effects) { e.StateCommits++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			after := Effects{}
			tc.mutate(&after)
			err := ValidateRejection(Effects{}, after, errors.New("denied"))
			if err == nil || !strings.Contains(err.Error(), "side effects") {
				t.Fatalf("side effect was not reported: %v", err)
			}
		})
	}
}

func TestValidateRejectionDetectsCounterReset(t *testing.T) {
	before := Effects{EngineRuns: 1}
	if err := ValidateRejection(before, Effects{}, errors.New("denied")); err == nil {
		t.Fatal("resetting the observer must not hide earlier execution")
	}
}

func TestRunDecisionCaseChecksPositiveAndNegativePaths(t *testing.T) {
	probe := NewProbe()
	tc := DecisionCase{
		ID: "NT-01", AC: "AC-01",
		Positive: func() error { return nil },
		Negative: func() error { return errors.New("denied") },
	}
	if err := runDecisionCase(probe, tc); err != nil {
		t.Fatalf("valid decision case failed: %v", err)
	}

	tc.Positive = func() error { return errors.New("broken fixture") }
	if err := runDecisionCase(probe, tc); err == nil || !strings.Contains(err.Error(), "positive control") {
		t.Fatalf("broken positive control was not identified: %v", err)
	}
}

func TestRunDecisionCaseRejectsExecutionOnNegativePath(t *testing.T) {
	probe := NewProbe()
	tc := DecisionCase{
		ID: "NT-08", AC: "AC-02",
		Positive: func() error { return nil },
		Negative: func() error {
			probe.RecordEngineRun()
			return errors.New("denied after execution")
		},
	}
	if err := runDecisionCase(probe, tc); err == nil {
		t.Fatal("negative path execution must fail the decision case")
	}
}

func TestRunDecisionCaseConvertsPanicToFailure(t *testing.T) {
	probe := NewProbe()
	tc := DecisionCase{
		ID: "NT-07", AC: "AC-07",
		Positive: func() error { return nil },
		Negative: func() error { panic("parser panic") },
	}
	if err := runDecisionCase(probe, tc); err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("panic was not converted to a useful failure: %v", err)
	}
}

func TestProbeIsConcurrentSafe(t *testing.T) {
	probe := NewProbe()
	const workers = 100
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			probe.RecordHostBridgeCall()
		}()
	}
	wg.Wait()
	if got := probe.Snapshot().HostBridgeCalls; got != workers {
		t.Fatalf("HostBridgeCalls = %d, want %d", got, workers)
	}
}

func TestProbeRecordsAllEffects(t *testing.T) {
	probe := NewProbe()
	probe.RecordEngineRun()
	probe.RecordHostBridgeCall()
	probe.RecordPlaintextFile()
	probe.RecordSensitiveLog()
	probe.RecordStateCommit()
	want := Effects{EngineRuns: 1, HostBridgeCalls: 1, PlaintextFiles: 1, SensitiveLogs: 1, StateCommits: 1}
	if got := probe.Snapshot(); got != want {
		t.Fatalf("Snapshot() = %+v, want %+v", got, want)
	}
}

func TestRunDecisionTableRunsNamedCases(t *testing.T) {
	probe := NewProbe()
	called := false
	RunDecisionTable(t, probe, []DecisionCase{{
		ID: "NT-01", AC: "AC-01",
		Positive: func() error { return nil },
		Negative: func() error { called = true; return errors.New("denied") },
	}})
	if !called {
		t.Fatal("decision table did not run its negative case")
	}
}

func TestRunDecisionCaseRejectsIncompleteDefinition(t *testing.T) {
	if err := runDecisionCase(NewProbe(), DecisionCase{}); err == nil {
		t.Fatal("an incomplete security case must not pass")
	}
}

func TestRunDecisionCaseRejectsAcceptedNegativePath(t *testing.T) {
	tc := DecisionCase{
		ID: "NT-03", AC: "AC-03",
		Positive: func() error { return nil },
		Negative: func() error { return nil },
	}
	if err := runDecisionCase(NewProbe(), tc); err == nil {
		t.Fatal("an accepted revoked envelope must fail the decision case")
	}
}

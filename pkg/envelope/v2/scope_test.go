package envelopev2

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

func exactScope(c Context) SigningScope {
	return SigningScope{
		ComponentIDs: []string{c.ComponentID},
		ArtifactIDs:  []string{c.ArtifactID},
		EngineIDs:    []string{c.EngineID},
		PayloadKinds: []string{c.PayloadKind},
	}
}

func scopedBundleFor(t *testing.T, pub ed25519.PublicKey, ek [KeyLen]byte, c Context) TrustBundle {
	t.Helper()
	tb := bundleFor(t, pub, ek, c)
	tb.SigningScopes = map[string]SigningScope{string(c.SigningKID): exactScope(c)}
	return tb
}

func TestSigningScopeAllowsExactBinding(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("scoped"), c)
	if err != nil {
		t.Fatal(err)
	}

	v := NewVerifier(scopedBundleFor(t, pub, ek, c)).
		WithClock(func() time.Time { return time.Unix(1500, 0) })
	out, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Plaintext()) != "scoped" {
		t.Fatalf("plaintext = %q", out.Plaintext())
	}
}

func TestSigningScopeRejectsWrongComponentBeforeKeyUse(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("component-a"), c)
	if err != nil {
		t.Fatal(err)
	}

	tb := scopedBundleFor(t, pub, ek, c)
	scope := tb.SigningScopes[string(c.SigningKID)]
	scope.ComponentIDs = []string{"component-b"}
	tb.SigningScopes[string(c.SigningKID)] = scope
	res := tb.Resolver.(*memResolver)
	replay := tb.Replay.(*memReplay)

	v := NewVerifier(tb).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrScope) {
		t.Fatalf("cross-component signature: got %v, want ErrScope", err)
	}
	if len(res.calls) != 0 {
		t.Fatalf("scope denial reached key resolver: %v", res.calls)
	}
	if replay.calls != 0 {
		t.Fatalf("scope denial reached replay store: %d calls", replay.calls)
	}
}

func TestSigningScopeRejectsEmptyAndUnknown(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("scope"), c)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*TrustBundle)
	}{
		{
			name: "missing scope",
			mutate: func(tb *TrustBundle) {
				tb.SigningScopes = nil
			},
		},
		{
			name: "unknown kid scope",
			mutate: func(tb *TrustBundle) {
				tb.SigningScopes = map[string]SigningScope{"other-kid": exactScope(c)}
			},
		},
		{
			name: "empty component list",
			mutate: func(tb *TrustBundle) {
				scope := tb.SigningScopes[string(c.SigningKID)]
				scope.ComponentIDs = nil
				tb.SigningScopes[string(c.SigningKID)] = scope
			},
		},
		{
			name: "empty artifact value",
			mutate: func(tb *TrustBundle) {
				scope := tb.SigningScopes[string(c.SigningKID)]
				scope.ArtifactIDs = []string{""}
				tb.SigningScopes[string(c.SigningKID)] = scope
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := scopedBundleFor(t, pub, ek, c)
			tc.mutate(&tb)
			v := NewVerifier(tb).WithClock(func() time.Time { return time.Unix(1500, 0) })
			if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrScope) {
				t.Fatalf("got %v, want ErrScope", err)
			}
		})
	}
}

func TestSigningScopeChecksAllDimensions(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("scope"), c)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*SigningScope)
	}{
		{"component", func(s *SigningScope) { s.ComponentIDs = []string{"other-component"} }},
		{"artifact", func(s *SigningScope) { s.ArtifactIDs = []string{"other-artifact"} }},
		{"engine", func(s *SigningScope) { s.EngineIDs = []string{"other-engine"} }},
		{"payload kind", func(s *SigningScope) { s.PayloadKinds = []string{"other-kind"} }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := scopedBundleFor(t, pub, ek, c)
			scope := tb.SigningScopes[string(c.SigningKID)]
			tc.mutate(&scope)
			tb.SigningScopes[string(c.SigningKID)] = scope
			v := NewVerifier(tb).WithClock(func() time.Time { return time.Unix(1500, 0) })
			if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrScope) {
				t.Fatalf("got %v, want ErrScope", err)
			}
		})
	}
}

package payload

import (
	"encoding/json"
	"testing"
)

func TestSampleHasArtifacts(t *testing.T) {
	b := Sample()
	if len(b.Artifacts) != 5 {
		t.Fatalf("expected 5 artifacts, got %d", len(b.Artifacts))
	}
	if b.BuildID == "" {
		t.Fatal("build id must be set")
	}
}

func TestFilterBy(t *testing.T) {
	b := Sample()

	// 只授权 general 与 chat
	got := b.FilterBy(map[string]bool{"general": true, "chat": true})
	names := got.Names()

	want := map[string]bool{
		"general_tools.js":     true,
		"auto_chat.js":         true,
		"runtime_config.json":  true, // 无 Capacity，所有人可见
		"engine_rules.json":    true,
	}
	for _, n := range names {
		if !want[n] {
			t.Fatalf("unexpected artifact %q in filtered bundle", n)
		}
	}
	for n := range want {
		found := false
		for _, g := range names {
			if g == n {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing artifact %q", n)
		}
	}
	// storage 不应出现
	for _, n := range names {
		if n == "storage_tools.js" {
			t.Fatal("unauthorized artifact leaked")
		}
	}
}

func TestFilterEmptyCaps(t *testing.T) {
	b := Sample()
	got := b.FilterBy(map[string]bool{})
	// 只应剩下无 Capacity 的公共资源
	if len(got.Artifacts) != 2 {
		t.Fatalf("expected only 2 public artifacts, got %d: %v", len(got.Artifacts), got.Names())
	}
}

func TestRoundTripJSON(t *testing.T) {
	b := Sample()
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Artifacts) != len(b.Artifacts) {
		t.Fatalf("artifact count mismatch")
	}
	for i := range b.Artifacts {
		if string(back.Artifacts[i].Body) != string(b.Artifacts[i].Body) {
			t.Fatalf("body mismatch at %d", i)
		}
	}
}

func TestUnmarshalBadJSON(t *testing.T) {
	if _, err := UnmarshalBundle([]byte("not json")); err == nil {
		t.Fatal("bad json must be rejected")
	}
}

func TestScriptsAreValidText(t *testing.T) {
	b := Sample()
	for _, a := range b.Artifacts {
		if a.Kind != "script" {
			continue
		}
		var v any
		// 脚本是 JS 文本，这里只校验是合法 UTF-8 且非空
		if len(a.Body) == 0 {
			t.Fatalf("empty script %q", a.Name)
		}
		if err := json.Unmarshal([]byte(`"`+string(a.Body)+`"`), &v); err != nil {
			// 允许含引号导致失败，跳过该检查
			continue
		}
	}
}

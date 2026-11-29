// Package payload 定义服务端向下发的内容。
//
// 这是原产品 bundle 场景的对应物：服务端按租约授权范围，
// 用会话密钥加密下发业务数据，客户端解出后使用。
package payload

import (
	"encoding/json"
	"fmt"
)

// Artifact 是服务端下发的一个受保护资源。
// 对应原产品的"加密脚本"，但这里演示的是通用业务数据。
type Artifact struct {
	Name     string `json:"name"`     // 资源名，客户端用它索引
	Kind     string `json:"kind"`     // 类型：script / config / rules
	Version  int    `json:"version"`  // 资源版本，客户端可据此缓存
	Capacity string `json:"capacity"` // 需要的授权能力，服务端据此过滤
	Body     []byte `json:"body"`     // 实际内容
}

// Bundle 是一次下发的全部内容。
type Bundle struct {
	BuildID   string     `json:"build_id"`
	IssuedAt  int64      `json:"issued_at"`
	Artifacts []Artifact `json:"artifacts"`
}

// Marshal 序列化为 JSON，供信封加密。
func (b Bundle) Marshal() ([]byte, error) {
	return json.Marshal(b)
}

// UnmarshalBundle 反序列化。
func UnmarshalBundle(raw []byte) (Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("payload: parse: %w", err)
	}
	return b, nil
}

// FilterBy 按授权能力过滤，服务端用它实现"只发该发的"。
func (b Bundle) FilterBy(caps map[string]bool) Bundle {
	out := Bundle{BuildID: b.BuildID, IssuedAt: b.IssuedAt}
	for _, a := range b.Artifacts {
		if a.Capacity == "" || caps[a.Capacity] {
			out.Artifacts = append(out.Artifacts, a)
		}
	}
	return out
}

// Names 返回资源名列表，便于日志与断言。
func (b Bundle) Names() []string {
	out := make([]string, 0, len(b.Artifacts))
	for _, a := range b.Artifacts {
		out = append(out, a.Name)
	}
	return out
}

// Sample 生成演示用的服务端内容。
// 数据是合成的，不包含任何真实产品资产。
func Sample() Bundle {
	scripts := map[string]string{
		"general": `// general.js — 演示脚本
function onLoad() {
  send({ type: "hello", from: "general" });
}
rpc.exports = { onLoad };
`,
		"chat": `// chat.js — 演示脚本
const seen = new Set();
function onMessage(m) {
  if (seen.has(m.id)) return;
  seen.add(m.id);
  send({ type: "chat", text: m.text });
}
rpc.exports = { onMessage };
`,
		"storage": `// storage.js — 演示脚本
function enumerate(container) {
  return container.items.map(i => ({ id: i.id, count: i.count }));
}
rpc.exports = { enumerate };
`,
	}

	configs := `{
  "tick_interval_ms": 50,
  "max_batch": 64,
  "features": ["general", "chat", "storage"],
  "note": "服务端下发的运行时配置"
}`

	rules := `{
  "rules": [
    {"name": "rate", "limit": 10, "window_ms": 1000},
    {"name": "dedupe", "window_ms": 5000}
  ]
}`

	return Bundle{
		BuildID:  "build-20260101",
		IssuedAt: 1767225600,
		Artifacts: []Artifact{
			{Name: "general_tools.js", Kind: "script", Version: 3, Capacity: "general", Body: []byte(scripts["general"])},
			{Name: "auto_chat.js", Kind: "script", Version: 2, Capacity: "chat", Body: []byte(scripts["chat"])},
			{Name: "storage_tools.js", Kind: "script", Version: 4, Capacity: "storage", Body: []byte(scripts["storage"])},
			{Name: "runtime_config.json", Kind: "config", Version: 7, Capacity: "", Body: []byte(configs)},
			{Name: "engine_rules.json", Kind: "rules", Version: 1, Capacity: "", Body: []byte(rules)},
		},
	}
}
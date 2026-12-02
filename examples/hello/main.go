// Command hello 演示 A+B 保护的完整运行时流程。
//
// 运行前先用 packer 生成 payload_gen.go：
//
//	go run ./cmd/packer -in examples/hello/payload.txt -out examples/hello/payload_gen.go -go -master <key>
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/AsisYu/go-app/pkg/protect"
	protoa "github.com/AsisYu/go-app/pkg/protect/a"
	"github.com/AsisYu/go-app/pkg/protect/b/b1"
	"github.com/AsisYu/go-app/pkg/protect/b/b2"
	"github.com/AsisYu/go-app/pkg/protect/transport"
)

func main() {
	// 运行时从环境变量取主密钥（生产环境应换成为密钥服务）
	masterB64 := os.Getenv("NVPROTECT_MASTER")
	if masterB64 == "" {
		log.Fatal("请设置 NVPROTECT_MASTER（packer 生成时打印的那个）")
	}
	if err := run(masterB64, Payload(), ProtectionLevel); err != nil {
		log.Fatal(err)
	}
}

func run(masterB64 string, p protect.Payload, level int) error {
	master, err := decodeMasterKey(masterB64)
	if err != nil {
		return err
	}

	src := &transport.StaticSource{Key: master}

	// 按 ProtectionLevel 选择 VM
	var vm protect.VM
	switch level {
	case 0:
		vm = nil
	case 2:
		vm = b2.New()
	default:
		vm = b1.New()
	}

	loader := protect.NewLoader(protect.LoaderConfig{
		Decryptor: protoa.New(),
		KeySource: src,
		VM:        vm,
		Options: protect.Options{
			EnableA:   true,
			EnableB:   level > 0,
			VMLevel:   level,
			VMOpcodes: "nvvm-v1",
			Strict:    true,
		},
	})
	fmt.Printf("[boot] %s\n", loader.Description())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if level > 0 {
		env := &demoEnv{}
		if err := loader.LoadAndRun(ctx, p, env); err != nil {
			return fmt.Errorf("[fail] B 维度执行失败: %w", err)
		}
		fmt.Printf("[B ok] VM 执行完成，调用 %d 次，输出 %d 段\n",
			len(env.calls), len(env.writes))
	} else {
		plain, err := loader.Load(ctx, p)
		if err != nil {
			return fmt.Errorf("[fail] A 维度解密失败: %w", err)
		}
		defer wipeMemory(plain)
		fmt.Printf("[A ok] 解密 %d 字节，keyRef=%q\n", len(plain), p.KeyRef)
		fmt.Printf("[A ok] 内容前 60 字节: %q\n", truncate(plain, 60))
	}

	fmt.Println("[done] 全部保护环节通过")
	return nil
}

type demoEnv struct {
	writes [][]byte
	calls  []string
}

func (e *demoEnv) Call(name string, args []protect.Value) ([]protect.Value, error) {
	e.calls = append(e.calls, name)
	return nil, nil
}
func (e *demoEnv) Write(b []byte) error {
	e.writes = append(e.writes, append([]byte(nil), b...))
	return nil
}
func (e *demoEnv) Now() time.Time { return time.Now() }

func truncate(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

func wipeMemory(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// mustDecodeKey 解析 base64url / base64 / hex 形式的 32 字节主密钥。
func mustDecodeKey(s string) []byte {
	b, err := decodeMasterKey(s)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func decodeMasterKey(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, fmt.Errorf("主密钥格式不正确（需 32 字节 base64url/base64/hex）")
}

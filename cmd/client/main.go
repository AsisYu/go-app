// Command client 演示客户端：验证租约、协商会话密钥、加解密消息。
//
// 客户端全程不持有任何服务端长期密钥。
// 它只有：服务端 Ed25519 公钥（可公开）+ 自己的一次性 X25519 私钥。
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
)

func main() {
	base := flag.String("server", "http://127.0.0.1:8443", "server base url")
	subject := flag.String("subject", "demo-card-key", "凭据（模拟卡密）")
	device := flag.String("device", "device-0001", "设备标识")
	bind := flag.String("bind", "server-a", "绑定的服务器")
	build := flag.String("build", "build-20260101", "构建标识")
	version := flag.String("version", "1.0.0", "客户端版本")
	flag.Parse()

	// 1. 取服务端公钥
	pub := must(httpGetJSON(*base+"/pubkey", nil))
	pubKey := pub["public_key"].(string)
	verifier, err := lease.NewVerifierB64(pubKey)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[1] 服务端公钥: %s...\n", pubKey[:16])

	// 2. 生成本次会话的一次性密钥对 —— 私钥永不出本进程
	pair, err := session.NewEphemeralPair()
	if err != nil {
		log.Fatal(err)
	}
	clientPub := base64.RawURLEncoding.EncodeToString(pair.Public[:])
	fmt.Printf("[2] 客户端临时公钥: %s...\n", clientPub[:16])

	// 3. 请求租约
	reqBody := map[string]any{
		"subject":       *subject,
		"device_id":     *device,
		"bind_server":   *bind,
		"build_id":      *build,
		"client_version": *version,
		"client_pub":    clientPub,
		"capabilities":  []string{"general", "chat"},
	}
	resp, status, err := httpPostJSON(*base+"/issue", reqBody)
	if err != nil {
		log.Fatalf("[3] 请求失败: %v", err)
	}
	if status != http.StatusOK {
		// 服务端明确拒绝了请求（如绑定冲突）。原样上报原因。
		log.Fatalf("[3] 服务端拒绝 (%d): %v", status, resp["error"])
	}

	// 4. 校验租约签名与绑定项 —— 先验签，后使用
	var signed lease.Signed
	raw, _ := json.Marshal(resp["lease"])
	if err := json.Unmarshal(raw, &signed); err != nil {
		log.Fatal(err)
	}
	grant, err := verifier.Verify(signed, lease.Expect{
		DeviceID:      *device,
		BindServer:    *bind,
		BuildID:       *build,
		ClientVersion: *version,
	}, time.Now())
	if err != nil {
		log.Fatalf("[4] 租约校验失败: %v", err)
	}
	fmt.Printf("[4] 租约校验通过: subject=%s... keyver=%d 有效至 %s\n",
		grant.Subject[:12], grant.KeyVersion,
		time.Unix(grant.NotAfter, 0).Format("15:04:05"))

	// 5. 用 ECDH 派生会话密钥（与服务端算出同一个值，未经过网络）
	srvPubRaw, err := base64.RawURLEncoding.DecodeString(grant.EphemeralPub)
	if err != nil {
		log.Fatal(err)
	}
	sessKey, err := session.DeriveSessionDeterministic(pair.Private(), srvPubRaw,
		[]byte("nvjs-session-v1"), "request") // 与服务端约定的固定盐
	if err != nil {
		log.Fatal(err)
	}
	sessKeyB64 := base64.RawURLEncoding.EncodeToString(sessKey)
	fmt.Printf("[5] 会话密钥派生完成: %s...（双方各自算出，未传输）\n", sessKeyB64[:16])

	// 6. 用会话密钥做一次 AEAD 往返，验证互通
	sealer, err := envelope.NewSealer(sessKey)
	if err != nil {
		log.Fatal(err)
	}
	opener, err := envelope.NewOpener(sessKey)
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte(`{"op":"sync","payload":"hello from client"}`)
	now := time.Now().Unix()
	env, err := sealer.SealString(msg, now)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[6] 密文信封: %d bytes\n", len(env))

	back, err := opener.OpenString(env, now)
	if err != nil {
		log.Fatalf("[6] 解密失败: %v", err)
	}
	if !bytes.Equal(back, msg) {
		log.Fatalf("[6] 往返不一致")
	}
	fmt.Printf("[7] 往返一致 ✓\n")

	// 7. 演示防重放：同一信封再解一次必须失败
	if _, err := opener.OpenString(env, now); err == nil {
		log.Fatal("[7] 重放未被拒绝")
	} else {
		fmt.Printf("[8] 重放已被拒绝 ✓ (%v)\n", err)
	}
}

func httpGetJSON(url string, body any) (map[string]any, error) {
	out, _, err := httpPostJSON(url, body)
	return out, err
}

func httpPostJSON(url string, body any) (map[string]any, int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(b)
	}
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	return out, resp.StatusCode, nil
}

func must(v map[string]any, err error) map[string]any {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
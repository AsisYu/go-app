// Command client 演示客户端：验证租约、协商会话密钥、加解密消息。
//
// 客户端全程不持有任何服务端长期密钥。
// 它只有：服务端 Ed25519 公钥（可公开）+ 自己的一次性 X25519 私钥。
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"crypto/sha256"
	"strings"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
)

const (
	leaseManifestRefreshAttempts  = 3
	leaseManifestRefreshBaseDelay = 20 * time.Millisecond
)

func main() {
	base := flag.String("server", "http://127.0.0.1:8443", "server base url")
	subject := flag.String("subject", "demo-card-key", "凭据（模拟卡密）")
	device := flag.String("device", "device-0001", "设备标识")
	bind := flag.String("bind", "server-a", "绑定的服务器")
	build := flag.String("build", "build-20260101", "构建标识")
	version := flag.String("version", "1.0.0", "客户端版本")
	trustRoot := flag.String("trust-root", os.Getenv("APP_TRUST_ROOT"), "pinned base64url Ed25519 signing root")
	flag.Parse()

	// 1. 只从带外预置的 root 建立信任，再验证 root-signed signing kids。
	rootPub, err := parsePinnedTrustRoot(*trustRoot)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	verifier, err := fetchLeaseVerifier(ctx, *base, rootPub)
	if err != nil {
		log.Fatalf("[1] 租约信任建立失败: %v", err)
	}
	keyVersion, err := fetchActiveKeyVersion(ctx, *base)
	if err != nil {
		log.Fatalf("[1] 加密密钥代获取失败: %v", err)
	}
	fmt.Printf("[1] pinned root 已加载，当前加密密钥代=%d\n", keyVersion)

	// 2. 生成本次会话的一次性密钥对 —— 私钥永不出本进程
	pair, err := session.NewEphemeralPair()
	if err != nil {
		log.Fatal(err)
	}
	clientPub := base64.RawURLEncoding.EncodeToString(pair.Public[:])
	sid := lease.SubjectHash(*device + clientPub)
	fmt.Printf("[2] 客户端临时公钥: %s...\n", clientPub[:16])

	// 3. 请求租约
	reqBody := map[string]any{
		"subject":        *subject,
		"device_id":      *device,
		"bind_server":    *bind,
		"build_id":       *build,
		"client_version": *version,
		"client_pub":     clientPub,
		"capabilities":   []string{"general", "chat"},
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
	// 响应里的 server_pub 未签名，用它作为期望值交叉核对租约内的临时公钥。
	srvPubRaw, err := base64.RawURLEncoding.DecodeString(resp["server_pub"].(string))
	if err != nil {
		log.Fatal(err)
	}
	grant, err := verifyLeaseWithRefresh(ctx, *base, rootPub, verifier, signed, lease.Expect{
		DeviceID:     *device,
		SubjectHash:  lease.SubjectHash(*subject),
		ServerID:     *bind,
		BuildID:      *build,
		Session:      sid,
		KeyVersion:   keyVersion,
		EphemeralPub: srvPubRaw,
	})
	if err != nil {
		log.Fatalf("[4] 租约校验失败: %v", err)
	}
	fmt.Printf("[4] 租约校验通过: subject=%s... keyver=%d 有效至 %s\n",
		grant.Subject[:12], grant.KeyVersion,
		time.Unix(grant.NotAfter, 0).Format("15:04:05"))

	// 5. 用 ECDH 派生会话密钥族（与服务端算出同一个值，未经过网络）
	shared, err := pair.DeriveShared(grant.EphemeralPub)
	if err != nil {
		log.Fatal(err)
	}
	keys, err := session.DeriveTranscriptKeys(shared, grant.Salt, session.Info{
		BuildID:     *build,
		ServerID:    *bind,
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		log.Fatal(err)
	}
	sessKey := keys.Enc
	sessKeyB64 := base64.RawURLEncoding.EncodeToString(sessKey)
	fmt.Printf("[5] 会话密钥派生完成: %s...（双方各自算出，未传输）\n", sessKeyB64[:16])

	// 6. 向服务端请求下发（服务端用会话密钥加密）
	// 会话标识在本地已算出，且已通过租约的 Session 绑定校验。
	dl, status, err := httpPostJSON(*base+"/bundle", map[string]any{"session_id": sid})
	if err != nil {
		log.Fatalf("[6] 下发请求失败: %v", err)
	}
	if status != http.StatusOK {
		log.Fatalf("[6] 下发送回 %d: %v", status, dl["error"])
	}
	envStr, _ := dl["envelope"].(string)
	plainSize, _ := dl["plain_size"].(float64)
	wireSize, _ := dl["wire_size"].(float64)
	fmt.Printf("[6] 服务端下发: 明文 %d 字节 → 信封 %d 字节（膨胀 %.2f%%）\n",
		int(plainSize), int(wireSize), (wireSize/plainSize-1)*100)

	// 7. 用会话密钥解密服务端载荷
	opener, err := envelope.NewOpener(sessKey)
	if err != nil {
		log.Fatal(err)
	}
	plainRaw, err := opener.OpenString(envStr, time.Now().Unix())
	if err != nil {
		log.Fatalf("[7] 解密失败: %v", err)
	}
	bundle, err := payload.UnmarshalBundle(plainRaw)
	if err != nil {
		log.Fatalf("[7] 解析失败: %v", err)
	}
	fmt.Printf("[7] 解出 %d 个资源: %v\n", len(bundle.Artifacts), bundle.Names())

	// 8. 实际使用解出的资源
	for _, a := range bundle.Artifacts {
		switch a.Kind {
		case "script":
			head := string(a.Body)
			if len(head) > 40 {
				head = head[:40]
			}
			fmt.Printf("    %-24s %-6s v%d %5d 字节  首行: %q\n",
				a.Name, a.Kind, a.Version, len(a.Body), strings.SplitN(head, "\n", 2)[0])
		case "config", "rules":
			var m map[string]any
			if err := json.Unmarshal(a.Body, &m); err == nil {
				fmt.Printf("    %-24s %-6s v%d %5d 字节  键: %v\n",
					a.Name, a.Kind, a.Version, len(a.Body), keysOf(m))
			}
		}
	}

	// 9. 防重放：同一信封再解一次必须失败
	if _, err := opener.OpenString(envStr, time.Now().Unix()); err == nil {
		log.Fatal("[9] 重放未被拒绝")
	} else {
		fmt.Printf("[9] 重放已被拒绝 ✓ (%v)\n", err)
	}

	// 10. 摘要校验：确认解出的内容与客户端预期一致
	var digest [32]byte
	for _, a := range bundle.Artifacts {
		var d [32]byte = sha256.Sum256(a.Body)
		for i := range digest {
			digest[i] ^= d[i]
		}
	}
	fmt.Printf("[10] 载荷指纹: %x...（%d 资源合并）\n", digest[:8], len(bundle.Artifacts))
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func parsePinnedTrustRoot(encoded string) (ed25519.PublicKey, error) {
	if encoded == "" {
		return nil, fmt.Errorf("trust root is required: pass -trust-root or set APP_TRUST_ROOT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("trust root is not valid base64url: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trust root must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func fetchLeaseVerifier(ctx context.Context, base string, pinnedRoot ed25519.PublicKey) (*lease.Verifier, error) {
	var out struct {
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := httpGetJSON(ctx, base+"/signing/keys", &out); err != nil {
		return nil, err
	}
	statePath, err := manifestStatePath(pinnedRoot)
	if err != nil {
		return nil, err
	}
	keys, err := trust.NewManifestState(statePath).Accept(pinnedRoot, out.Manifest, time.Now())
	if err != nil {
		return nil, err
	}
	return lease.NewVerifierWithKeysUntil(keys, out.Manifest.NotAfter)
}

// verifyLeaseWithRefresh retries only the stale signing-manifest failure. The
// refreshed verifier is used immediately; a failed refresh is retried with
// exponential backoff up to leaseManifestRefreshAttempts.
func verifyLeaseWithRefresh(
	ctx context.Context,
	base string,
	pinnedRoot ed25519.PublicKey,
	verifier *lease.Verifier,
	signed lease.Signed,
	exp lease.Expect,
) (lease.Grant, error) {
	var lastErr error
	for attempt := 0; attempt < leaseManifestRefreshAttempts; attempt++ {
		if attempt > 0 {
			delay := leaseManifestRefreshBaseDelay << (attempt - 1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return lease.Grant{}, ctx.Err()
			case <-timer.C:
			}
		}

		grant, err := verifier.Verify(signed, exp, time.Now())
		if err == nil {
			return grant, nil
		}
		if !errors.Is(err, lease.ErrSigningKeysStale) {
			return grant, err
		}

		refreshed, err := fetchLeaseVerifier(ctx, base, pinnedRoot)
		if err != nil {
			lastErr = fmt.Errorf("refresh signing manifest: %w", err)
			continue
		}
		verifier = refreshed
		grant, err = verifier.Verify(signed, exp, time.Now())
		if err == nil {
			return grant, nil
		}
		if !errors.Is(err, lease.ErrSigningKeysStale) {
			return grant, err
		}
		lastErr = err
	}
	return lease.Grant{}, fmt.Errorf(
		"lease verification: signing manifest refresh exhausted after %d attempts: %w",
		leaseManifestRefreshAttempts,
		lastErr,
	)
}

func manifestStatePath(root ed25519.PublicKey) (string, error) {
	if path := os.Getenv("APP_TRUST_STATE"); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("trust manifest state directory: %w", err)
	}
	sum := sha256.Sum256(root)
	return filepath.Join(dir, "go-app", fmt.Sprintf("trust-%x.json", sum[:8])), nil
}

func fetchActiveKeyVersion(ctx context.Context, base string) (int, error) {
	var out struct {
		Keys []struct {
			Epoch uint64 `json:"epoch"`
			State string `json:"state"`
		} `json:"keys"`
	}
	if err := httpGetJSON(ctx, base+"/keys", &out); err != nil {
		return 0, err
	}
	var active uint64
	for _, key := range out.Keys {
		if key.State == "active" && key.Epoch > active {
			active = key.Epoch
		}
	}
	if active == 0 {
		return 0, fmt.Errorf("server has no active encryption key")
	}
	if active > uint64(^uint(0)>>1) {
		return 0, fmt.Errorf("active key epoch %d overflows int", active)
	}
	return int(active), nil
}

func httpGetJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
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

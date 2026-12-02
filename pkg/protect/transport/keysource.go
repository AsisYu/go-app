// Package transport 实现 protect.KeySource 的网络版本。
//
// 设计要点：
//   - 密钥请求绑定载荷的 KeyRef 与 Nonce，防止拿别人的载荷换取密钥
//   - 支持超时、重试与降级（失败时不静默继续，由 Loader 决定策略）
//   - 不缓存密钥（缓存会把密钥留在内存更久，违背「取用后即弃」）
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/AsisYu/go-app/pkg/protect"
)

// HTTPSource 通过 HTTPS 向密钥服务请求载荷密钥。
type HTTPSource struct {
	// Endpoint 是密钥服务地址，如 https://key.example.com/api/v1/key
	Endpoint string
	// Client 可注入自定义 HTTP 客户端（TLS 配置、代理、超时）。
	Client *http.Client
	// DeviceID 标识调用方，服务端据此做授权与限流。
	DeviceID string
	// BuildID 标识客户端版本，服务端可据此拒绝过期版本。
	BuildID string
	// Retries 是失败重试次数（不含首次）。
	Retries int
	// Backoff 是重试间隔基数，按指数增长。
	Backoff time.Duration
}

// NewHTTPSource 创建默认配置的密钥源。
func NewHTTPSource(endpoint, deviceID, buildID string) *HTTPSource {
	return &HTTPSource{
		Endpoint: endpoint,
		Client: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
			},
		},
		DeviceID: deviceID,
		BuildID:  buildID,
		Retries:  2,
		Backoff:  300 * time.Millisecond,
	}
}

// Name 实现 protect.KeySource。
func (s *HTTPSource) Name() string { return "https/v1" }

type keyReq struct {
	KeyRef   string `json:"key_ref"`
	Nonce    string `json:"nonce"`
	DeviceID string `json:"device_id"`
	BuildID  string `json:"build_id"`
}

type keyResp struct {
	Key      string `json:"key"` // base64url 编码的 32 字节主密钥
	NotAfter int64  `json:"not_after"`
	Error    string `json:"error"`
}

// Fetch 实现 protect.KeySource。
func (s *HTTPSource) Fetch(ctx context.Context, p protect.Payload) ([]byte, error) {
	if s.Endpoint == "" {
		return nil, fmt.Errorf("%w: empty endpoint", protect.ErrKeyUnavailable)
	}
	body, err := json.Marshal(keyReq{
		KeyRef:   p.KeyRef,
		Nonce:    base64.RawURLEncoding.EncodeToString(p.Nonce),
		DeviceID: s.DeviceID,
		BuildID:  s.BuildID,
	})
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 0; attempt <= s.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(s.Backoff * time.Duration(1<<(attempt-1))):
			}
		}
		key, err := s.once(ctx, body)
		if err == nil {
			return key, nil
		}
		lastErr = err
		// 授权被拒是终态，不重试
		if errors.Is(err, protect.ErrKeyDenied) || errors.Is(err, protect.ErrLicenseExpired) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %v", protect.ErrKeyUnavailable, lastErr)
}

func (s *HTTPSource) once(ctx context.Context, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return nil, err
	}
	var kr keyResp
	_ = json.Unmarshal(raw, &kr)

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%w: %s", protect.ErrKeyDenied, kr.Error)
	case http.StatusPaymentRequired, http.StatusGone:
		return nil, fmt.Errorf("%w: %s", protect.ErrLicenseExpired, kr.Error)
	default:
		return nil, fmt.Errorf("key service status %d: %s", resp.StatusCode, kr.Error)
	}

	key, err := base64.RawURLEncoding.DecodeString(kr.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: key decode: %v", protect.ErrKeyUnavailable, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: key length %d", protect.ErrKeyUnavailable, len(key))
	}
	if kr.NotAfter > 0 && time.Now().Unix() > kr.NotAfter {
		return nil, fmt.Errorf("%w: key expired", protect.ErrLicenseExpired)
	}
	return key, nil
}

// StaticSource 是离线/测试用密钥源。生产环境不应使用。
type StaticSource struct {
	Key []byte
}

// Name 实现 protect.KeySource。
func (s *StaticSource) Name() string { return "static/test-only" }

// Fetch 实现 protect.KeySource。
func (s *StaticSource) Fetch(ctx context.Context, p protect.Payload) ([]byte, error) {
	if len(s.Key) != 32 {
		return nil, fmt.Errorf("%w: static key must be 32 bytes", protect.ErrKeyUnavailable)
	}
	return append([]byte(nil), s.Key...), nil
}

var (
	_ protect.KeySource = (*HTTPSource)(nil)
	_ protect.KeySource = (*StaticSource)(nil)
)

package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProgramKeyRequiresAdminToken(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	masterB64 := base64.RawURLEncoding.EncodeToString(master)
	s := &server{
		master:     master,
		adminToken: "test-admin-token",
		issued:     map[string]issuedProgram{},
	}

	// 未授权请求必须 401，且响应体绝不包含密钥本体。
	req := httptest.NewRequest(http.MethodPost, "/program/key",
		strings.NewReader(`{"payload":"x","key_ref":"y"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleProgramKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized /program/key status = %d, want 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), masterB64) {
		t.Fatal("unauthorized response must not return key material")
	}
}

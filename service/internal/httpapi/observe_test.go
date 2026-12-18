package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 2026-12-04：线上 500 全静默导致定位困难，这里守住三条：
// request_id 一定回给客户端、5xx 一定进日志、panic 一定不裸崩。
func TestObserveSetsRequestIDAndLogs5xx(t *testing.T) {
	var buf strings.Builder
	srv := &Server{Logger: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}

	h := srv.observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", "internal error")
	}))

	req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/sync/ops", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	id := rec.Header().Get("X-LKV-Request-Id")
	if len(id) == 0 {
		t.Fatal("missing X-LKV-Request-Id header")
	}
	logs := buf.String()
	if !strings.Contains(logs, "\"level\":\"ERROR\"") || !strings.Contains(logs, id) {
		t.Fatalf("5xx not logged with request id: %s", logs)
	}
	if !strings.Contains(logs, "/vault/api/v1/sync/ops") {
		t.Fatalf("5xx log missing path: %s", logs)
	}
}

func TestObserveRecoversPanic(t *testing.T) {
	var buf strings.Builder
	srv := &Server{Logger: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	h := srv.observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vault/api/v1/items/x", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("panic body not json envelope: %s", body)
	}
	if envelope.Error.Code != "INTERNAL" {
		t.Fatalf("panic code = %q", envelope.Error.Code)
	}
	// 不得把 panic 详情泄露给客户端
	if strings.Contains(string(body), "boom") {
		t.Fatalf("panic detail leaked to client: %s", body)
	}
	if !strings.Contains(buf.String(), "boom") {
		t.Fatal("panic detail should be in logs")
	}
}

// 5xx 之外的正常响应不该刷 ERROR 日志。
func TestObserveDoesNotLogErrorForSuccess(t *testing.T) {
	var buf strings.Builder
	srv := &Server{Logger: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	h := srv.observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vault/healthz", nil))
	if strings.Contains(buf.String(), "ERROR") {
		t.Fatalf("success should not log ERROR: %s", buf.String())
	}
}

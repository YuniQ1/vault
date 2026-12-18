package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientWriteVersionGate(t *testing.T) {
	t.Setenv("VAULT_MIN_WRITE_CLIENT_VERSION", "0.3.0")
	cases := []struct {
		version string
		want    bool
	}{
		{"", false},
		{"0.2.7", false},
		{"0.3.0", true},
		{"0.3.1", true},
		{"0.4.0", true},
		{"1.0.0", true},
		{"bad", false},
	}
	for _, tt := range cases {
		req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/sync/ops", strings.NewReader(`{"ops":[]}`))
		req.Header.Set("X-LKV-Client-Version", tt.version)
		if got := clientWriteAllowed(req); got != tt.want {
			t.Fatalf("version %q: got %v want %v", tt.version, got, tt.want)
		}
	}
}

func TestClientVersionGateDefaultsOff(t *testing.T) {
	t.Setenv("VAULT_MIN_WRITE_CLIENT_VERSION", "")
	req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/sync/ops", nil)
	if !clientWriteAllowed(req) {
		t.Fatal("unset minimum must preserve old clients")
	}
}

func TestOldClientWriteGets426BeforeStore(t *testing.T) {
	t.Setenv("VAULT_MIN_WRITE_CLIENT_VERSION", "0.3.0")
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/sync/ops", strings.NewReader(`{"ops":[]}`))
	req.Header.Set("X-LKV-Client-Version", "0.2.7")
	rec := httptest.NewRecorder()
	s.handleOps(rec, req, devCtx{})
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "CLIENT_UPGRADE_REQUIRED") || strings.Contains(rec.Body.String(), "secret_ct") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

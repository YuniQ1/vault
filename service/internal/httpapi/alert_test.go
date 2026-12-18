package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInternalAlertRequiresDedicatedToken(t *testing.T) {
	s := &Server{}
	called := false
	h := s.internalAlert(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})

	t.Run("未配置令牌时默认关闭", func(t *testing.T) {
		t.Setenv("LKV_ALERT_TOKEN", "")
		called = false
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodGet, "/vault/api/internal/alert/at-risk", nil))
		if rr.Code != http.StatusServiceUnavailable || called {
			t.Fatalf("got status=%d called=%v", rr.Code, called)
		}
	})

	t.Run("缺失或错误令牌拒绝", func(t *testing.T) {
		t.Setenv("LKV_ALERT_TOKEN", "test-internal-token")
		for _, authorization := range []string{"", "Bearer wrong"} {
			called = false
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/vault/api/internal/alert/at-risk", nil)
			req.Header.Set("Authorization", authorization)
			h(rr, req)
			if rr.Code != http.StatusUnauthorized || called {
				t.Fatalf("authorization=%q status=%d called=%v", authorization, rr.Code, called)
			}
		}
	})

	t.Run("正确令牌放行", func(t *testing.T) {
		t.Setenv("LKV_ALERT_TOKEN", "test-internal-token")
		called = false
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/vault/api/internal/alert/at-risk", nil)
		req.Header.Set("Authorization", "Bearer test-internal-token")
		h(rr, req)
		if rr.Code != http.StatusNoContent || !called {
			t.Fatalf("got status=%d called=%v", rr.Code, called)
		}
	})
}

func TestAlertInputValidationDoesNotTouchStore(t *testing.T) {
	s := &Server{}
	rr := httptest.NewRecorder()
	s.handleAtRiskAccounts(rr, httptest.NewRequest(http.MethodGet, "/vault/api/internal/alert/at-risk?min_alert_interval=0s", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("non-positive interval got %d", rr.Code)
	}

	rr = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/vault/api/internal/alert/record", strings.NewReader(`{"account_id":"11111111-1111-1111-1111-111111111111","alert_type":"unknown"}`))
	s.handleRecordAlertSent(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown alert type got %d", rr.Code)
	}
}

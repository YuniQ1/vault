package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/YuniQ1/vault/service/internal/store"
)

func TestBFFAllowedPaths(t *testing.T) {
	allowed := []struct{ method, path string }{
		{http.MethodGet, "/vault/api/v1/audit"},
		{http.MethodGet, "/vault/api/v1/audit/export"},
		{http.MethodGet, "/vault/api/v1/devices"},
		{http.MethodPost, "/vault/api/v1/devices/lock-all"},
		{http.MethodDelete, "/vault/api/v1/devices/0123456789abcdef0123456789abcdef"},
		{http.MethodGet, "/vault/api/v1/changes"},
		{http.MethodDelete, "/vault/api/v1/account"},
	}
	for _, c := range allowed {
		if !bffAllowed(c.method, c.path) {
			t.Errorf("want allowed: %s %s", c.method, c.path)
		}
	}
	denied := []struct{ method, path string }{
		{http.MethodGet, "/vault/api/v1/keys"},            // Web 不提供解密，不能拿密钥包装
		{http.MethodGet, "/vault/api/v1/sync/snapshot"},   // 含条目密文
		{http.MethodGet, "/vault/api/v1/sync"},            // 增量同步含 secret_ct
		{http.MethodPost, "/vault/api/v1/sync/ops"},       // 写入同步
		{http.MethodGet, "/vault/api/v1/items/0123"},      // 单品密文
		{http.MethodPost, "/vault/api/v1/keys/bootstrap"}, // 引导密钥
		{http.MethodPost, "/vault/api/v1/audit/events"},   // 审计写入
		{http.MethodGet, "/vault/api/v1/devices/grants/x"},
		{http.MethodPost, "/vault/api/v1/devices/enroll"},
		{http.MethodDelete, "/vault/api/v1/devices/"},
		{http.MethodDelete, "/vault/api/v1/devices/abc/complete"},
		{http.MethodGet, "/vault/api/v1/account/state"},
	}
	for _, c := range denied {
		if bffAllowed(c.method, c.path) {
			t.Errorf("want denied: %s %s", c.method, c.path)
		}
	}
}

func TestItemJSONBFFOmitsSecret(t *testing.T) {
	it := store.Item{ID: []byte("0123456789abcdef"), Rev: 3, MetaCT: []byte("meta"), SecretCT: []byte("secret")}
	withSecret := itemJSON(it, true)
	if _, ok := withSecret["secret_ct"]; !ok {
		t.Fatal("device response should include secret_ct")
	}
	withoutSecret := itemJSON(it, false)
	if _, ok := withoutSecret["secret_ct"]; ok {
		t.Fatalf("BFF response must not include secret_ct: %#v", withoutSecret)
	}
	if withoutSecret["meta_ct"] != b64(it.MetaCT) {
		t.Fatal("BFF response should keep meta_ct")
	}
}

func bffSignedRequest(t *testing.T, secret, method, path string) *http.Request {
	t.Helper()
	acct := "acct"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(acct + "\n" + ts))
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-LKV-BFF-Account", acct)
	req.Header.Set("X-LKV-BFF-Timestamp", ts)
	req.Header.Set("X-LKV-BFF-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return req
}

func TestBFFMiddlewareRejectsNonWhitelisted(t *testing.T) {
	secret := "test-secret"
	t.Setenv("LKV_WEB_BFF_SECRET", secret)
	t.Setenv("LKV_DEV_AUTH", "0")
	s := &Server{}
	called := false
	h := s.dev(func(w http.ResponseWriter, r *http.Request, c devCtx) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	for _, path := range []string{
		"/vault/api/v1/keys",
		"/vault/api/v1/sync/snapshot",
		"/vault/api/v1/sync/ops",
	} {
		rr := httptest.NewRecorder()
		h(rr, bffSignedRequest(t, secret, http.MethodGet, path))
		if rr.Code != http.StatusForbidden || called {
			t.Fatalf("want 403 for BFF %s, got %d called=%v", path, rr.Code, called)
		}
	}

	rr := httptest.NewRecorder()
	h(rr, bffSignedRequest(t, secret, http.MethodGet, "/vault/api/v1/changes"))
	if rr.Code != http.StatusOK || !called {
		t.Fatalf("want 200 for BFF changes, got %d called=%v", rr.Code, called)
	}
}

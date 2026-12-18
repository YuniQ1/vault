package main

import (
	"net/http/httptest"
	"testing"
)

func TestBFFProxyAllowed(t *testing.T) {
	allowed := []struct{ method, rest string }{
		{"GET", "/v1/audit"},
		{"GET", "/v1/audit/export"},
		{"GET", "/v1/devices"},
		{"POST", "/v1/devices/lock-all"},
		{"DELETE", "/v1/devices/0123456789abcdef0123456789abcdef"},
		{"GET", "/v1/changes"},
		{"DELETE", "/v1/account"},
	}
	for _, c := range allowed {
		if !bffProxyAllowed(c.method, c.rest) {
			t.Errorf("want allowed: %s %s", c.method, c.rest)
		}
	}
	denied := []struct{ method, rest string }{
		{"GET", "/v1/keys"},          // Web 不接触任何密钥包装
		{"GET", "/v1/sync/snapshot"}, // 含条目密文
		{"GET", "/v1/sync"},
		{"POST", "/v1/sync/ops"},
		{"GET", "/v1/items/0123"},
		{"POST", "/v1/keys/bootstrap"},
		{"POST", "/v1/audit/events"},
		{"GET", "/v1/devices/grants/x"},
		{"POST", "/v1/devices/enroll"},
		{"DELETE", "/v1/devices/"},
		{"DELETE", "/v1/devices/abc/complete"},
		{"GET", "/v1/account/state"},
	}
	for _, c := range denied {
		if bffProxyAllowed(c.method, c.rest) {
			t.Errorf("want denied: %s %s", c.method, c.rest)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string
		want   bool
	}{
		{"无 Origin", "", "linkee.top", true},
		{"同源", "https://linkee.top", "linkee.top", true},
		{"同源带端口", "https://linkee.top:443", "linkee.top:443", true},
		{"跨站", "https://evil.example", "linkee.top", false},
		{"非法 Origin", "://bad", "linkee.top", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/vault/bffapi/v1/keys", nil)
		req.Host = c.host
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		if got := sameOrigin(req); got != c.want {
			t.Errorf("%s: want %v, got %v", c.name, c.want, got)
		}
	}
}

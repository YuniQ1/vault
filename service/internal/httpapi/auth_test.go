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
)

func TestDevMissingHeadersIs401(t *testing.T) {
	t.Setenv("LKV_DEV_AUTH", "1")
	t.Setenv("LKV_WEB_BFF_SECRET", "")
	s := &Server{}
	called := false
	h := s.dev(func(w http.ResponseWriter, r *http.Request, c devCtx) { called = true })
	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(http.MethodGet, "/vault/api/v1/devices", nil))
	if rr.Code != http.StatusUnauthorized || called {
		t.Fatalf("want 401, got %d called=%v", rr.Code, called)
	}
}

func TestBFFForgedSignatureRejected(t *testing.T) {
	t.Setenv("LKV_DEV_AUTH", "0")
	t.Setenv("LKV_WEB_BFF_SECRET", "test-secret")
	s := &Server{}
	called := false
	h := s.dev(func(w http.ResponseWriter, r *http.Request, c devCtx) { called = true })
	req := httptest.NewRequest(http.MethodGet, "/vault/api/v1/keys", nil)
	req.Header.Set("X-LKV-BFF-Account", "acct")
	req.Header.Set("X-LKV-BFF-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-LKV-BFF-Signature", base64.StdEncoding.EncodeToString([]byte("forged")))
	rr := httptest.NewRecorder()
	h(rr, req)
	if rr.Code != http.StatusUnauthorized || called {
		t.Fatalf("want 401, got %d called=%v", rr.Code, called)
	}
}

func TestBFFValidSignaturePasses(t *testing.T) {
	t.Setenv("LKV_DEV_AUTH", "0")
	secret := "test-secret"
	t.Setenv("LKV_WEB_BFF_SECRET", secret)
	s := &Server{}
	var got devCtx
	h := s.dev(func(w http.ResponseWriter, r *http.Request, c devCtx) {
		got = c
		w.WriteHeader(http.StatusOK)
	})
	acct := "acct"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(acct + "\n" + ts))
	req := httptest.NewRequest(http.MethodGet, "/vault/api/v1/changes", nil)
	req.Header.Set("X-LKV-BFF-Account", acct)
	req.Header.Set("X-LKV-BFF-Timestamp", ts)
	req.Header.Set("X-LKV-BFF-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	rr := httptest.NewRecorder()
	h(rr, req)
	if rr.Code != http.StatusOK || !got.bff || got.accountID != acct {
		t.Fatalf("want bff pass, got %d ctx=%+v", rr.Code, got)
	}
}

func TestBFFExpiredTimestampRejected(t *testing.T) {
	secret := "test-secret"
	t.Setenv("LKV_WEB_BFF_SECRET", secret)
	acct := "acct"
	ts := strconv.FormatInt(time.Now().Add(-5*time.Minute).Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(acct + "\n" + ts))
	req := httptest.NewRequest(http.MethodGet, "/vault/api/v1/keys", nil)
	req.Header.Set("X-LKV-BFF-Account", acct)
	req.Header.Set("X-LKV-BFF-Timestamp", ts)
	req.Header.Set("X-LKV-BFF-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	if verifyBFF(secret, acct, ts, req.Header.Get("X-LKV-BFF-Signature")) {
		t.Fatal("expired timestamp should not verify")
	}
}

func TestBFFFutureTimestampRejected(t *testing.T) {
	secret := "test-secret"
	t.Setenv("LKV_WEB_BFF_SECRET", secret)
	acct := "acct"
	ts := strconv.FormatInt(time.Now().Add(5*time.Minute).Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(acct + "\n" + ts))
	if verifyBFF(secret, acct, ts, base64.StdEncoding.EncodeToString(mac.Sum(nil))) {
		t.Fatal("future timestamp should not verify")
	}
}

func TestBFFSignatureForOtherAccountRejected(t *testing.T) {
	secret := "test-secret"
	acct := "acct"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("other\n" + ts))
	if verifyBFF(secret, acct, ts, base64.StdEncoding.EncodeToString(mac.Sum(nil))) {
		t.Fatal("signature for other account should not verify")
	}
}

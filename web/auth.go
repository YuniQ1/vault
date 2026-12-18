// Web 第一方 BFF：OIDC 授权码 + PKCE，会话 Cookie，代理到 vault-service。
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type webAuth struct {
	issuer   string
	clientID string
	redirect string
	vaultAPI string
	bffKey   string
	key      []byte
	mu       sync.Mutex
	http     *http.Client
}

type session struct {
	Account string `json:"account"`
	Access  string `json:"access"`
	Refresh string `json:"refresh"`
	Exp     int64  `json:"exp"`
}

type oauthState struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
	Redirect string `json:"redirect"`
}

const (
	sessionCookie = "lkv_web_session"
	stateCookie   = "lkv_web_oauth"
)

func newWebAuth() *webAuth {
	key := []byte(os.Getenv("LKV_WEB_SESSION_KEY"))
	if len(key) != 32 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	issuer := strings.TrimRight(envOr("LKV_WEB_ISSUER", "https://linkee.top/auth"), "/")
	return &webAuth{
		issuer:   issuer,
		clientID: os.Getenv("LKV_WEB_CLIENT_ID"),
		redirect: envOr("LKV_WEB_REDIRECT", "https://linkee.top/vault/auth/callback"),
		vaultAPI: strings.TrimRight(envOr("LKV_VAULT_API", "http://127.0.0.1:8080"), "/"),
		bffKey:   os.Getenv("LKV_WEB_BFF_SECRET"),
		key:      key,
		http:     &http.Client{Timeout: 15 * time.Second},
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *webAuth) seal(v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(a.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, nil)), nil
}

func (a *webAuth) open(raw string, v any) error {
	buf, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(a.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(buf) < gcm.NonceSize() {
		return errors.New("short cookie")
	}
	plain, err := gcm.Open(nil, buf[:gcm.NonceSize()], buf[gcm.NonceSize():], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

func (a *webAuth) setCookie(w http.ResponseWriter, name, val string, maxAge int, path string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: val, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: os.Getenv("LKV_WEB_INSECURE_COOKIES") != "1", SameSite: http.SameSiteLaxMode,
	})
}

func (a *webAuth) loadSession(r *http.Request) (*session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, err
	}
	var s session
	if err := a.open(c.Value, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (a *webAuth) login(w http.ResponseWriter, r *http.Request) {
	clientID := a.clientID
	if clientID == "" {
		id, err := a.registerClient(r)
		if err != nil {
			http.Error(w, "OIDC 客户端注册失败", http.StatusBadGateway)
			slog.Error("dcr failed", "err", err)
			return
		}
		clientID = id
	}
	state, verifier := randB64(24), randB64(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	sealed, err := a.seal(oauthState{State: state, Verifier: verifier})
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, stateCookie, sealed, 600, "/vault/auth")
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {a.redirect},
		"scope":                 {"openid profile offline_access"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, a.issuer+"/oauth2/authorize?"+q.Encode(), http.StatusFound)
}

func (a *webAuth) registerClient(r *http.Request) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clientID != "" {
		return a.clientID, nil
	}
	body := map[string]any{
		"client_name":                "linkee-vault-web",
		"redirect_uris":              []string{a.redirect},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	}
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, a.issuer+"/oauth2/register", strings.NewReader(string(buf)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("DCR %d: %s", resp.StatusCode, msg)
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.ClientID == "" {
		return "", errors.New("DCR 响应缺少 client_id")
	}
	a.clientID = out.ClientID
	slog.Info("web DCR registered", "client_id", out.ClientID)
	return out.ClientID, nil
}

func (a *webAuth) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		http.Error(w, "登录失败："+e, http.StatusBadRequest)
		return
	}
	c, err := r.Cookie(stateCookie)
	if err != nil {
		http.Error(w, "缺少登录状态", http.StatusBadRequest)
		return
	}
	var st oauthState
	if err := a.open(c.Value, &st); err != nil || st.State != q.Get("state") {
		http.Error(w, "登录状态无效", http.StatusBadRequest)
		return
	}
	a.setCookie(w, stateCookie, "", -1, "/vault/auth")
	token, err := a.exchange(r, q.Get("code"), st.Verifier)
	if err != nil {
		http.Error(w, "换取令牌失败", http.StatusBadGateway)
		slog.Error("token exchange failed", "err", err)
		return
	}
	account, err := jwtSub(token.Access)
	if err != nil {
		http.Error(w, "令牌缺少 sub", http.StatusBadGateway)
		return
	}
	sess := session{Account: account, Access: token.Access, Refresh: token.Refresh, Exp: time.Now().Unix() + token.ExpiresIn}
	if raw, err := a.seal(sess); err == nil {
		a.setCookie(w, sessionCookie, raw, 8*3600, "/vault")
	}
	http.Redirect(w, r, "/vault/", http.StatusFound)
}

type tokenResp struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token"`
	ExpiresIn int64  `json:"expires_in"`
}

func (a *webAuth) exchange(r *http.Request, code, verifier string) (*tokenResp, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.redirect},
		"client_id":     {a.clientID},
		"code_verifier": {verifier},
	}
	return a.tokenRequest(r, form)
}

func (a *webAuth) refresh(r *http.Request, refresh string) (*tokenResp, error) {
	return a.tokenRequest(r, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {a.clientID},
	})
}

func (a *webAuth) tokenRequest(r *http.Request, form url.Values) (*tokenResp, error) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, a.issuer+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("token %d: %s", resp.StatusCode, msg)
	}
	var t tokenResp
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return nil, err
	}
	return &t, nil
}

func jwtSub(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", errors.New("bad jwt")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Sub == "" {
		return "", errors.New("no sub")
	}
	return c.Sub, nil
}

func (a *webAuth) diag(w http.ResponseWriter, r *http.Request) {
	// 仅在显式开启调试时暴露内部配置；生产默认 404，避免公网探测内部域名/密钥配置。
	if os.Getenv("LKV_WEB_DEBUG") != "1" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": a.issuer, "client_id": a.clientID, "vault_api": a.vaultAPI,
		"bff_configured": a.bffKey != "", "session_key_len": len(a.key),
	})
}

func (a *webAuth) me(w http.ResponseWriter, r *http.Request) {
	s, err := a.current(r)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"account":%q,"expires_at":%d}`, s.Account, s.Exp)
}

func (a *webAuth) current(r *http.Request) (*session, error) {
	s, err := a.loadSession(r)
	if err != nil {
		return nil, err
	}
	if s.Exp > time.Now().Unix()+60 {
		return s, nil
	}
	if s.Refresh == "" {
		return nil, errors.New("expired")
	}
	t, err := a.refresh(r, s.Refresh)
	if err != nil {
		return nil, err
	}
	s.Access, s.Refresh, s.Exp = t.Access, t.Refresh, time.Now().Unix()+t.ExpiresIn
	return s, nil
}

func (a *webAuth) logout(w http.ResponseWriter, r *http.Request) {
	a.setCookie(w, sessionCookie, "", -1, "/vault")
	http.Redirect(w, r, "/vault/", http.StatusFound)
}

// bffProxyAllowed 是 Web BFF 的代理白名单（与 vault-service 侧 bffAllowed 对齐）。
// 2026-10-22 起 Web 不提供解密，因此不代理 /keys、/sync/snapshot 等任何密钥/密文接口。
func bffProxyAllowed(method, rest string) bool {
	switch {
	case method == http.MethodGet && rest == "/v1/audit":
		return true
	case method == http.MethodGet && rest == "/v1/audit/export":
		return true
	case method == http.MethodGet && rest == "/v1/devices":
		return true
	case method == http.MethodPost && rest == "/v1/devices/lock-all":
		return true
	case method == http.MethodDelete && strings.HasPrefix(rest, "/v1/devices/"):
		id := strings.TrimPrefix(rest, "/v1/devices/")
		return id != "" && !strings.Contains(id, "/")
	case method == http.MethodGet && rest == "/v1/changes":
		return true
	case method == http.MethodGet && rest == "/v1/items/search":
		return true
	case method == http.MethodGet && rest == "/v1/credentials/secure":
		return true
	case method == http.MethodDelete && rest == "/v1/account":
		return true
	}
	return false
}

// sameOrigin 做最小 CSRF 防线：浏览器带 Origin 时必须与当前 Host 同源。
// 无 Origin（同源 GET、非浏览器客户端）不拦截，兼容现有调用。
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (a *webAuth) proxy(w http.ResponseWriter, r *http.Request) {
	s, err := a.current(r)
	if err != nil {
		http.Error(w, "未登录", http.StatusUnauthorized)
		return
	}
	if a.bffKey == "" {
		http.Error(w, "BFF 未配置", http.StatusServiceUnavailable)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "跨站请求被拒绝", http.StatusForbidden)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/vault/bffapi")
	if !bffProxyAllowed(r.Method, rest) {
		http.Error(w, "接口不允许", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	target := a.vaultAPI + "/vault/api" + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, strings.NewReader(string(body)))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(a.bffKey))
	mac.Write([]byte(s.Account + "\n" + ts))
	req.Header.Set("X-LKV-BFF-Account", s.Account)
	req.Header.Set("X-LKV-BFF-Timestamp", ts)
	req.Header.Set("X-LKV-BFF-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	resp, err := a.http.Do(req)
	if err != nil {
		slog.Error("bff proxy failed", "err", err)
		http.Error(w, "后端不可用", http.StatusBadGateway)
		return
	}
	slog.Info("bff proxy", "account", s.Account, "status", resp.StatusCode, "target", target)
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// 仅本地开发：LKV_WEB_DEV_AUTH=1 时直接注入账户会话（生产禁止）。
func (a *webAuth) devLogin(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("LKV_WEB_DEV_AUTH") != "1" {
		http.NotFound(w, r)
		return
	}
	acct := r.URL.Query().Get("account")
	if acct == "" {
		http.Error(w, "account required", http.StatusBadRequest)
		return
	}
	raw, _ := a.seal(session{Account: acct, Exp: time.Now().Unix() + 3600})
	a.setCookie(w, sessionCookie, raw, 3600, "/vault")
	http.Redirect(w, r, "/vault/", http.StatusFound)
}

// 供测试/调试：BFF 签名。
func bffSign(secret, account, ts string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(account + "\n" + ts))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

var _ = hex.EncodeToString

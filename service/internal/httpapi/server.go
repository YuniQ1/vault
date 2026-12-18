// Package httpapi 提供 /vault/api/v1 的 HTTP 接口（M2：dev auth + keys/sync）。
package httpapi

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/YuniQ1/vault/service/internal/auth"
	"github.com/YuniQ1/vault/service/internal/store"
)

// Server 持有依赖。
type Server struct {
	Store    *store.Store
	Verifier *auth.Verifier
	nonces   *nonceCache
	Logger   *slog.Logger
}

func New(s *store.Store, v *auth.Verifier) *Server {
	return &Server{Store: s, Verifier: v, nonces: newNonceCache(), Logger: slog.Default()}
}

// Router 返回 /vault/api/v1 路由。
func (s *Server) Router() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /vault/api/v1/keys", s.dev(s.handleKeys))
	mux.HandleFunc("POST /vault/api/v1/keys/bootstrap", s.dev(s.handleBootstrap))
	mux.HandleFunc("GET /vault/api/v1/sync/snapshot", s.dev(s.handleSnapshot))
	mux.HandleFunc("GET /vault/api/v1/sync", s.dev(s.handleSync))
	mux.HandleFunc("POST /vault/api/v1/sync/ops", s.dev(s.handleOps))
	mux.HandleFunc("GET /vault/api/v1/items/search", s.dev(s.handleIndexSearch))
	mux.HandleFunc("GET /vault/api/v1/credentials/secure", s.dev(s.handleSecure))
	mux.HandleFunc("POST /vault/api/v1/index/backfill", s.dev(s.handleIndexBackfill))
	mux.HandleFunc("GET /vault/api/v1/items/{id}", s.dev(s.handleItem))
	mux.HandleFunc("GET /vault/api/v1/devices", s.dev(s.handleDevices))
	mux.HandleFunc("POST /vault/api/v1/devices/enroll", s.dev(s.handleRegisterDevice))
	mux.HandleFunc("POST /vault/api/v1/devices/self-join", s.dev(s.handleSelfJoin))
	mux.HandleFunc("POST /vault/api/v1/devices/approve", s.dev(s.handleApproveDevice))
	mux.HandleFunc("GET /vault/api/v1/devices/grants/{id}", s.dev(s.handleGetGrant))
	mux.HandleFunc("POST /vault/api/v1/devices/{id}/complete", s.dev(s.handleCompleteDevice))
	mux.HandleFunc("DELETE /vault/api/v1/devices/{id}", s.dev(s.handleRevokeDevice))
	mux.HandleFunc("POST /vault/api/v1/devices/lock-all", s.dev(s.handleLockAll))
	mux.HandleFunc("POST /vault/api/v1/devices/{id}/hostname", s.dev(s.handleSetDeviceHostname))
	mux.HandleFunc("POST /vault/api/v1/audit/events", s.dev(s.handleAuditWrite))
	mux.HandleFunc("GET /vault/api/v1/audit", s.dev(s.handleAuditQuery))
	mux.HandleFunc("GET /vault/api/v1/audit/export", s.dev(s.handleAuditExport))
	mux.HandleFunc("GET /vault/api/v1/changes", s.dev(s.handleChanges))
	mux.HandleFunc("GET /vault/api/v1/account/state", s.dev(s.handleAccountState))
	mux.HandleFunc("DELETE /vault/api/v1/account", s.dev(s.handleDeleteAccount))
	// 内部预警监控端点：独立令牌鉴权，未配置时默认关闭。
	mux.HandleFunc("GET /vault/api/internal/alert/metrics", s.internalAlert(s.handleAlertMetrics))
	mux.HandleFunc("GET /vault/api/internal/alert/at-risk", s.internalAlert(s.handleAtRiskAccounts))
	mux.HandleFunc("POST /vault/api/internal/alert/record", s.internalAlert(s.handleRecordAlertSent))
	// 统一观测：request_id + 5xx 日志 + panic 兜底（2026-12-04 起 5xx 不再静默）。
	return s.observe(mux)
}

// respWriter 记录状态码并携带 request_id，便于日志与响应头对齐。
type respWriter struct {
	http.ResponseWriter
	status int
	reqID  string
}

func (w *respWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *respWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func newRequestID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// observe 给每个请求打 request_id、记录 5xx、兜 panic。
func (s *Server) observe(next http.Handler) http.Handler {
	logger := s.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := newRequestID()
		rw := &respWriter{ResponseWriter: w, reqID: id}
		rw.Header().Set("X-LKV-Request-Id", id)
		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				if rw.status == 0 {
					writeErr(rw, http.StatusInternalServerError, "INTERNAL", "internal error")
				}
				logger.Error("panic recovered", "request_id", id, "method", r.Method,
					"path", r.URL.Path, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			}
			status := rw.status
			if status == 0 {
				status = http.StatusOK
			}
			if status >= http.StatusInternalServerError {
				logger.Error("http 5xx", "request_id", id, "method", r.Method,
					"path", r.URL.Path, "status", status, "ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(rw, r)
	})
}

// requestID 从响应写入器取回 request_id（非观测路径下为空）。
func requestID(w http.ResponseWriter) string {
	if rw, ok := w.(*respWriter); ok {
		return rw.reqID
	}
	return ""
}

type devCtx struct {
	accountID string
	deviceID  []byte
	// bff=true：来自第一方 Web BFF（服务端 HMAC 信任），无设备签名
	bff bool
}

type ctxKey string

const devKey ctxKey = "dev"

func (s *Server) dev(next func(http.ResponseWriter, *http.Request, devCtx)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secret := os.Getenv("LKV_WEB_BFF_SECRET"); secret != "" {
			acct := r.Header.Get("X-LKV-BFF-Account")
			ts := r.Header.Get("X-LKV-BFF-Timestamp")
			sig := r.Header.Get("X-LKV-BFF-Signature")
			if acct != "" && ts != "" && sig != "" && verifyBFF(secret, acct, ts, sig) {
				// 纵深防御：Web BFF 只能访问元数据/管理所需接口，不能读 secret_ct、
				// 不能走设备引导/写入类接口（即使 vault-web 被篡改也收窄爆炸半径）。
				if !bffAllowed(r.Method, r.URL.Path) {
					writeErr(w, http.StatusForbidden, "BFF_FORBIDDEN", "endpoint not allowed for web session")
					return
				}
				next(w, r, devCtx{accountID: acct, bff: true})
				return
			}
			if acct != "" || ts != "" || sig != "" {
				writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "invalid BFF signature")
				return
			}
		}
		if os.Getenv("LKV_DEV_AUTH") == "1" {
			acct := r.Header.Get("X-LKV-Account")
			devHex := r.Header.Get("X-LKV-Device")
			if acct == "" || devHex == "" {
				writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "missing dev headers")
				return
			}
			devID, err := hex.DecodeString(devHex)
			if err != nil || len(devID) != 16 {
				writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad dev device id")
				return
			}
			if os.Getenv("LKV_REQUIRE_DEVICE_SIG") == "1" && !sigExempt(r.URL.Path) {
				body, err := readBody(r)
				if err != nil {
					writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad body")
					return
				}
				pub, status, err := s.Store.DevicePubkey(r.Context(), acct, devID)
				if err != nil {
					writeStoreErr(w, err)
					return
				}
				if status != "active" {
					writeStoreErr(w, store.ErrDevice)
					return
				}
				if !verifyDeviceSignature(pub, r, body) {
					writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "device signature invalid")
					return
				}
				if !s.nonces.take(r.Header.Get("X-LKV-Nonce")) {
					writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "nonce reused")
					return
				}
			}
			next(w, r, devCtx{accountID: acct, deviceID: devID})
			return
		}
		// 生产：两种凭证二选一，任一成立即放行——
		//  1) auth-service OIDC access token（RS256，短寿命）+ 设备头；
		//  2) 设备 P-256 签名（X-LKV-Device/Timestamp/Nonce/Signature）本身即长期凭证：
		//     设备私钥只在本机，服务端按 device.id 反查归属账户与公钥验签。
		//     设备被管理页撤销（status != active）或 lock-all 后立即失效——
		//     这正是「登录永不过期，除非清理设备或主动退出」的实现口径。
		devHex := r.Header.Get("X-LKV-Device")
		if devHex == "" {
			writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "missing device header")
			return
		}
		devID, err := hex.DecodeString(devHex)
		if err != nil || len(devID) != 16 {
			writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device id")
			return
		}
		if claims := bearerClaims(s.Verifier, r); claims != nil {
			if os.Getenv("LKV_REQUIRE_DEVICE_SIG") == "1" && !sigExempt(r.URL.Path) {
				body, err := readBody(r)
				if err != nil {
					writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad body")
					return
				}
				pub, status, err := s.Store.DevicePubkey(r.Context(), claims.Subject, devID)
				if err != nil {
					writeStoreErr(w, err)
					return
				}
				if status != "active" {
					writeStoreErr(w, store.ErrDevice)
					return
				}
				if !verifyDeviceSignature(pub, r, body) {
					writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "device signature invalid")
					return
				}
				if !s.nonces.take(r.Header.Get("X-LKV-Nonce")) {
					writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "nonce reused")
					return
				}
			}
			next(w, r, devCtx{accountID: claims.Subject, deviceID: devID})
			return
		}
		// 无有效 Bearer：走设备签名路径（sigExempt 的引导类接口仍必须带 Bearer）。
		// 只在本环境本来就强制设备签名时启用，不额外放宽默认鉴权面。
		if os.Getenv("LKV_REQUIRE_DEVICE_SIG") != "1" || sigExempt(r.URL.Path) {
			writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "bearer token required for this endpoint")
			return
		}
		accountID, pub, status, err := s.Store.DeviceByID(r.Context(), devID)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		if status != "active" {
			writeStoreErr(w, store.ErrDevice)
			return
		}
		body, err := readBody(r)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad body")
			return
		}
		if !verifyDeviceSignature(pub, r, body) {
			writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "device signature invalid")
			return
		}
		if !s.nonces.take(r.Header.Get("X-LKV-Nonce")) {
			writeErr(w, http.StatusForbidden, "SIGNATURE_INVALID", "nonce reused")
			return
		}
		next(w, r, devCtx{accountID: accountID, deviceID: devID})
	}
}

// bearerClaims 校验 Authorization: Bearer。缺失或无效时返回 nil（交给设备签名回退）。
func bearerClaims(v *auth.Verifier, r *http.Request) *auth.Claims {
	if v == nil {
		return nil
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil
	}
	claims, err := v.Verify(strings.TrimPrefix(h, "Bearer "))
	if err != nil {
		return nil
	}
	return claims
}

func sigExempt(path string) bool {
	return path == "/vault/api/v1/keys/bootstrap" ||
		strings.HasSuffix(path, "/devices/enroll") ||
		strings.HasSuffix(path, "/devices/self-join") ||
		strings.Contains(path, "/devices/grants/") ||
		strings.HasSuffix(path, "/complete")
}

// bffAllowed 是 Web BFF 的接口白名单（contracts/http-api.md §Web BFF）。
// 只放行「审计/变更元数据只读 + 设备管理 + 删除账户」；Web 不提供任何解密能力，
// 因此 /keys、/sync、条目接口一律拒绝（2026-10-22：Web 彻底不接触主密码）。
func bffAllowed(method, path string) bool {
	switch {
	case method == http.MethodGet && path == "/vault/api/v1/audit":
		return true
	case method == http.MethodGet && path == "/vault/api/v1/audit/export":
		return true
	case method == http.MethodGet && path == "/vault/api/v1/devices":
		return true
	case method == http.MethodPost && path == "/vault/api/v1/devices/lock-all":
		return true
	case method == http.MethodDelete && strings.HasPrefix(path, "/vault/api/v1/devices/"):
		rest := strings.TrimPrefix(path, "/vault/api/v1/devices/")
		return rest != "" && !strings.Contains(rest, "/") // 只允许 /devices/{id} 撤销
	case method == http.MethodGet && path == "/vault/api/v1/changes":
		return true
	case method == http.MethodGet && path == "/vault/api/v1/items/search":
		return true
	case method == http.MethodGet && path == "/vault/api/v1/credentials/secure":
		return true
	case method == http.MethodDelete && path == "/vault/api/v1/account":
		return true
	}
	return false
}

func (s *Server) active(r *http.Request, c devCtx) error {
	if c.bff {
		return nil
	}
	return s.Store.DeviceActive(r.Context(), c.accountID, c.deviceID)
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request, c devCtx) {
	// Web BFF 不再提供任何密钥包装（2026-10-22：Web 彻底不接触主密码）。
	// 设备客户端走下面的设备分支；BFF 若绕过白名单到这里也直接拒绝。
	if c.bff {
		writeErr(w, http.StatusForbidden, "BFF_FORBIDDEN", "web session cannot access key material")
		return
	}
	k, err := s.Store.GetKeys(r.Context(), c.accountID, c.deviceID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if k.DeviceStatus != "active" {
		writeStoreErr(w, store.ErrDevice)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account_id":    k.AccountID,
		"kdf":           json.RawMessage(k.KDFJSON),
		"salt":          b64(k.Salt),
		"key_version":   k.KeyVersion,
		"master_wrap":   b64(k.MasterWrap),
		"meta_wrap":     b64(k.MetaWrap),
		"recovery_wrap": b64(k.RecoveryWrap),
		"device": map[string]any{
			"id":          hex.EncodeToString(k.DeviceID),
			"status":      k.DeviceStatus,
			"device_wrap": b64(k.DeviceWrap),
		},
	})
}

type bootstrapDevice struct {
	Pubkey     string `json:"pubkey"`
	NameCT     string `json:"name_ct"`
	Platform   string `json:"platform"`
	DeviceWrap string `json:"device_wrap"`
	Hostname   string `json:"hostname"` // 0009：可选主机名（管理页可读展示）
}

type bootstrapReq struct {
	KDF          json.RawMessage `json:"kdf"`
	Salt         string          `json:"salt"`
	MasterWrap   string          `json:"master_wrap"`
	MetaWrap     string          `json:"meta_wrap"`
	RecoveryWrap string          `json:"recovery_wrap"`
	Device       bootstrapDevice `json:"device"`
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request, c devCtx) {
	var req bootstrapReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	salt, err1 := unb64(req.Salt)
	mw, err2 := unb64(req.MasterWrap)
	meta, err3 := unb64(req.MetaWrap)
	pub, err5 := unb64(req.Device.Pubkey)
	name, err6 := unb64(req.Device.NameCT)
	dw, err7 := unb64(req.Device.DeviceWrap)
	var rec []byte
	if req.RecoveryWrap != "" {
		var err4 error
		rec, err4 = unb64(req.RecoveryWrap)
		if err4 != nil {
			err1 = err4
		}
	}
	if err1 != nil || err2 != nil || err3 != nil || err5 != nil || err6 != nil || err7 != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad base64")
		return
	}
	if err := s.Store.Bootstrap(r.Context(), c.accountID, []byte(req.KDF), salt, mw, meta, rec, c.deviceID, pub, name, req.Device.Platform, dw, req.Device.Hostname); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"status": "ok", "account_id": c.accountID, "device_id": hex.EncodeToString(c.deviceID)})
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	after, err := hex.DecodeString(r.URL.Query().Get("snapshot_cursor"))
	if err != nil {
		after = nil
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, next, seq, err := s.Store.Snapshot(r.Context(), c.accountID, after, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, itemJSON(it, !c.bff))
	}
	var nextStr any
	if next != nil {
		nextStr = hex.EncodeToString(next)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": nextStr, "has_more": next != nil, "snapshot_seq": seq})
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ops, next, err := s.Store.OpsSince(r.Context(), c.accountID, since, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(ops))
	for _, op := range ops {
		m := map[string]any{
			"seq": op.Seq, "op_id": hex.EncodeToString(op.OpID), "item_id": hex.EncodeToString(op.ItemID),
			"rev": op.Rev, "kind": op.Kind, "meta_ct": b64(op.MetaCT),
			"deleted": op.Kind == "delete", "device_id": hex.EncodeToString(op.DeviceID),
			"server_ts": op.ServerTS.UTC().Format(time.RFC3339),
		}
		if !c.bff {
			m["secret_ct"] = b64(op.SecretCT)
		}
		if op.ClientTS != nil {
			m["client_ts"] = op.ClientTS.UTC().Format(time.RFC3339)
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ops": out, "next_seq": next, "has_more": len(ops) > 0 && ops[len(ops)-1].Seq < next})
}

type opJSON struct {
	OpID     string     `json:"op_id"`
	ItemID   string     `json:"item_id"`
	BaseRev  int64      `json:"base_rev"`
	Kind     string     `json:"kind"`
	MetaCT   string     `json:"meta_ct"`
	SecretCT string     `json:"secret_ct"`
	ClientTS string     `json:"client_ts"`
	Index    *indexJSON `json:"index"`
}

type opsReq struct {
	Ops []opJSON `json:"ops"`
}

func (s *Server) handleOps(w http.ResponseWriter, r *http.Request, c devCtx) {
	if !clientWriteAllowed(r) {
		writeErr(w, http.StatusUpgradeRequired, "CLIENT_UPGRADE_REQUIRED", "请升级 Linkee Vault 后再同步修改")
		return
	}
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	var req opsReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	if len(req.Ops) == 0 || len(req.Ops) > 50 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "ops must be 1..50")
		return
	}
	ops := make([]store.OpInput, 0, len(req.Ops))
	for _, o := range req.Ops {
		opID, err1 := hex.DecodeString(o.OpID)
		itemID, err2 := hex.DecodeString(o.ItemID)
		if err1 != nil || err2 != nil || len(opID) != 16 || len(itemID) != 16 {
			writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad op fields")
			return
		}
		var meta, sec []byte
		if o.Kind != "delete" {
			var err3, err4 error
			meta, err3 = unb64(o.MetaCT)
			sec, err4 = unb64(o.SecretCT)
			if err3 != nil || err4 != nil || meta == nil || sec == nil {
				writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "payload required")
				return
			}
		}
		var index *store.IndexMutation
		if o.Index != nil {
			index = &store.IndexMutation{Title: o.Index.Title, FieldKeys: o.Index.FieldKeys}
		}
		ops = append(ops, store.OpInput{OpID: opID, ItemID: itemID, BaseRev: o.BaseRev, Kind: o.Kind, MetaCT: meta, SecretCT: sec, Index: index})
	}
	results, err := s.Store.ApplyOps(r.Context(), c.accountID, c.deviceID, ops)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(results))
	for _, res := range results {
		m := map[string]any{"op_id": hex.EncodeToString(res.OpID), "item_id": hex.EncodeToString(res.ItemID), "status": res.Status, "rev": res.Rev, "seq": res.Seq}
		if res.Reason != "" {
			m["reason"] = res.Reason
		}
		if res.IndexPending {
			// 主密文已存、索引待补：客户端可据此提示「搜索索引稍后补齐」。
			m["index_pending"] = true
		}
		if res.Status == "conflict" {
			if cur, err := s.Store.GetItem(r.Context(), c.accountID, res.ItemID); err == nil {
				m["current"] = itemJSON(*cur, true)
			}
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) handleItem(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad item id")
		return
	}
	it, err := s.Store.GetItem(r.Context(), c.accountID, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, itemJSON(*it, !c.bff))
}

// itemJSON 序列化条目。includeSecret=false 用于 Web BFF：不返回 secret_ct。
func itemJSON(it store.Item, includeSecret bool) map[string]any {
	m := map[string]any{
		"item_id": hex.EncodeToString(it.ID), "rev": it.Rev, "meta_ct": b64(it.MetaCT),
		"deleted": it.Deleted, "size": it.Size, "updated_at": it.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if includeSecret {
		m["secret_ct"] = b64(it.SecretCT)
	}
	return m
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("empty")
	}
	return base64.StdEncoding.DecodeString(s)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, c, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"code": c, "message": msg}})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "not found")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "CONFLICT", "conflict")
	case errors.Is(err, store.ErrDevice):
		writeErr(w, http.StatusForbidden, "DEVICE_REVOKED", "device not active")
	case errors.Is(err, context.Canceled):
		writeErr(w, http.StatusRequestTimeout, "CANCELED", "canceled")
	default:
		// 5xx 必须留痕（此前完全静默，线上无从定位）。
		slog.Error("store error", "request_id", requestID(w), "err", err)
		writeErr(w, http.StatusInternalServerError, "INTERNAL", "internal error")
	}
}

// Health 健康检查（无依赖）。
func Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "vault-service"})
}

// Ready 就绪检查（db 为 nil 时仅进程就绪）。
func Ready(db func() error) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if db != nil {
			if err := db(); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "db_unavailable"})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	ds, err := s.Store.ListDevices(r.Context(), c.accountID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(ds))
	for _, d := range ds {
		m := map[string]any{
			"id": hex.EncodeToString(d.ID), "pubkey": b64(d.Pubkey), "name_ct": b64(d.NameCT), "platform": d.Platform,
			"status": d.Status, "created_at": d.CreatedAt.UTC().Format(time.RFC3339), "hostname": d.Hostname,
		}
		if d.LastSeenAt != nil {
			m["last_seen_at"] = d.LastSeenAt.UTC().Format(time.RFC3339)
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device id")
		return
	}
	if err := s.Store.RevokeDevice(r.Context(), c.accountID, id); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.appendSystemAudit(r.Context(), c.accountID, c.deviceID, "device_revoke", "ok", "target="+r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked"})
}

func (s *Server) handleLockAll(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	epoch, err := s.Store.LockAll(r.Context(), c.accountID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.appendSystemAudit(r.Context(), c.accountID, c.deviceID, "device_lock_all", "ok", "epoch="+strconv.FormatInt(epoch, 10))
	writeJSON(w, http.StatusOK, map[string]any{"lock_epoch": epoch})
}

// appendSystemAudit 记录服务端可确知的账户级动作。服务端没有 meta_key，无法加密标签；
// 只写 action/result/reason 等明文骨架，标签留空（specs/028 data-model §1.7）。失败不阻断业务。
func (s *Server) appendSystemAudit(ctx context.Context, accountID string, deviceID []byte, action, result, reason string) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return
	}
	_, _ = s.Store.AppendAudit(ctx, accountID, []store.AuditInput{{
		ID: id, DeviceID: deviceID, ClientID: "server", Action: action,
		Result: result, Reason: reason, SignerType: "system",
	}})
}

type auditEventJSON struct {
	EventID   string `json:"event_id"`
	DeviceID  string `json:"device_id"`
	ClientID  string `json:"client_id"`
	Action    string `json:"action"`
	ItemID    string `json:"item_id"`
	Result    string `json:"result"`
	Reason    string `json:"reason_code"`
	LabelCT   string `json:"label_ct"`
	ContextCT string `json:"context_ct"`
	TSClient  string `json:"ts_client"`
}

func (s *Server) handleAuditWrite(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	var req struct {
		Events []auditEventJSON `json:"events"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	if len(req.Events) == 0 || len(req.Events) > 100 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "events must be 1..100")
		return
	}
	ins := make([]store.AuditInput, 0, len(req.Events))
	for _, e := range req.Events {
		id, err1 := hex.DecodeString(e.EventID)
		devID := c.deviceID
		if e.DeviceID != "" {
			if v, err := hex.DecodeString(e.DeviceID); err == nil && len(v) == 16 {
				devID = v
			}
		}
		var itemID []byte
		if e.ItemID != "" {
			itemID, _ = hex.DecodeString(e.ItemID)
		}
		label, _ := unb64(e.LabelCT)
		ctxCT, _ := unb64(e.ContextCT)
		if err1 != nil || len(id) != 16 {
			writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad event id")
			return
		}
		var ts *time.Time
		if e.TSClient != "" {
			if t, err := time.Parse(time.RFC3339, e.TSClient); err == nil {
				ts = &t
			}
		}
		ins = append(ins, store.AuditInput{ID: id, DeviceID: devID, ClientID: e.ClientID, Action: e.Action, ItemID: itemID, Result: e.Result, Reason: e.Reason, LabelCT: label, ContextCT: ctxCT, TSClient: ts})
	}
	accepted, err := s.Store.AppendAudit(r.Context(), c.accountID, ins)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": accepted, "rejected": []any{}})
}

func (s *Server) handleAuditQuery(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query()
	var since, until *time.Time
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = &t
		}
	}
	if v := q.Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			until = &t
		}
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	// 页内翻页（2026-11-10）：page/page_size 优先；不传时退回旧的 limit 游标语义。
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if page > 0 && pageSize > 0 {
		if pageSize > 100 {
			pageSize = 100
		}
		events, total, err := s.Store.QueryAuditPage(r.Context(), c.accountID, q.Get("action"), q.Get("device_id"), since, until, pageSize, (page-1)*pageSize)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"events": auditPayload(events), "total": total, "page": page, "page_size": pageSize,
		})
		return
	}
	events, err := s.Store.QueryAudit(r.Context(), c.accountID, q.Get("action"), q.Get("device_id"), since, until, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": auditPayload(events)})
}

// auditPayload 序列化审计事件（含条目主 key 名与字段名）。
func auditPayload(events []store.AuditView) []map[string]any {
	out := make([]map[string]any, 0, len(events))
	for _, e := range events {
		m := map[string]any{
			"event_id": hex.EncodeToString(e.ID), "device_id": hex.EncodeToString(e.DeviceID),
			"client_id": e.ClientID, "action": e.Action, "result": e.Result, "reason_code": e.Reason,
			"ts_server":       e.TSServer.UTC().Format(time.RFC3339),
			"device_hostname": e.DeviceHostname, "device_platform": e.DevicePlatform,
			"title": e.Title, "field": e.Field,
		}
		if e.ItemID != nil {
			m["item_id"] = hex.EncodeToString(e.ItemID)
		}
		if e.LabelCT != nil {
			m["label_ct"] = b64(e.LabelCT)
		}
		if e.ContextCT != nil {
			m["context_ct"] = b64(e.ContextCT)
		}
		out = append(out, m)
	}
	return out
}

func (s *Server) handleRegisterDevice(w http.ResponseWriter, r *http.Request, c devCtx) {
	// 设备尚未 active：仅要求账户身份（token/dev），无需设备签名
	// 设备上限（未来按月付费解锁；0=不限）
	if max := envInt("LKV_MAX_DEVICES"); max > 0 {
		n, err := s.Store.CountDevices(r.Context(), c.accountID)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		if n >= max {
			writeErr(w, http.StatusForbidden, "DEVICE_LIMIT", "device limit reached")
			return
		}
	}
	var req struct {
		Pubkey   string `json:"pubkey"`
		NameCT   string `json:"name_ct"`
		Platform string `json:"platform"`
		Hostname string `json:"hostname"` // 0009：可选主机名
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	pub, err1 := unb64(req.Pubkey)
	name, err2 := unb64(req.NameCT)
	if err1 != nil || err2 != nil || len(pub) == 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad fields")
		return
	}
	id, err := s.Store.RegisterDevice(r.Context(), c.accountID, pub, name, req.Platform, req.Hostname)
	var existed *store.DeviceView
	if err != nil {
		// (account_id,pubkey) 唯一：同一台设备重试登记（上次失败/断开）不应报 500。
		// pending → 幂等返回既有设备；active → 明确 409，让客户端给出可操作提示。
		if d, lookupErr := s.Store.DeviceByPubkey(r.Context(), c.accountID, pub); lookupErr == nil {
			existed = d
		} else {
			writeStoreErr(w, err)
			return
		}
	}
	if existed != nil {
		if existed.Status == "active" {
			writeErr(w, http.StatusConflict, "DEVICE_EXISTS", "this device key is already registered and active")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"device_id": hex.EncodeToString(existed.ID), "status": existed.Status, "reused": true,
		})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device_id": hex.EncodeToString(id), "status": "pending"})
}

func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	var req struct {
		DeviceID     string `json:"device_id"`
		EphemeralPub string `json:"ephemeral_pub"`
		GrantCT      string `json:"grant_ct"`
		Nonce        string `json:"nonce"`
		Exp          string `json:"exp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	devID, err1 := hex.DecodeString(req.DeviceID)
	eph, err2 := unb64(req.EphemeralPub)
	ct, err3 := unb64(req.GrantCT)
	nonce, err4 := unb64(req.Nonce)
	exp, err5 := time.Parse(time.RFC3339, req.Exp)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || len(devID) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad fields")
		return
	}
	if err := s.Store.ApproveDevice(r.Context(), c.accountID, c.deviceID, devID, eph, ct, nonce, exp); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "granted"})
}

func (s *Server) handleGetGrant(w http.ResponseWriter, r *http.Request, c devCtx) {
	// 新设备尚未 active：仅要求账户身份；grant 本身由 RK 加密
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device id")
		return
	}
	g, err := s.Store.TakeGrant(r.Context(), c.accountID, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ephemeral_pub": b64(g.EphemeralPub), "grant_ct": b64(g.GrantCT),
		"nonce": b64(g.Nonce), "exp": g.Exp.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleCompleteDevice(w http.ResponseWriter, r *http.Request, c devCtx) {
	// 新设备尚未 active：仅要求账户身份
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device id")
		return
	}
	var req struct {
		DeviceWrap string `json:"device_wrap"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	dw, err := unb64(req.DeviceWrap)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device_wrap")
		return
	}
	if err := s.Store.CompleteDevice(r.Context(), c.accountID, id, dw); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "active"})
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	var before *time.Time
	if v := r.URL.Query().Get("before"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			before = &t
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	changes, err := s.Store.QueryChanges(r.Context(), c.accountID, before, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(changes))
	for _, ch := range changes {
		out = append(out, map[string]any{
			"item_id": hex.EncodeToString(ch.ItemID), "rev": ch.Rev,
			"device_id": hex.EncodeToString(ch.DeviceID), "created_at": ch.CreatedAt.UTC().Format(time.RFC3339),
			"title": ch.Title, "device_hostname": ch.DeviceHostname, "device_platform": ch.DevicePlatform,
		})
	}
	var beforeStr any
	if len(changes) > 0 {
		beforeStr = changes[len(changes)-1].CreatedAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": out, "next_before": beforeStr})
}

// handleSetDeviceHostname 老设备补报主机名（只允许设备改自己；Web BFF 不开放）。
func (s *Server) handleSetDeviceHostname(w http.ResponseWriter, r *http.Request, c devCtx) {
	if c.bff {
		writeErr(w, http.StatusForbidden, "BFF_FORBIDDEN", "hostname update requires a device client")
		return
	}
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad device id")
		return
	}
	// 只能改自己的设备，避免一个设备篡改其他设备的展示名。
	if hex.EncodeToString(c.deviceID) != hex.EncodeToString(id) {
		writeErr(w, http.StatusForbidden, "DEVICE_FORBIDDEN", "can only rename this device")
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" || len(hostname) > 255 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "hostname must be 1..255 bytes")
		return
	}
	if err := s.Store.SetDeviceHostname(r.Context(), c.accountID, id, hostname); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleAccountState(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	epoch, err := s.Store.LockEpoch(r.Context(), c.accountID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lock_epoch": epoch})
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query()
	var since, until *time.Time
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = &t
		}
	}
	if v := q.Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			until = &t
		}
	}
	events, err := s.Store.ExportAudit(r.Context(), c.accountID, q.Get("action"), q.Get("device_id"), since, until)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="linkee-vault-audit.csv"`)
	bw := bufio.NewWriter(w)
	_, _ = bw.WriteString("ts_server,event_id,device_id,client_id,action,item_id,result,reason_code,label_ct,context_ct\n")
	for _, e := range events {
		itemID := ""
		if e.ItemID != nil {
			itemID = hex.EncodeToString(e.ItemID)
		}
		line := strings.Join([]string{
			e.TSServer.UTC().Format(time.RFC3339),
			hex.EncodeToString(e.ID),
			hex.EncodeToString(e.DeviceID),
			csvSafe(e.ClientID), csvSafe(e.Action), itemID, csvSafe(e.Result), csvSafe(e.Reason),
			b64(e.LabelCT), b64(e.ContextCT),
		}, ",")
		_, _ = bw.WriteString(line + "\n")
	}
	_ = bw.Flush()
}

func csvSafe(s string) string {
	// 防 CSV 公式注入（Excel 会执行 = + - @ 开头的单元格）
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		s = "'" + s
	}
	if strings.ContainsAny(s, ",\"\n\r") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func envInt(key string) int {
	v := os.Getenv(key)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// verifyBFF 校验 Web BFF 的 HMAC（account + 时间戳）。
func verifyBFF(secret, account, ts, sigB64 string) bool {
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || abs(time.Now().Unix()-t) > 120 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(account + "\n" + ts))
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return hmac.Equal(mac.Sum(nil), sig)
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.Store.DeleteAccount(r.Context(), c.accountID); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

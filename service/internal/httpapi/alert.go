// Package httpapi 提供预警监控端点。
package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"time"
)

// internalAlert 保护内部预警端点；未配置独立令牌时 fail-closed。
func (s *Server) internalAlert(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := os.Getenv("LKV_ALERT_TOKEN")
		if token == "" {
			writeErr(w, http.StatusServiceUnavailable, "ALERT_AUTH_NOT_CONFIGURED", "internal alert API is disabled")
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "valid internal alert token required")
			return
		}
		next(w, r)
	}
}

// handleAlertMetrics 返回账户的风险指标（内部监控端点）。
// GET /vault/api/internal/alert/metrics?account_id=xxx
func (s *Server) handleAlertMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	accountID := r.URL.Query().Get("account_id")
	if accountID == "" {
		http.Error(w, "account_id required", http.StatusBadRequest)
		return
	}

	metrics, err := s.Store.GetAlertMetrics(r.Context(), accountID)
	if err != nil {
		s.Logger.Error("failed to get alert metrics", "error", err, "account_id", accountID)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"account_id":                accountID,
		"device_count":              metrics.DeviceCount,
		"first_device_created_at":   metrics.FirstDeviceCreatedAt,
		"recovery_key_verified":     metrics.RecoveryKeyVerified,
		"recovery_key_created_at":   metrics.RecoveryKeyCreatedAt,
		"last_unlock_failed_count":  metrics.LastUnlockFailedCount,
		"last_unlock_failed_at":     metrics.LastUnlockFailedAt,
		"last_successful_unlock_at": metrics.LastSuccessfulUnlockAt,
	})
}

// handleAtRiskAccounts 返回需要主动介入的高风险账户列表（内部监控端点）。
// GET /vault/api/internal/alert/at-risk?min_alert_interval=24h
func (s *Server) handleAtRiskAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 默认两次提醒间隔 7 天
	intervalStr := r.URL.Query().Get("min_alert_interval")
	if intervalStr == "" {
		intervalStr = "168h" // 7 days
	}

	interval, err := time.ParseDuration(intervalStr)
	if err != nil || interval <= 0 {
		http.Error(w, "invalid min_alert_interval", http.StatusBadRequest)
		return
	}

	accounts, err := s.Store.GetAtRiskAccounts(r.Context(), interval)
	if err != nil {
		s.Logger.Error("failed to get at-risk accounts", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":    len(accounts),
		"accounts": accounts,
	})
}

// handleRecordAlertSent 记录已发送预警（内部监控端点）。
// POST /vault/api/internal/alert/record
// Body: {"account_id": "xxx", "alert_type": "alert_recovery_key"}
func (s *Server) handleRecordAlertSent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		AccountID string `json:"account_id"`
		AlertType string `json:"alert_type"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	if req.AccountID == "" || req.AlertType == "" {
		http.Error(w, "account_id and alert_type required", http.StatusBadRequest)
		return
	}

	// 验证 alert_type 是否合法
	validTypes := map[string]bool{
		"alert_recovery_key":  true,
		"alert_single_device": true,
		"alert_unlock_stuck":  true,
	}
	if !validTypes[req.AlertType] {
		http.Error(w, "invalid alert_type", http.StatusBadRequest)
		return
	}

	if err := s.Store.RecordAlertSent(r.Context(), req.AccountID, req.AlertType); err != nil {
		s.Logger.Error("failed to record alert", "error", err, "account_id", req.AccountID, "alert_type", req.AlertType)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

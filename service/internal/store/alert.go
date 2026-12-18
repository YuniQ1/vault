// Package store 提供零丢失保障系统的预警查询。
package store

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// AlertMetrics 是账户风险指标。
type AlertMetrics struct {
	AccountID              string
	DeviceCount            int        // 活跃设备数量
	FirstDeviceCreatedAt   *time.Time // 首台设备创建时间；无设备时为 null
	RecoveryKeyVerified    bool       // 恢复密钥是否已验证
	RecoveryKeyCreatedAt   *time.Time // 恢复密钥创建时间
	LastUnlockFailedCount  int        // 最近24小时解锁失败次数
	LastUnlockFailedAt     *time.Time // 最后一次解锁失败时间
	LastSuccessfulUnlockAt *time.Time // 最后一次成功解锁时间
}

// GetAlertMetrics 返回账户的风险指标（用于预警检查）。
func (s *Store) GetAlertMetrics(ctx context.Context, accountID string) (*AlertMetrics, error) {
	m := &AlertMetrics{AccountID: accountID}

	// 查询活跃设备数量和首台设备创建时间
	err := s.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE status='active'),
		       MIN(created_at) FILTER (WHERE status='active')
		FROM device
		WHERE account_id=$1::uuid`,
		accountID).Scan(&m.DeviceCount, &m.FirstDeviceCreatedAt)
	if err != nil {
		return nil, err
	}

	// 查询恢复密钥创建时间和是否已验证
	// 验证标准：使用恢复密钥成功加入过设备（audit_event 中有 recovery_key_used 动作）
	err = s.Pool.QueryRow(ctx, `
		SELECT created_at,
		       EXISTS(SELECT 1 FROM audit_event
		              WHERE account_id=$1::uuid
		              AND action='recovery_key_used'
		              AND result='success')
		FROM account_keys
		WHERE account_id=$1::uuid`,
		accountID).Scan(&m.RecoveryKeyCreatedAt, &m.RecoveryKeyVerified)
	if err != nil {
		return nil, err
	}

	// 查询最近24小时解锁失败次数和时间
	err = s.Pool.QueryRow(ctx, `
		SELECT COUNT(*),
		       MAX(ts_server)
		FROM audit_event
		WHERE account_id=$1::uuid
		  AND action IN ('unlock', 'decrypt_master_key')
		  AND result='failure'
		  AND ts_server > now() - interval '24 hours'`,
		accountID).Scan(&m.LastUnlockFailedCount, &m.LastUnlockFailedAt)
	if err != nil {
		return nil, err
	}

	// 查询最后一次成功解锁时间
	err = s.Pool.QueryRow(ctx, `
		SELECT ts_server
		FROM audit_event
		WHERE account_id=$1::uuid
		  AND action IN ('unlock', 'decrypt_master_key')
		  AND result='success'
		ORDER BY ts_server DESC
		LIMIT 1`,
		accountID).Scan(&m.LastSuccessfulUnlockAt)
	// 忽略 no rows 错误（新账户可能还没有成功解锁记录）
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	return m, nil
}

// AtRiskAccount 是需要主动介入的高风险账户。
type AtRiskAccount struct {
	AccountID       string
	RiskType        string // recovery_key_unverified | single_device_long | unlock_failed_stuck
	RiskDetectedAt  time.Time
	RiskDetail      string     // 风险详情（如"连续5次解锁失败"）
	LastAlertSentAt *time.Time // 上次发送提醒时间（避免重复骚扰）
}

// GetAtRiskAccounts 返回需要主动介入的高风险账户列表。
// minAlertInterval: 两次提醒之间的最小间隔（避免频繁打扰）
func (s *Store) GetAtRiskAccounts(ctx context.Context, minAlertInterval time.Duration) ([]AtRiskAccount, error) {
	// 查询三类风险：
	// 1. 恢复密钥生成24小时后未验证
	// 2. 单设备超过30天未添加第二台
	// 3. 24小时内解锁失败>5次但未走恢复流程

	rows, err := s.Pool.Query(ctx, `
		WITH device_stats AS (
			SELECT account_id,
			       COUNT(*) FILTER (WHERE status='active') as active_count,
			       MIN(created_at) FILTER (WHERE status='active') as first_device_at
			FROM device
			GROUP BY account_id
		),
		recovery_status AS (
			SELECT k.account_id,
			       k.created_at as recovery_created_at,
			       EXISTS(SELECT 1 FROM audit_event ae
			              WHERE ae.account_id=k.account_id
			              AND ae.action='recovery_key_used'
			              AND ae.result='success') as verified
			FROM account_keys k
		),
		unlock_failures AS (
			SELECT account_id,
			       COUNT(*) as fail_count,
			       MAX(ts_server) as last_fail_at
			FROM audit_event
			WHERE action IN ('unlock', 'decrypt_master_key')
			  AND result='failure'
			  AND ts_server > now() - interval '24 hours'
			GROUP BY account_id
			HAVING COUNT(*) > 5
		),
		last_alerts AS (
			SELECT account_id,
			       action as alert_type,
			       MAX(ts_server) as last_sent_at
			FROM audit_event
			WHERE action IN ('alert_recovery_key', 'alert_single_device', 'alert_unlock_stuck')
			GROUP BY account_id, action
		)

		-- 风险1：恢复密钥未验证
		SELECT r.account_id::text,
		       'recovery_key_unverified' as risk_type,
		       r.recovery_created_at + interval '24 hours' as risk_detected_at,
		       '恢复密钥生成超过24小时未验证' as risk_detail,
		       la.last_sent_at
		FROM recovery_status r
		LEFT JOIN last_alerts la ON r.account_id=la.account_id AND la.alert_type='alert_recovery_key'
		WHERE r.verified=false
		  AND r.recovery_created_at < now() - interval '24 hours'
		  AND (la.last_sent_at IS NULL OR la.last_sent_at < now() - $1::interval)

		UNION ALL

		-- 风险2：单设备超过30天
		SELECT d.account_id::text,
		       'single_device_long',
		       d.first_device_at + interval '30 days',
		       '单设备使用超过30天，建议添加备份设备',
		       la.last_sent_at
		FROM device_stats d
		LEFT JOIN last_alerts la ON d.account_id=la.account_id AND la.alert_type='alert_single_device'
		WHERE d.active_count=1
		  AND d.first_device_at < now() - interval '30 days'
		  AND (la.last_sent_at IS NULL OR la.last_sent_at < now() - $1::interval)

		UNION ALL

		-- 风险3：解锁失败卡住
		SELECT u.account_id::text,
		       'unlock_failed_stuck',
		       u.last_fail_at,
		       '24小时内解锁失败' || u.fail_count || '次',
		       la.last_sent_at
		FROM unlock_failures u
		LEFT JOIN last_alerts la ON u.account_id=la.account_id AND la.alert_type='alert_unlock_stuck'
		WHERE NOT EXISTS(
			SELECT 1 FROM audit_event ae
			WHERE ae.account_id=u.account_id
			  AND ae.action='recovery_key_used'
			  AND ae.ts_server > u.last_fail_at
		)
		  AND (la.last_sent_at IS NULL OR la.last_sent_at < now() - $1::interval)

		ORDER BY risk_detected_at DESC`,
		minAlertInterval)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var accounts []AtRiskAccount
	for rows.Next() {
		var a AtRiskAccount
		if err := rows.Scan(&a.AccountID, &a.RiskType, &a.RiskDetectedAt, &a.RiskDetail, &a.LastAlertSentAt); err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}

	return accounts, rows.Err()
}

// RecordAlertSent 通过既有哈希链记录已发送预警（避免重复打扰）。
func (s *Store) RecordAlertSent(ctx context.Context, accountID, alertType string) error {
	eventID := make([]byte, 16)
	if _, err := rand.Read(eventID); err != nil {
		return err
	}
	_, err := s.AppendAudit(ctx, accountID, []AuditInput{{
		ID:         eventID,
		ClientID:   "system",
		Action:     alertType,
		Result:     "sent",
		SignerType: "system",
	}})
	return err
}

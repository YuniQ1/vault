// Package store 提供 Linkee Vault 的 Postgres 存储（只存密文）。
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrDuplicate = errors.New("duplicate")
	ErrDevice    = errors.New("device invalid")
)

// Store 封装 pgx 连接池。
type Store struct{ Pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Store { return &Store{Pool: pool} }

// Keys 是账户密钥包装（服务端只存密文）。
type Keys struct {
	AccountID    string
	KDFJSON      []byte
	Salt         []byte
	MasterWrap   []byte
	MetaWrap     []byte
	RecoveryWrap []byte
	KeyVersion   int32
	DeviceID     []byte
	DeviceWrap   []byte
	DeviceStatus string
}

// Item 是当前条目（密文）。
type Item struct {
	ID        []byte
	Rev       int64
	MetaCT    []byte
	SecretCT  []byte
	Deleted   bool
	Size      int
	UpdatedAt time.Time
}

// OpView 是读侧同步视图。
type OpView struct {
	Seq      int64
	OpID     []byte
	ItemID   []byte
	Rev      int64
	Kind     string
	MetaCT   []byte
	SecretCT []byte
	DeviceID []byte
	ClientTS *time.Time
	ServerTS time.Time
}

// OpInput 是写侧同步操作。
type OpInput struct {
	OpID     []byte
	ItemID   []byte
	BaseRev  int64
	Kind     string
	MetaCT   []byte
	SecretCT []byte
	Index    *IndexMutation
}

// OpResult 是单条写入结果。
type OpResult struct {
	OpID    []byte
	ItemID  []byte
	Status  string // 见 ops_err.go：ok|conflict|duplicate|error
	Rev     int64
	Seq     int64
	Current *Item
	// Reason 仅 status=error 时有值，是给客户端记日志用的短分类（不含内部细节）。
	Reason string
	// IndexPending 表示主密文已写入但派生索引没写成功，等 backfill 补。
	IndexPending bool
}

// Bootstrap 创建 account_keys + account_seq + 首台 active 设备。
func (s *Store) Bootstrap(ctx context.Context, accountID string, kdfJSON, salt, masterWrap, metaWrap, recoveryWrap []byte, deviceID, pubkey []byte, nameCT []byte, platform string, deviceWrap []byte, hostname string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_keys WHERE account_id=$1::uuid)`, accountID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap,recovery_wrap)
		VALUES($1::uuid,$2::jsonb,$3,$4,$5,$6)`, accountID, kdfJSON, salt, masterWrap, metaWrap, recoveryWrap); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO account_seq(account_id) VALUES($1::uuid)`, accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device(id,account_id,name_ct,platform,pubkey,device_wrap,status,hostname)
		VALUES($1,$2::uuid,$3,$4,$5,$6,'active',$7)`, deviceID, accountID, nameCT, platform, pubkey, deviceWrap, hostname); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetKeys 返回账户 wraps 与当前设备（Web 会话由上层裁剪）。
func (s *Store) GetKeys(ctx context.Context, accountID string, deviceID []byte) (*Keys, error) {
	var k Keys
	err := s.Pool.QueryRow(ctx, `SELECT account_id::text,kdf_json,salt,master_wrap,meta_wrap,COALESCE(recovery_wrap,''),key_version
		FROM account_keys WHERE account_id=$1::uuid`, accountID).
		Scan(&k.AccountID, &k.KDFJSON, &k.Salt, &k.MasterWrap, &k.MetaWrap, &k.RecoveryWrap, &k.KeyVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if deviceID != nil {
		if err := s.Pool.QueryRow(ctx, `SELECT COALESCE(device_wrap,''),status FROM device WHERE id=$1 AND account_id=$2::uuid`, deviceID, accountID).
			Scan(&k.DeviceWrap, &k.DeviceStatus); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrDevice
			}
			return nil, err
		}
		k.DeviceID = deviceID
	}
	return &k, nil
}

// DeviceActive 校验设备属于账户且 active。
func (s *Store) DeviceActive(ctx context.Context, accountID string, deviceID []byte) error {
	var status string
	err := s.Pool.QueryRow(ctx, `SELECT status FROM device WHERE id=$1 AND account_id=$2::uuid`, deviceID, accountID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDevice
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrDevice
	}
	return nil
}

// Snapshot 返回当前态全量（按 item_id 升序分页，含 tombstone）。
func (s *Store) Snapshot(ctx context.Context, accountID string, after []byte, limit int) (items []Item, next []byte, snapshotSeq int64, err error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `SELECT id,rev,meta_ct,secret_ct,deleted,size,updated_at FROM vault_item
		WHERE account_id=$1::uuid AND ($2::bytea IS NULL OR id > $2::bytea)
		ORDER BY id LIMIT $3`, accountID, after, limit)
	if err != nil {
		return nil, nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.Rev, &it.MetaCT, &it.SecretCT, &it.Deleted, &it.Size, &it.UpdatedAt); err != nil {
			return nil, nil, 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}
	if len(items) == limit {
		next = items[len(items)-1].ID
	}
	if err := s.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT next_seq FROM account_seq WHERE account_id=$1::uuid),1)-1`, accountID).Scan(&snapshotSeq); err != nil {
		return nil, nil, 0, err
	}
	return items, next, snapshotSeq, nil
}

// OpsSince 返回 seq>since 的 oplog。
func (s *Store) OpsSince(ctx context.Context, accountID string, since int64, limit int) ([]OpView, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `SELECT seq,op_id,item_id,rev,kind,meta_ct,secret_ct,device_id,client_ts,server_ts
		FROM vault_oplog WHERE account_id=$1::uuid AND seq>$2 ORDER BY seq LIMIT $3`, accountID, since, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []OpView
	for rows.Next() {
		var op OpView
		if err := rows.Scan(&op.Seq, &op.OpID, &op.ItemID, &op.Rev, &op.Kind, &op.MetaCT, &op.SecretCT, &op.DeviceID, &op.ClientTS, &op.ServerTS); err != nil {
			return nil, 0, err
		}
		out = append(out, op)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var next int64
	if err := s.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT next_seq FROM account_seq WHERE account_id=$1::uuid),1)-1`, accountID).Scan(&next); err != nil {
		return nil, 0, err
	}
	return out, next, nil
}

// ApplyOps 逐条 CAS 写入（单事务；每条 op 用 savepoint 隔离）。
//
// 约定（2026-12-04 线上故障后加固）：
//   - 某条 op 的载荷本身不合法 → 只回滚该条，返回 status=error + reason，其余照常提交；
//   - 派生索引写失败 → 不影响主密文写入，标记 index_pending 并留日志（客户端 backfill 会补）；
//   - 连接/鉴权/schema/上下文类错误 → 整批失败（见 IsolatableOpErr）。
func (s *Store) ApplyOps(ctx context.Context, accountID string, deviceID []byte, ops []OpInput) ([]OpResult, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// 序号自愈：若 account_seq 落后于 oplog（备份恢复、历史部分写入等），
	// 直接用 GREATEST 起步，否则每条 oplog 插入都会撞唯一约束、整个账号永久卡死。
	var nextSeq int64
	if err := tx.QueryRow(ctx, `SELECT GREATEST(next_seq, COALESCE((SELECT max(seq) FROM vault_oplog WHERE account_id=$1::uuid), 0) + 1)
		FROM account_seq WHERE account_id=$1::uuid FOR UPDATE`, accountID).Scan(&nextSeq); err != nil {
		return nil, err
	}
	results := make([]OpResult, 0, len(ops))
	for _, op := range ops {
		res, err := applyOneOp(ctx, tx, accountID, deviceID, op, nextSeq)
		if err != nil {
			if !IsolatableOpErr(err) {
				return nil, err
			}
			reason := OpErrorReason(err)
			slog.Default().Error("sync op isolated",
				"account", accountID, "item_id", hex.EncodeToString(op.ItemID),
				"kind", op.Kind, "reason", reason, "err", err)
			results = append(results, OpResult{
				OpID: op.OpID, ItemID: op.ItemID, Status: OpStatusError, Reason: reason,
			})
			continue
		}
		if res.Status == OpStatusOK {
			nextSeq++
		}
		results = append(results, res)
	}
	if _, err := tx.Exec(ctx, `UPDATE account_seq SET next_seq=$2,updated_at=now() WHERE account_id=$1::uuid`, accountID, nextSeq); err != nil {
		return nil, err
	}
	// 冲突、坏数据、索引降级都不回滚整批（原本会因单条问题把所有条目一起打死）。
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return results, nil
}

// applyOneOp 在 savepoint 内处理单条 op：要么整条生效，要么整条回滚，外层事务保持可用。
func applyOneOp(ctx context.Context, tx pgx.Tx, accountID string, deviceID []byte, op OpInput, seq int64) (OpResult, error) {
	sp, err := tx.Begin(ctx) // pgx：嵌套 Begin 用 SAVEPOINT 实现
	if err != nil {
		return OpResult{}, err
	}
	defer sp.Rollback(ctx)
	res, err := applyOneOpTx(ctx, sp, accountID, deviceID, op, seq)
	if err != nil {
		return OpResult{}, err
	}
	if err := sp.Commit(ctx); err != nil {
		return OpResult{}, err
	}
	return res, nil
}

func applyOneOpTx(ctx context.Context, tx pgx.Tx, accountID string, deviceID []byte, op OpInput, seq int64) (OpResult, error) {
	res := OpResult{OpID: op.OpID, ItemID: op.ItemID}
	// 幂等：op_id 已存在
	var dupSeq int64
	err := tx.QueryRow(ctx, `SELECT seq FROM vault_oplog WHERE account_id=$1::uuid AND op_id=$2`, accountID, op.OpID).Scan(&dupSeq)
	if err == nil {
		res.Status = OpStatusDuplicate
		res.Seq = dupSeq
		return res, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return OpResult{}, err
	}

	var cur Item
	err = tx.QueryRow(ctx, `SELECT rev,deleted,meta_ct,secret_ct FROM vault_item WHERE id=$1 AND account_id=$2::uuid FOR UPDATE`, op.ItemID, accountID).
		Scan(&cur.Rev, &cur.Deleted, &cur.MetaCT, &cur.SecretCT)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return OpResult{}, err
	}
	if !exists {
		cur.Rev = 0
		cur.Deleted = false
	}

	switch op.Kind {
	case "upsert":
		if exists && cur.Deleted {
			res.Status = OpStatusConflict
			return res, nil
		}
	case "delete":
		if !exists || cur.Deleted {
			res.Status = OpStatusConflict
			return res, nil
		}
	case "restore":
		if !exists || !cur.Deleted {
			res.Status = OpStatusConflict
			return res, nil
		}
	default:
		return OpResult{}, ErrConflict
	}
	if op.BaseRev != cur.Rev {
		res.Status = OpStatusConflict
		return res, nil
	}
	newRev := cur.Rev + 1
	if !exists {
		newRev = 1
	}
	deleted := op.Kind == "delete"
	// 墓碑保留最后一次内容密文（便于恢复/历史），delete 的 oplog 不携带 payload。
	effMeta, effSecret := op.MetaCT, op.SecretCT
	if deleted {
		effMeta, effSecret = cur.MetaCT, cur.SecretCT
	}
	if exists {
		if _, err := tx.Exec(ctx, `UPDATE vault_item SET rev=$3,meta_ct=$4,secret_ct=$5,deleted=$6,size=$7,updated_at=now()
			WHERE id=$1 AND account_id=$2::uuid`, op.ItemID, accountID, newRev, effMeta, effSecret, deleted, len(effMeta)+len(effSecret)); err != nil {
			return OpResult{}, err
		}
	} else {
		if _, err := tx.Exec(ctx, `INSERT INTO vault_item(id,account_id,rev,meta_ct,secret_ct,deleted,size)
			VALUES($1,$2::uuid,$3,$4,$5,$6,$7)`, op.ItemID, accountID, newRev, effMeta, effSecret, deleted, len(effMeta)+len(effSecret)); err != nil {
			return OpResult{}, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO item_version(item_id,account_id,rev,meta_ct,secret_ct,device_id)
		VALUES($1,$2::uuid,$3,$4,$5,$6)`, op.ItemID, accountID, newRev, effMeta, effSecret, deviceID); err != nil {
		return OpResult{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vault_oplog(account_id,seq,op_id,item_id,rev,kind,meta_ct,secret_ct,device_id)
		VALUES($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9)`, accountID, seq, op.OpID, op.ItemID, newRev, op.Kind, op.MetaCT, op.SecretCT, deviceID); err != nil {
		return OpResult{}, err
	}
	// 索引是派生数据：写不进去不能把主密文一起回滚，标记 pending 交给 backfill。
	if deleted {
		if err := markIndexDeleted(ctx, tx, accountID, op.ItemID, newRev); err != nil {
			res.IndexPending = true
			slog.Default().Warn("index tombstone skipped",
				"account", accountID, "item_id", hex.EncodeToString(op.ItemID), "err", err)
		}
	} else if op.Index != nil {
		mutation := *op.Index
		mutation.Rev = newRev
		if err := upsertIndex(ctx, tx, accountID, IndexItemInput{ItemID: op.ItemID, IndexMutation: mutation}); err != nil {
			res.IndexPending = true
			slog.Default().Warn("index write skipped",
				"account", accountID, "item_id", hex.EncodeToString(op.ItemID), "err", err)
		}
	}
	res.Status = OpStatusOK
	res.Rev = newRev
	res.Seq = seq
	return res, nil
}

// GetItem 返回单条（不存在 ErrNotFound）。
func (s *Store) GetItem(ctx context.Context, accountID string, itemID []byte) (*Item, error) {
	var it Item
	err := s.Pool.QueryRow(ctx, `SELECT id,rev,meta_ct,secret_ct,deleted,size,updated_at FROM vault_item
		WHERE id=$1 AND account_id=$2::uuid`, itemID, accountID).
		Scan(&it.ID, &it.Rev, &it.MetaCT, &it.SecretCT, &it.Deleted, &it.Size, &it.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &it, nil
}

// AuditInput 是审计上报事件（只含密文标签/上下文）。
type AuditInput struct {
	ID         []byte
	DeviceID   []byte
	ClientID   string
	Action     string
	ItemID     []byte
	Result     string
	Reason     string
	LabelCT    []byte
	ContextCT  []byte
	SignerType string
	TSClient   *time.Time
	// Field 是本次动作针对的字段名（copy/reveal/set 等；0010 起有值）。
	// 与 vault_item_index.field_keys 同一可见性级别（搜索索引本就明文）。
	Field string
}

// AuditView 是审计查询结果。
type AuditView struct {
	ID        []byte
	DeviceID  []byte
	ClientID  string
	Action    string
	ItemID    []byte
	Result    string
	Reason    string
	LabelCT   []byte
	ContextCT []byte
	TSServer  time.Time
	// 设备可读信息（LEFT JOIN device；设备已删除或老数据为空）
	DeviceHostname string
	DevicePlatform string
	// 条目主 key 名（LEFT JOIN vault_item_index；未建索引的旧条目为空）
	Title string
	// 本次动作针对的字段名（0010 起；老事件为空）
	Field string
}

// DeviceView 是设备列表项。
type DeviceView struct {
	ID         []byte
	Pubkey     []byte
	NameCT     []byte
	Platform   string
	Status     string
	CreatedAt  time.Time
	LastSeenAt *time.Time
	Hostname   string // 0009：主机名（老设备为空，由客户端下次同步补报）
}

// AppendAudit 追加审计事件（每账户哈希链串行）。
func (s *Store) AppendAudit(ctx context.Context, accountID string, ins []AuditInput) ([]string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, accountID); err != nil {
		return nil, err
	}
	var prev []byte
	err = tx.QueryRow(ctx, `SELECT event_hash FROM audit_event WHERE account_id=$1::uuid ORDER BY seq DESC LIMIT 1`, accountID).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if prev == nil {
		prev = make([]byte, 32)
	}
	accepted := make([]string, 0, len(ins))
	for _, in := range ins {
		canonical, err := auditCanonical(accountID, in)
		if err != nil {
			return nil, err
		}
		signerType := in.SignerType
		if signerType == "" {
			signerType = "device"
		}
		h := sha256.New()
		h.Write(prev)
		h.Write(canonical)
		evHash := h.Sum(nil)
		if _, err := tx.Exec(ctx, `INSERT INTO audit_event(id,account_id,device_id,client_id,action,item_id,result,reason_code,label_ct,context_ct,signer_type,prev_hash,event_hash,ts_client,field)
			VALUES($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			in.ID, accountID, in.DeviceID, in.ClientID, in.Action, in.ItemID, in.Result, in.Reason, in.LabelCT, in.ContextCT, signerType, prev, evHash, in.TSClient, in.Field); err != nil {
			return nil, err
		}
		prev = evHash
		accepted = append(accepted, hex.EncodeToString(in.ID))
	}
	return accepted, tx.Commit(ctx)
}

func auditCanonical(accountID string, in AuditInput) ([]byte, error) {
	// M2 简化：服务端使用固定字段顺序的 JSON 作为 canonical bytes；客户端验证协议在 M4 补 CBOR。
	v := struct {
		ID      string `json:"id"`
		Account string `json:"account"`
		Device  string `json:"device"`
		Client  string `json:"client"`
		Action  string `json:"action"`
		Item    string `json:"item"`
		Result  string `json:"result"`
		Reason  string `json:"reason"`
	}{hex.EncodeToString(in.ID), accountID, hex.EncodeToString(in.DeviceID), in.ClientID, in.Action, hex.EncodeToString(in.ItemID), in.Result, in.Reason}
	return json.Marshal(v)
}

// QueryAudit 分页查询（按 ts_server,id 游标；M2 只支持 action/device 过滤）。
func (s *Store) QueryAudit(ctx context.Context, accountID, action, deviceHex string, since, until *time.Time, limit int) ([]AuditView, error) {
	rows, _, err := s.QueryAuditPage(ctx, accountID, action, deviceHex, since, until, limit, 0)
	return rows, err
}

// QueryAuditPage 按页取审计（offset 分页 + 总数），供网页「一页内翻页」使用。
func (s *Store) QueryAuditPage(ctx context.Context, accountID, action, deviceHex string, since, until *time.Time, limit, offset int) ([]AuditView, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_event e
		WHERE e.account_id=$1::uuid
		AND ($2='' OR e.action=$2)
		AND ($3='' OR encode(e.device_id,'hex')=$3)
		AND ($4::timestamptz IS NULL OR e.ts_server >= $4)
		AND ($5::timestamptz IS NULL OR e.ts_server <= $5)`, accountID, action, deviceHex, since, until).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT e.id,e.device_id,e.client_id,e.action,e.item_id,e.result,COALESCE(e.reason_code,''),e.label_ct,e.context_ct,e.ts_server,
		COALESCE(d.hostname,''),COALESCE(d.platform,''),COALESCE(i.title,''),COALESCE(e.field,'')
		FROM audit_event e
		LEFT JOIN device d ON d.id=e.device_id
		LEFT JOIN vault_item_index i ON i.account_id=e.account_id AND i.item_id=e.item_id
		WHERE e.account_id=$1::uuid
		AND ($2='' OR e.action=$2)
		AND ($3='' OR encode(e.device_id,'hex')=$3)
		AND ($4::timestamptz IS NULL OR e.ts_server >= $4)
		AND ($5::timestamptz IS NULL OR e.ts_server <= $5)
		ORDER BY e.ts_server DESC, e.id DESC LIMIT $6 OFFSET $7`, accountID, action, deviceHex, since, until, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AuditView
	for rows.Next() {
		var v AuditView
		if err := rows.Scan(&v.ID, &v.DeviceID, &v.ClientID, &v.Action, &v.ItemID, &v.Result, &v.Reason, &v.LabelCT, &v.ContextCT, &v.TSServer, &v.DeviceHostname, &v.DevicePlatform, &v.Title, &v.Field); err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// ListDevices 列出账户设备。
func (s *Store) ListDevices(ctx context.Context, accountID string) ([]DeviceView, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id,pubkey,name_ct,platform,status,created_at,last_seen_at,COALESCE(hostname,'') FROM device WHERE account_id=$1::uuid ORDER BY created_at`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceView
	for rows.Next() {
		var d DeviceView
		if err := rows.Scan(&d.ID, &d.Pubkey, &d.NameCT, &d.Platform, &d.Status, &d.CreatedAt, &d.LastSeenAt, &d.Hostname); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevice 撤销设备（保留行，清 device_wrap）。
func (s *Store) RevokeDevice(ctx context.Context, accountID string, deviceID []byte) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE device SET status='revoked',device_wrap=NULL,revoked_at=now()
		WHERE id=$1 AND account_id=$2::uuid AND status<>'revoked'`, deviceID, accountID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// LockAll 远程锁定所有设备：lock_epoch+1。
func (s *Store) LockAll(ctx context.Context, accountID string) (int64, error) {
	var epoch int64
	err := s.Pool.QueryRow(ctx, `INSERT INTO account_state(account_id,lock_epoch) VALUES($1::uuid,2)
		ON CONFLICT (account_id) DO UPDATE SET lock_epoch=account_state.lock_epoch+1, updated_at=now()
		RETURNING lock_epoch`, accountID).Scan(&epoch)
	if err != nil {
		return 0, err
	}
	return epoch, nil
}

// RegisterDevice 创建 pending 设备（新设备尚未有 active 身份时由账户会话发起）。
func (s *Store) RegisterDevice(ctx context.Context, accountID string, pubkey, nameCT []byte, platform string, hostname string) ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO device(id,account_id,name_ct,platform,pubkey,status,hostname)
		VALUES($1,$2::uuid,$3,$4,$5,'pending',$6)`, id, accountID, nameCT, platform, pubkey, hostname); err != nil {
		return nil, err
	}
	return id, nil
}

// ApproveDevice 旧设备批准新设备：写入一次性 grant。
func (s *Store) ApproveDevice(ctx context.Context, accountID string, approverID, newDeviceID, ephemeralPub, grantCT, nonce []byte, exp time.Time) error {
	var status string
	if err := s.Pool.QueryRow(ctx, `SELECT status FROM device WHERE id=$1 AND account_id=$2::uuid`, approverID, accountID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDevice
		}
		return err
	}
	if status != "active" {
		return ErrDevice
	}
	gid := make([]byte, 16)
	if _, err := rand.Read(gid); err != nil {
		return err
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO device_grant(id,account_id,new_device_id,ephemeral_pub,grant_ct,nonce,exp)
		VALUES($1,$2::uuid,$3,$4,$5,$6,$7)`, gid, accountID, newDeviceID, ephemeralPub, grantCT, nonce, exp)
	return err
}

// Grant 是未使用的一次性批准数据。
type Grant struct {
	EphemeralPub []byte
	GrantCT      []byte
	Nonce        []byte
	Exp          time.Time
}

// TakeGrant 取新设备的 grant 并标记已用（一次性）。
func (s *Store) TakeGrant(ctx context.Context, accountID string, newDeviceID []byte) (*Grant, error) {
	var g Grant
	err := s.Pool.QueryRow(ctx, `UPDATE device_grant SET used_at=now()
		WHERE id=(SELECT id FROM device_grant WHERE account_id=$1::uuid AND new_device_id=$2 AND used_at IS NULL AND exp > now() ORDER BY created_at DESC LIMIT 1)
		RETURNING ephemeral_pub,grant_ct,nonce,exp`, accountID, newDeviceID).
		Scan(&g.EphemeralPub, &g.GrantCT, &g.Nonce, &g.Exp)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// CompleteDevice 新设备用 grant 解出 ARK 后上传 device_wrap，激活设备。
func (s *Store) CompleteDevice(ctx context.Context, accountID string, newDeviceID, deviceWrap []byte) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE device SET status='active',device_wrap=$3
		WHERE id=$1 AND account_id=$2::uuid AND status='pending'`, newDeviceID, accountID, deviceWrap)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ChangeView 是账户级变更记录（条目版本）。
type ChangeView struct {
	ItemID    []byte
	Rev       int64
	DeviceID  []byte
	CreatedAt time.Time
	// 条目名（LEFT JOIN vault_item_index，与搜索同一事实源；未建索引的旧条目为空）
	Title string
	// 设备可读信息（LEFT JOIN device）
	DeviceHostname string
	DevicePlatform string
}

// QueryChanges 返回账户最近变更（item_version，按时间倒序分页）。
func (s *Store) QueryChanges(ctx context.Context, accountID string, before *time.Time, limit int) ([]ChangeView, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `SELECT v.item_id,v.rev,v.device_id,v.created_at,
		COALESCE(i.title,''),COALESCE(d.hostname,''),COALESCE(d.platform,'')
		FROM item_version v
		LEFT JOIN vault_item_index i ON i.account_id=v.account_id AND i.item_id=v.item_id
		LEFT JOIN device d ON d.id=v.device_id
		WHERE v.account_id=$1::uuid AND ($2::timestamptz IS NULL OR v.created_at < $2)
		ORDER BY v.created_at DESC LIMIT $3`, accountID, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChangeView
	for rows.Next() {
		var v ChangeView
		if err := rows.Scan(&v.ItemID, &v.Rev, &v.DeviceID, &v.CreatedAt, &v.Title, &v.DeviceHostname, &v.DevicePlatform); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// LockEpoch 返回账户锁定世代（无记录时为 1）。
func (s *Store) LockEpoch(ctx context.Context, accountID string) (int64, error) {
	var epoch int64 = 1
	err := s.Pool.QueryRow(ctx, `SELECT lock_epoch FROM account_state WHERE account_id=$1::uuid`, accountID).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return 1, nil
	}
	return epoch, err
}

// DeviceByPubkey 按 (account_id,pubkey) 查设备；用于 enroll 幂等（同一设备重试不再报 500）。
func (s *Store) DeviceByPubkey(ctx context.Context, accountID string, pubkey []byte) (*DeviceView, error) {
	var d DeviceView
	err := s.Pool.QueryRow(ctx, `SELECT id,pubkey,name_ct,platform,status,created_at,last_seen_at
		FROM device WHERE account_id=$1::uuid AND pubkey=$2 ORDER BY created_at LIMIT 1`, accountID, pubkey).
		Scan(&d.ID, &d.Pubkey, &d.NameCT, &d.Platform, &d.Status, &d.CreatedAt, &d.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDevice
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// DevicePubkey 返回设备公钥与状态（不存在 ErrDevice）。
func (s *Store) DevicePubkey(ctx context.Context, accountID string, deviceID []byte) ([]byte, string, error) {
	var pub []byte
	var status string
	err := s.Pool.QueryRow(ctx, `SELECT pubkey,status FROM device WHERE id=$1 AND account_id=$2::uuid`, deviceID, accountID).Scan(&pub, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrDevice
	}
	if err != nil {
		return nil, "", err
	}
	return pub, status, nil
}

// DeviceByID 按设备 ID 反查归属账户与公钥/状态（设备签名即凭证时用）。
// device.id 是全局主键，因此不需要先知道 account_id。
func (s *Store) DeviceByID(ctx context.Context, deviceID []byte) (accountID string, pubkey []byte, status string, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT account_id::text,pubkey,status FROM device WHERE id=$1`, deviceID).
		Scan(&accountID, &pubkey, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, "", ErrDevice
	}
	if err != nil {
		return "", nil, "", err
	}
	return accountID, pubkey, status, nil
}

// SetDeviceHostname 老设备补报主机名（只允许本账户 active 设备改自己）。
func (s *Store) SetDeviceHostname(ctx context.Context, accountID string, deviceID []byte, hostname string) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE device SET hostname=$3
		WHERE id=$1 AND account_id=$2::uuid AND status='active'`, deviceID, accountID, hostname)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrDevice
	}
	return nil
}

// ExportAudit 导出审计（最多 10000 条；M2 简化，按 ts_server 倒序）。
func (s *Store) ExportAudit(ctx context.Context, accountID, action, deviceHex string, since, until *time.Time) ([]AuditView, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id,device_id,client_id,action,item_id,result,COALESCE(reason_code,''),label_ct,context_ct,ts_server
		FROM audit_event WHERE account_id=$1::uuid
		AND ($2='' OR action=$2)
		AND ($3='' OR encode(device_id,'hex')=$3)
		AND ($4::timestamptz IS NULL OR ts_server >= $4)
		AND ($5::timestamptz IS NULL OR ts_server <= $5)
		ORDER BY ts_server DESC LIMIT 10000`, accountID, action, deviceHex, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditView
	for rows.Next() {
		var v AuditView
		if err := rows.Scan(&v.ID, &v.DeviceID, &v.ClientID, &v.Action, &v.ItemID, &v.Result, &v.Reason, &v.LabelCT, &v.ContextCT, &v.TSServer); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CountDevices 返回账户下未撤销设备数（用于设备上限预留）。
func (s *Store) CountDevices(ctx context.Context, accountID string) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM device WHERE account_id=$1::uuid AND status <> 'revoked'`, accountID).Scan(&n)
	return n, err
}

// DeleteAccount 删除账户及全部数据（FK 级联）。
func (s *Store) DeleteAccount(ctx context.Context, accountID string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM account_keys WHERE account_id=$1::uuid`, accountID)
	return err
}

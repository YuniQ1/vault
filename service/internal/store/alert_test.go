package store

import (
	"bytes"
	"context"
	"testing"
)

func TestRecordAlertSentAppendsHashChain(t *testing.T) {
	s := integrationStore(t)
	ctx := context.Background()
	account := "05405400-0000-4000-8000-000000000054"
	if _, err := s.Pool.Exec(ctx, `DELETE FROM account_keys WHERE account_id=$1::uuid`, account); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.Pool.Exec(context.Background(), `DELETE FROM account_keys WHERE account_id=$1::uuid`, account)
	})
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap,recovery_wrap)
		VALUES($1::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex'),decode('00','hex'))`, account); err != nil {
		t.Fatal(err)
	}

	// 连续发送同类预警也必须成功：事件 ID 随机，且都进入账户审计链。
	for i := 0; i < 2; i++ {
		if err := s.RecordAlertSent(ctx, account, "alert_single_device"); err != nil {
			t.Fatalf("record alert %d: %v", i, err)
		}
	}
	rows, err := s.Pool.Query(ctx, `SELECT prev_hash,event_hash FROM audit_event WHERE account_id=$1::uuid ORDER BY seq`, account)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var prevHashes, eventHashes [][]byte
	for rows.Next() {
		var prev, hash []byte
		if err := rows.Scan(&prev, &hash); err != nil {
			t.Fatal(err)
		}
		prevHashes = append(prevHashes, prev)
		eventHashes = append(eventHashes, hash)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(prevHashes) != 2 {
		t.Fatalf("got %d audit events, want 2", len(prevHashes))
	}
	if len(prevHashes[0]) != 32 || len(eventHashes[0]) != 32 || len(eventHashes[1]) != 32 {
		t.Fatalf("invalid hash lengths: %d %d %d", len(prevHashes[0]), len(eventHashes[0]), len(eventHashes[1]))
	}
	if !bytes.Equal(prevHashes[1], eventHashes[0]) {
		t.Fatal("second alert is not linked to the first event hash")
	}
	if bytes.Equal(eventHashes[0], make([]byte, 32)) || bytes.Equal(eventHashes[1], make([]byte, 32)) {
		t.Fatal("event hash must not be empty/zero")
	}

	// 无设备账户的时间字段为 NULL，不应导致风险指标查询失败。
	metrics, err := s.GetAlertMetrics(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if metrics.DeviceCount != 0 || metrics.FirstDeviceCreatedAt != nil {
		t.Fatalf("unexpected device metrics: %+v", metrics)
	}
}

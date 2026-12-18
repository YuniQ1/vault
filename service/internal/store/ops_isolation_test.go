package store

import (
	"context"
	"strings"
	"testing"
)

// 2026-12-04 线上故障回归：派生索引写不进去时，主密文必须照常写入、整批不得回滚。
func TestApplyOpsIndexFailureStillWritesContent(t *testing.T) {
	s := integrationStore(t)
	ctx := context.Background()
	account := "11111111-1111-1111-1111-111111111111"
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap)
		VALUES($1::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_seq(account_id) VALUES($1::uuid)`, account); err != nil {
		t.Fatal(err)
	}

	badID := []byte("aaaaaaaaaaaaaaaa")
	goodID := []byte("bbbbbbbbbbbbbbbb")
	results, err := s.ApplyOps(ctx, account, []byte("device-device-01"), []OpInput{
		{
			OpID: []byte("1111111111111111"), ItemID: badID, BaseRev: 0, Kind: "upsert",
			MetaCT: []byte{1}, SecretCT: []byte{2},
			// 标题不合法 → 索引归一化失败（就是 2026-12-04 那类问题的形态）
			Index: &IndexMutation{Title: "bad\nline", FieldKeys: []string{"ak"}},
		},
		{
			OpID: []byte("2222222222222222"), ItemID: goodID, BaseRev: 0, Kind: "upsert",
			MetaCT: []byte{3}, SecretCT: []byte{4},
			Index: &IndexMutation{Title: "good-item", FieldKeys: []string{"ak"}},
		},
	})
	if err != nil {
		t.Fatalf("整批不应失败：%v", err)
	}
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	for _, res := range results {
		if res.Status != OpStatusOK {
			t.Fatalf("op %x status = %s reason=%s", res.OpID, res.Status, res.Reason)
		}
	}
	if !results[0].IndexPending {
		t.Fatal("坏索引的那条应标记 index_pending")
	}
	if results[1].IndexPending {
		t.Fatal("正常条目不应标记 index_pending")
	}

	// 主密文两条都在（索引坏不影响数据）
	var items int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM vault_item WHERE account_id=$1::uuid`, account).Scan(&items); err != nil {
		t.Fatal(err)
	}
	if items != 2 {
		t.Fatalf("vault_item = %d, want 2（坏索引不应回滚主密文）", items)
	}
	// 索引只落了正常那条
	var indexed int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM vault_item_index WHERE account_id=$1::uuid`, account).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if indexed != 1 {
		t.Fatalf("vault_item_index = %d, want 1", indexed)
	}
	// oplog 两条都有，序号连续
	var ops int
	var maxSeq int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*), COALESCE(max(seq),0) FROM vault_oplog WHERE account_id=$1::uuid`, account).Scan(&ops, &maxSeq); err != nil {
		t.Fatal(err)
	}
	if ops != 2 || maxSeq != 2 {
		t.Fatalf("oplog ops=%d max_seq=%d, want 2/2", ops, maxSeq)
	}
}

// 序号自愈：account_seq 落后于 oplog 时不能让所有写入都撞唯一约束。
func TestApplyOpsSeqSelfHeals(t *testing.T) {
	s := integrationStore(t)
	ctx := context.Background()
	account := "33333333-3333-3333-3333-333333333333"
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap)
		VALUES($1::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	// 故意把 account_seq 设为 1，但 oplog 里已经有 seq=1..3
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_seq(account_id,next_seq) VALUES($1::uuid,1)`, account); err != nil {
		t.Fatal(err)
	}
	id := []byte("0123456789abcdef")
	if _, err := s.Pool.Exec(ctx, `INSERT INTO vault_oplog(account_id,seq,op_id,item_id,rev,kind,meta_ct,secret_ct,device_id)
		VALUES($1::uuid,1,decode('01','hex'),$2,1,'upsert',decode('01','hex'),decode('02','hex'),decode('00','hex')),
		      ($1::uuid,3,decode('03','hex'),$2,3,'upsert',decode('01','hex'),decode('02','hex'),decode('00','hex'))`, account, id); err != nil {
		t.Fatal(err)
	}
	results, err := s.ApplyOps(ctx, account, []byte("device-device-01"), []OpInput{{
		OpID: []byte("4444444444444444"), ItemID: []byte("cccccccccccccccc"), BaseRev: 0, Kind: "upsert",
		MetaCT: []byte{1}, SecretCT: []byte{2},
		Index: &IndexMutation{Title: "heal", FieldKeys: []string{"ak"}},
	}})
	if err != nil {
		t.Fatalf("序号漂移不应导致同步失败：%v", err)
	}
	if results[0].Status != OpStatusOK {
		t.Fatalf("status = %s reason=%s", results[0].Status, results[0].Reason)
	}
	if results[0].Seq != 4 {
		t.Fatalf("seq = %d, want 4（应为 max(seq)+1）", results[0].Seq)
	}
}

// 坏数据只隔离那一条：非法 kind 仍应按冲突/错误处理，不能拖累正常条目落库。
func TestApplyOpsIsolatesBadOp(t *testing.T) {
	s := integrationStore(t)
	ctx := context.Background()
	account := "44444444-4444-4444-4444-444444444444"
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap)
		VALUES($1::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_seq(account_id) VALUES($1::uuid)`, account); err != nil {
		t.Fatal(err)
	}
	// 超长字段名 → 索引归一化报错；当前已降级为 index_pending，主密文仍要落库。
	longKey := strings.Repeat("k", 65) // 上限 64
	results, err := s.ApplyOps(ctx, account, []byte("device-device-01"), []OpInput{
		{OpID: []byte("5555555555555555"), ItemID: []byte("dddddddddddddddd"), BaseRev: 0, Kind: "upsert",
			MetaCT: []byte{1}, SecretCT: []byte{2},
			Index: &IndexMutation{Title: "x", FieldKeys: []string{longKey}}},
		{OpID: []byte("6666666666666666"), ItemID: []byte("eeeeeeeeeeeeeeee"), BaseRev: 0, Kind: "upsert",
			MetaCT: []byte{3}, SecretCT: []byte{4},
			Index: &IndexMutation{Title: "y", FieldKeys: []string{"ak"}}},
	})
	if err != nil {
		t.Fatalf("unexpected batch error: %v", err)
	}
	if len(results) != 2 || results[0].Status != OpStatusOK || results[1].Status != OpStatusOK {
		t.Fatalf("results = %+v", results)
	}
	if !results[0].IndexPending || results[1].IndexPending {
		t.Fatalf("index_pending flags = %v/%v", results[0].IndexPending, results[1].IndexPending)
	}
}

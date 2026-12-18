package store

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/YuniQ1/vault/service/internal/migrate"
)

func TestNormalizeIndexMutation(t *testing.T) {
	valid, err := NormalizeIndexMutation(IndexMutation{Title: " aliyun-aksk ", FieldKeys: []string{"ak", "sk"}})
	if err != nil || valid.Title != "aliyun-aksk" {
		t.Fatalf("valid mutation failed: %+v %v", valid, err)
	}
	// 2026-12-04：重复字段名不再报错，而是大小写不敏感去重（保留首次写法与顺序）。
	dedup, err := NormalizeIndexMutation(IndexMutation{Title: " TAPD-token ", FieldKeys: []string{"ak", "AK", " sk ", "sk"}})
	if err != nil {
		t.Fatalf("duplicate field keys should be deduped, got %v", err)
	}
	if got := strings.Join(dedup.FieldKeys, "|"); got != "ak|sk" {
		t.Fatalf("dedupe result = %q, want %q", got, "ak|sk")
	}
	if dedup.Title != "TAPD-token" {
		t.Fatalf("title trim = %q", dedup.Title)
	}
	for _, tt := range []IndexMutation{
		{Title: ""},
		{Title: "bad\nkey"},
		{Title: "x", FieldKeys: []string{"bad\nkey"}},
		{Title: "x", FieldKeys: []string{""}},
	} {
		if _, err := NormalizeIndexMutation(tt); err == nil {
			t.Fatalf("expected rejection: %+v", tt)
		}
	}
}

func TestEscapeLike(t *testing.T) {
	if got := EscapeLike(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Fatalf("got %q", got)
	}
}

func integrationStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("LKV_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LKV_TEST_DATABASE_URL not set")
	}
	if err := migrate.Up(dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// CASCADE：account_keys 被审计等表引用，逐个 TRUNCATE 会撞外键。
	if _, err := pool.Exec(context.Background(), `TRUNCATE vault_item_index, vault_oplog, item_version,
		vault_item, account_seq, device, account_keys CASCADE`); err != nil {
		t.Fatal(err)
	}
	return New(pool)
}

func TestIndexApplyBackfillAndSearch(t *testing.T) {
	s := integrationStore(t)
	ctx := context.Background()
	account := "11111111-1111-1111-1111-111111111111"
	other := "22222222-2222-2222-2222-222222222222"
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap)
		VALUES($1::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex')),
		($2::uuid,'{}',decode('00','hex'),decode('00','hex'),decode('00','hex'))`, account, other); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO account_seq(account_id) VALUES($1::uuid),($2::uuid)`, account, other); err != nil {
		t.Fatal(err)
	}
	id := []byte("0123456789abcdef")
	_, err := s.ApplyOps(ctx, account, []byte("device-device-01"), []OpInput{{
		OpID: []byte("1234567890abcdef"), ItemID: id, BaseRev: 0, Kind: "upsert",
		MetaCT: []byte{1}, SecretCT: []byte{2},
		Index: &IndexMutation{Title: "aliyun-aksk", FieldKeys: []string{"ak", "sk"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	page, err := s.SearchIndex(ctx, account, "AK", 1, 20)
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("search failed: %+v %v", page, err)
	}
	if page.Items[0].Title != "aliyun-aksk" || len(page.Items[0].FieldKeys) != 2 {
		t.Fatalf("unexpected item: %+v", page.Items[0])
	}
	otherPage, err := s.SearchIndex(ctx, other, "AK", 1, 20)
	if err != nil || otherPage.Total != 0 {
		t.Fatalf("cross-account leak: %+v %v", otherPage, err)
	}
	status, err := s.ApplyIndexBackfill(ctx, account, []IndexItemInput{{ItemID: id, IndexMutation: IndexMutation{Rev: 1, Title: "aliyun-aksk", FieldKeys: []string{"ak", "sk"}}}})
	if err != nil || status[0] != "applied" {
		t.Fatalf("backfill: %v %v", status, err)
	}
	stale, err := s.ApplyIndexBackfill(ctx, account, []IndexItemInput{{ItemID: id, IndexMutation: IndexMutation{Rev: 0, Title: "old", FieldKeys: []string{"old"}}}})
	if err != nil || stale[0] != "stale" {
		t.Fatalf("stale: %v %v", stale, err)
	}
	if _, err := s.ApplyOps(ctx, account, []byte("device-device-01"), []OpInput{{OpID: []byte("fedcba0987654321"), ItemID: id, BaseRev: 1, Kind: "delete"}}); err != nil {
		t.Fatal(err)
	}
	deleted, err := s.SearchIndex(ctx, account, "", 1, 20)
	if err != nil || deleted.Total != 0 {
		t.Fatalf("deleted visible: %+v %v", deleted, err)
	}
}

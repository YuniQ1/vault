package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/YuniQ1/vault/service/internal/migrate"
	"github.com/YuniQ1/vault/service/internal/store"
)

func TestSecureReturnsOnlyCiphertextAndRequiredWraps(t *testing.T) {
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
	defer pool.Close()
	account := "44444444-4444-4444-4444-444444444444"
	for _, table := range []string{"vault_item_index", "vault_oplog", "item_version", "vault_item", "account_seq", "account_keys"} {
		if _, err := pool.Exec(context.Background(), "TRUNCATE "+table+" CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap,recovery_wrap)
		VALUES($1::uuid,'{"alg":"argon2id"}',decode('01','hex'),decode('02','hex'),decode('03','hex'),decode('04','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO account_seq(account_id) VALUES($1::uuid)`, account); err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	if _, err := st.ApplyOps(context.Background(), account, []byte("device-device-01"), []store.OpInput{{
		OpID: []byte("1234567890abcdef"), ItemID: []byte("0123456789abcdef"), BaseRev: 0, Kind: "upsert",
		MetaCT: []byte("meta-ciphertext"), SecretCT: []byte("secret-ciphertext"),
		Index: &store.IndexMutation{Title: "aliyun-aksk", FieldKeys: []string{"ak", "sk"}},
	}}); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}
	req := httptest.NewRequest(http.MethodGet, "/vault/api/v1/credentials/secure", nil)
	rec := httptest.NewRecorder()
	s.handleSecure(rec, req, devCtx{accountID: account, bff: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"kdf", "salt", "master_wrap", "meta_wrap", "items"} {
		if _, ok := response[key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
	if _, exists := response["recovery_wrap"]; exists {
		t.Fatal("secure response must not include recovery_wrap")
	}
	body := rec.Body.String()
	if strings.Contains(body, "password") || strings.Contains(body, "master-password") {
		t.Fatalf("unexpected plaintext field: %s", body)
	}
	items := response["items"].([]any)
	item := items[0].(map[string]any)
	if item["title"] != "aliyun-aksk" {
		t.Fatalf("missing item title: %v", item)
	}
	// secret_ct 走 base64（2026-12-04：原来直接比对原文，随接口编码变化就假红）。
	encoded, _ := item["secret_ct"].(string)
	rawSecret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("secret_ct not base64: %v (%s)", err, encoded)
	}
	if string(rawSecret) != "secret-ciphertext" {
		t.Fatalf("secret_ct mismatch: %q", string(rawSecret))
	}
}

func TestSecureRejectsNonBFFAndDoesNotBroadenBFF(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/vault/api/v1/credentials/secure", nil)
	rec := httptest.NewRecorder()
	s.handleSecure(rec, req, devCtx{accountID: "account"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d", rec.Code)
	}
	if !bffAllowed(http.MethodGet, "/vault/api/v1/credentials/secure") {
		t.Fatal("first-party BFF should read secure ciphertext")
	}
	if bffAllowed(http.MethodPost, "/vault/api/v1/credentials/secure") {
		t.Fatal("secure endpoint must be read-only")
	}
}

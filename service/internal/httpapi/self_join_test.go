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

func TestSelfJoinReturnsEncryptedWrapsWithoutRecovery(t *testing.T) {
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
	account := "33333333-3333-3333-3333-333333333333"
	for _, table := range []string{"device", "account_seq", "account_keys"} {
		if _, err := pool.Exec(context.Background(), "TRUNCATE "+table+" CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap,recovery_wrap)
		VALUES($1::uuid,'{"alg":"argon2id"}',decode('01','hex'),decode('02','hex'),decode('03','hex'),decode('04','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: store.New(pool)}
	body := `{"pubkey":"` + base64.StdEncoding.EncodeToString([]byte("pubkey")) + `","name_ct":"` + base64.StdEncoding.EncodeToString([]byte("name")) + `","platform":"macos"}`
	req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/devices/self-join", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleSelfJoin(rec, req, devCtx{accountID: account})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"device_id", "salt", "master_wrap", "meta_wrap", "kdf"} {
		if _, ok := response[key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
	if _, exists := response["recovery_wrap"]; exists {
		t.Fatal("self join must not return recovery_wrap")
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "recovery") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}

	// 同一设备密钥重复 login 必须幂等：active 也继续返回 wraps 而不是 409。
	req2 := httptest.NewRequest(http.MethodPost, "/vault/api/v1/devices/self-join", strings.NewReader(body))
	rec2 := httptest.NewRecorder()
	s.handleSelfJoin(rec2, req2, devCtx{accountID: account})
	if rec2.Code != http.StatusOK {
		t.Fatalf("repeat self join got %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestSelfJoinRejectsBFFAndBadFields(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/vault/api/v1/devices/self-join", strings.NewReader(`{"pubkey":"","name_ct":""}`))
	rec := httptest.NewRecorder()
	s.handleSelfJoin(rec, req, devCtx{accountID: "account", bff: true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d", rec.Code)
	}
	if bffAllowed(http.MethodPost, "/vault/api/v1/devices/self-join") {
		t.Fatal("BFF must not self join")
	}
}

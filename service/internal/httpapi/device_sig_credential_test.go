package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/YuniQ1/vault/service/internal/migrate"
	"github.com/YuniQ1/vault/service/internal/store"
)

// signDevice 按 device_sig.go 的 canonical 规则签名。
func signDevice(t *testing.T, sk *ecdsa.PrivateKey, method, path, query, bodyHash, deviceID, ts, nonce string) string {
	t.Helper()
	canonical := method + "\n" + path + "\n" + query + "\n" + bodyHash + "\n" + deviceID + "\n" + ts + "\n" + nonce
	h := sha256.Sum256([]byte(canonical))
	sig, err := ecdsa.SignASN1(rand.Reader, sk, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// 设备签名即凭证：无 Bearer、设备 active 时应放行；设备被撤销后立即拒绝。
// 这正是「CLI 登录永不过期，除非管理页清理设备或主动登出」的实现口径。
func TestDeviceSignatureIsCredential(t *testing.T) {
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
	for _, table := range []string{"vault_item_index", "vault_oplog", "item_version", "vault_item", "account_seq", "account_keys"} {
		if _, err := pool.Exec(context.Background(), "TRUNCATE "+table+" CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
	account := "55555555-5555-5555-5555-555555555555"
	if _, err := pool.Exec(context.Background(), `INSERT INTO account_keys(account_id,kdf_json,salt,master_wrap,meta_wrap)
		VALUES($1::uuid,'{"alg":"argon2id"}',decode('01','hex'),decode('02','hex'),decode('03','hex'))`, account); err != nil {
		t.Fatal(err)
	}
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(elliptic.P256(), sk.PublicKey.X, sk.PublicKey.Y)
	deviceID := []byte("0123456789abcdef")
	devHex := hex.EncodeToString(deviceID)
	if _, err := pool.Exec(context.Background(), `INSERT INTO device(id,account_id,name_ct,platform,pubkey,status)
		VALUES($1,$2::uuid,decode('00','hex'),'linux',$3,'active')`, deviceID, account, pub); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LKV_REQUIRE_DEVICE_SIG", "1")
	st := store.New(pool)
	s := New(st, nil) // Verifier=nil：强制走设备签名路径
	handler := s.dev(func(w http.ResponseWriter, r *http.Request, c devCtx) {
		if c.accountID != account || hex.EncodeToString(c.deviceID) != devHex {
			t.Errorf("unexpected ctx: %+v", c)
		}
		w.WriteHeader(http.StatusOK)
	})

	call := func(method, path, query string, body []byte) int {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := hex.EncodeToString(randomBytes(16))
		bodyHash := sha256.Sum256(body)
		sig := signDevice(t, sk, method, path, query, hex.EncodeToString(bodyHash[:]), devHex, ts, nonce)
		req := httptest.NewRequest(method, path+"?"+query, nil)
		req.Header.Set("X-LKV-Device", devHex)
		req.Header.Set("X-LKV-Timestamp", ts)
		req.Header.Set("X-LKV-Nonce", nonce)
		req.Header.Set("X-LKV-Signature", sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := call(http.MethodGet, "/vault/api/v1/sync", "cursor=0", []byte{}); code != http.StatusOK {
		t.Fatalf("active device signature should pass, got %d", code)
	}

	// 管理页撤销设备 → 签名立刻失效。
	if _, err := pool.Exec(context.Background(), `UPDATE device SET status='revoked' WHERE id=$1`, deviceID); err != nil {
		t.Fatal(err)
	}
	if code := call(http.MethodGet, "/vault/api/v1/sync", "cursor=0", []byte{}); code != http.StatusForbidden {
		t.Fatalf("revoked device must be rejected, got %d", code)
	}

	// 引导类接口仍然必须带 Bearer（设备签名不能自举）。
	if code := call(http.MethodPost, "/vault/api/v1/keys/bootstrap", "", []byte("{}")); code != http.StatusUnauthorized {
		t.Fatalf("bootstrap must require bearer, got %d", code)
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

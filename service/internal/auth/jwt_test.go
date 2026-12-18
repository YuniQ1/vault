package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerify(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-kid"
	jwks := map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": kid,
		"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer srv.Close()

	v := NewVerifier("https://linkee.top/auth", srv.URL, []string{"linkee-internal", "https://linkee.top/vault"})
	mint := func(aud any, exp time.Duration) string {
		claims := jwt.MapClaims{"iss": "https://linkee.top/auth", "sub": "11111111-1111-1111-1111-111111111111", "aud": aud, "exp": time.Now().Add(exp).Unix(), "scope": "openid"}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	c, err := v.Verify(mint("linkee-internal", time.Minute))
	if err != nil || c.Subject == "" {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := v.Verify(mint("https://linkee.top/vault", time.Minute)); err != nil {
		t.Fatalf("vault aud rejected: %v", err)
	}
	if _, err := v.Verify(mint("other-aud", time.Minute)); err == nil {
		t.Fatal("wrong aud accepted")
	}
	if _, err := v.Verify(mint("linkee-internal", -time.Minute)); err == nil {
		t.Fatal("expired accepted")
	}
}

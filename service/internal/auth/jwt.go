// Package auth 提供 auth-service JWT 离线验签（OIDC access token）。
package auth

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrTokenInvalid = errors.New("token invalid")
)

// Verifier 校验 auth-service 签发的 RS256 JWT（JWKS 缓存 10 分钟）。
type Verifier struct {
	Issuer    string
	Audiences []string
	JWKSURL   string

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
	client    *http.Client
}

func NewVerifier(issuer, jwksURL string, audiences []string) *Verifier {
	return &Verifier{Issuer: issuer, JWKSURL: jwksURL, Audiences: audiences, client: &http.Client{Timeout: 5 * time.Second}}
}

func (v *Verifier) refresh() error {
	resp, err := v.client.Get(v.JWKSURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.KTY != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 {
			continue
		}
		var e int
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		keys[k.KID] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	}
	if len(keys) == 0 {
		return errors.New("jwks has no rsa keys")
	}
	v.mu.Lock()
	v.keys = keys
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func (v *Verifier) keyFor(kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	k, ok := v.keys[kid]
	stale := time.Since(v.fetchedAt) > 10*time.Minute
	v.mu.RUnlock()
	if ok && !stale {
		return k, nil
	}
	if err := v.refresh(); err != nil {
		if ok {
			return k, nil // 缓存兜底
		}
		return nil, err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok = v.keys[kid]
	if !ok {
		return nil, ErrTokenInvalid
	}
	return k, nil
}

// Claims 是需要的令牌字段。
type Claims struct {
	Subject string
	Scope   string
}

// Verify 校验 JWT；返回 sub（账户 UUID）。
func (v *Verifier) Verify(raw string) (*Claims, error) {
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}))
	tok, err := parser.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.keyFor(kid)
	})
	if err != nil || !tok.Valid {
		return nil, ErrUnauthorized
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, ErrTokenInvalid
	}
	if iss, _ := claims["iss"].(string); iss != v.Issuer {
		return nil, ErrTokenInvalid
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, ErrTokenInvalid
	}
	// aud 允许字符串或数组
	audOK := false
	switch aud := claims["aud"].(type) {
	case string:
		audOK = v.contains(aud)
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && v.contains(s) {
				audOK = true
			}
		}
	}
	if !audOK {
		return nil, ErrTokenInvalid
	}
	scope, _ := claims["scope"].(string)
	return &Claims{Subject: sub, Scope: scope}, nil
}

func (v *Verifier) contains(a string) bool {
	for _, x := range v.Audiences {
		if x == a {
			return true
		}
	}
	return false
}

// 设备请求签名校验（crypto §5.5；M6）。
package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type nonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newNonceCache() *nonceCache { return &nonceCache{seen: map[string]time.Time{}} }

func (n *nonceCache) take(nonce string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	for k, t := range n.seen {
		if now.Sub(t) > 5*time.Minute {
			delete(n.seen, k)
		}
	}
	if _, ok := n.seen[nonce]; ok {
		return false
	}
	n.seen[nonce] = now
	return true
}

// verifyDeviceSignature 校验 X-LKV-Timestamp/Nonce/Signature。
func verifyDeviceSignature(pub []byte, r *http.Request, body []byte) bool {
	if r.URL.Path == "/vault/api/v1/keys/bootstrap" {
		return true // 首台设备尚无 active 公钥
	}
	tsStr := r.Header.Get("X-LKV-Timestamp")
	nonce := r.Header.Get("X-LKV-Nonce")
	sigB64 := r.Header.Get("X-LKV-Signature")
	if tsStr == "" || nonce == "" || sigB64 == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || abs(time.Now().Unix()-ts) > 120 {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	bodyHash := sha256.Sum256(body)
	canonical := r.Method + "\n" + r.URL.Path + "\n" + r.URL.RawQuery + "\n" +
		hex.EncodeToString(bodyHash[:]) + "\n" + r.Header.Get("X-LKV-Device") + "\n" + tsStr + "\n" + nonce
	pubKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return false
	}
	h := sha256.Sum256([]byte(canonical))
	return ecdsa.VerifyASN1(pubKey, h[:], sig)
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}

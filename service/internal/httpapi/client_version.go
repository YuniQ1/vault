package httpapi

import (
	"net/http"
	"os"
	"strconv"
	"strings"
)

// clientWriteAllowed 只约束写入口；读路径不调用它，便于旧客户端先升级再编辑。
func clientWriteAllowed(r *http.Request) bool {
	minimum := strings.TrimSpace(os.Getenv("VAULT_MIN_WRITE_CLIENT_VERSION"))
	if minimum == "" {
		return true
	}
	current, ok := parseClientVersion(r.Header.Get("X-LKV-Client-Version"))
	if !ok {
		return false
	}
	min, ok := parseClientVersion(minimum)
	if !ok {
		return false
	}
	return compareClientVersion(current, min) >= 0
}

func parseClientVersion(value string) ([3]int, bool) {
	var out [3]int
	value = strings.TrimSpace(strings.TrimPrefix(value, "v"))
	if value == "" {
		return out, false
	}
	if i := strings.IndexAny(value, "-+"); i >= 0 {
		value = value[:i]
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareClientVersion(a, b [3]int) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

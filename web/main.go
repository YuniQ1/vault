// Linkee Vault Web 静态服务器（M4 原型）：内嵌 static/，提供 /vault/ 与健康检查。
package main

import (
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"time"
)

//go:embed static
var embedded embed.FS

func main() {
	addr := os.Getenv("LKV_WEB_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	sub, err := fs.Sub(embedded, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /vault/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /vault", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/vault/", http.StatusMovedPermanently)
	})
	// 公开安全中心（063）：与登录页同源静态页，无需登录；CSP 与主站一致。
	mux.HandleFunc("GET /vault/security", func(w http.ResponseWriter, _ *http.Request) {
		serveStaticHTML(w, sub, "security.html")
	})
	mux.HandleFunc("GET /vault/security/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/vault/security", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /vault/lkv.wasm", func(w http.ResponseWriter, _ *http.Request) {
		data, err := fs.ReadFile(sub, "lkv.wasm")
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/wasm")
		_, _ = w.Write(data)
	})
	mux.Handle("/vault/", http.StripPrefix("/vault/", http.FileServer(http.FS(sub))))

	auth := newWebAuth()
	mux.HandleFunc("GET /vault/auth/login", auth.login)
	mux.HandleFunc("GET /vault/auth/callback", auth.callback)
	mux.HandleFunc("GET /vault/auth/me", auth.me)
	mux.HandleFunc("POST /vault/auth/logout", auth.logout)
	mux.HandleFunc("GET /vault/auth/dev-login", auth.devLogin)
	mux.HandleFunc("GET /vault/auth/diag", auth.diag)
	mux.HandleFunc("/vault/bffapi/", auth.proxy)
	handler := securityHeaders(mux)
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	slog.Info("vault-web listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("listen failed", "err", err)
		os.Exit(1)
	}
}

func serveStaticHTML(w http.ResponseWriter, sub fs.FS, name string) {
	data, err := fs.ReadFile(sub, name)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

// securityHeaders 统一安全响应头（M4）：无内联脚本/样式，可直接用严格 CSP。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// HSTS：防止首次访问后的 SSL 剥离；不加 includeSubDomains，避免影响其它子域。
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

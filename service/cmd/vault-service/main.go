// Linkee Vault 服务入口（specs/028，M0）。
// M0 提供健康检查；有 `LKV_DATABASE_URL` 时连接 Postgres 并执行迁移。
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/YuniQ1/vault/service/internal/auth"
	"github.com/YuniQ1/vault/service/internal/httpapi"
	"github.com/YuniQ1/vault/service/internal/migrate"
	"github.com/YuniQ1/vault/service/internal/store"
)

func main() {
	addr := envOr("LKV_LISTEN", ":8080")
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var ready func() error
	var storePool *pgxpool.Pool
	var verifier *auth.Verifier
	if jwks := os.Getenv("LKV_OIDC_JWKS_URL"); jwks != "" {
		issuer := envOr("LKV_OIDC_ISSUER", "https://linkee.top/auth")
		audiences := strings.Split(envOr("LKV_OIDC_AUDIENCES", "linkee-internal,https://linkee.top/vault"), ",")
		verifier = auth.NewVerifier(issuer, jwks, audiences)
		logger.Info("OIDC verifier enabled", "issuer", issuer, "jwks", jwks)
	}
	dsn := os.Getenv("LKV_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn != "" {
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			logger.Error("db connect failed", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		storePool = pool
		if err := migrate.Up(dsn); err != nil {
			logger.Error("migrate failed", "err", err)
			os.Exit(1)
		}
		ready = func() error {
			pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer pcancel()
			return pool.Ping(pctx)
		}
		logger.Info("database ready", "migrations", "up")
	} else {
		logger.Warn("LKV_DATABASE_URL not set; running without DB (M0 skeleton)")
	}

	root := http.NewServeMux()
	root.HandleFunc("/vault/healthz", httpapi.Health)
	root.Handle("/vault/readyz", httpapi.Ready(ready))
	if storePool != nil {
		root.Handle("/vault/api/", httpapi.New(store.New(storePool), verifier).Router())
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("vault-service listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen failed", "err", err)
			os.Exit(1)
		}
	}()

	stopCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-stopCtx.Done()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
	logger.Info("vault-service stopped")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

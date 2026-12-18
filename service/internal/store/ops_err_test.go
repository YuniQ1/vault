package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 2026-12-04：区分「这一条数据坏了」与「环境坏了」，是单条隔离策略的安全边界。
func TestIsolatableOpErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"context canceled", context.Canceled, false},
		{"deadline exceeded", context.DeadlineExceeded, false},
		{"tx closed", pgx.ErrTxClosed, false},
		{"data exception 22P02", &pgconn.PgError{Code: "22P02"}, true},
		{"constraint 23505", &pgconn.PgError{Code: "23505"}, true},
		{"limit 54000", &pgconn.PgError{Code: "54000"}, true},
		{"权限 42501", &pgconn.PgError{Code: "42501"}, false},
		{"连接 08006", &pgconn.PgError{Code: "08006"}, false},
		{"序列化冲突 40001", &pgconn.PgError{Code: "40001"}, false},
		{"纯 Go 校验错误", errors.New("invalid index title"), true},
	}
	for _, tc := range cases {
		if got := IsolatableOpErr(tc.err); got != tc.want {
			t.Errorf("%s: IsolatableOpErr = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOpErrorReason(t *testing.T) {
	for _, tc := range []struct {
		code string
		want string
	}{
		{"22P02", "data_invalid"},
		{"23505", "constraint_violation"},
		{"54000", "size_limit"},
		{"42501", "database_error"},
	} {
		if got := OpErrorReason(&pgconn.PgError{Code: tc.code}); got != tc.want {
			t.Errorf("code %s: reason = %q, want %q", tc.code, got, tc.want)
		}
	}
	if got := OpErrorReason(errors.New("invalid index title")); got != "payload_invalid" {
		t.Errorf("local error reason = %q", got)
	}
}

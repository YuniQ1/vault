// 单条同步操作的错误分级：坏数据只该拖垮它自己那一条，不该拖垮整批。
//
// 背景（2026-12-04 线上故障）：客户端上报的检索索引里字段名重复，派生索引校验报错，
// 而错误发生在整批事务里 → 整批回滚 + HTTP 500，该账号后续所有同步全部失败。
// 现在 ApplyOps 对每条 op 用 savepoint 隔离，本文件负责判断「这个错误能不能隔离」。
package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 操作级状态（OpResult.Status 的取值）。
const (
	OpStatusOK        = "ok"        // 已写入
	OpStatusConflict  = "conflict"  // 版本冲突，客户端需合并
	OpStatusDuplicate = "duplicate" // op_id 已处理过（幂等重试）
	OpStatusError     = "error"     // 本条无法写入，已隔离；reason 给出分类
)

// IsolatableOpErr 判断错误是否只属于当前这一条 op。
//
// 只有「数据本身不合法」才隔离：
//   - PostgreSQL 22xxx 数据异常、23xxx 约束冲突、54xxx 超出上限
//   - 纯 Go 侧的入参/派生校验错误（索引归一化等）
//
// 连接、鉴权、schema、事务状态、上下文取消一律不隔离：这些说明环境或部署有问题，
// 整批失败比「默默丢数据」更安全。
func IsolatableOpErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, pgx.ErrTxCommitRollback) {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case strings.HasPrefix(pgErr.Code, "22"), // data exception
			strings.HasPrefix(pgErr.Code, "23"), // integrity constraint
			strings.HasPrefix(pgErr.Code, "54"): // program limit exceeded
			return true
		}
		return false
	}
	// 无 SQLSTATE 的本地错误（索引归一化、载荷校验）属于数据问题，可隔离。
	return true
}

// OpErrorReason 把错误收敛成不含内部细节的短分类，回给客户端写日志。
func OpErrorReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case strings.HasPrefix(pgErr.Code, "22"):
			return "data_invalid"
		case strings.HasPrefix(pgErr.Code, "23"):
			return "constraint_violation"
		case strings.HasPrefix(pgErr.Code, "54"):
			return "size_limit"
		}
		return "database_error"
	}
	return "payload_invalid"
}

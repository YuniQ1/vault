package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// IndexMutation 是允许进入云端检索的元数据，绝不包含值、备注或 env。
type IndexMutation struct {
	Rev       int64
	Title     string
	FieldKeys []string
}

type IndexItemInput struct {
	ItemID []byte
	IndexMutation
}

type ItemIndexView struct {
	ItemID    []byte
	Rev       int64
	Title     string
	FieldKeys []string
}

type IndexPage struct {
	Items        []ItemIndexView
	Total        int
	Page         int
	PageSize     int
	IndexPending bool
}

func NormalizeIndexMutation(in IndexMutation) (IndexMutation, error) {
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || utf8.RuneCountInString(in.Title) > 128 || strings.ContainsFunc(in.Title, unicode.IsControl) {
		return in, errors.New("invalid index title")
	}
	// 重复字段名（大小写不敏感）直接去重，保留首次出现的写法与顺序。
	// 2026-12-04：旧版客户端会把「legacy password/username」和同名的 fields[] 一起上报，
	// 曾经返回 duplicate 错误 → 整个 sync/ops 批次 500，客户端彻底同步不了。
	// 索引是派生数据，宽容去重比拒绝整批安全。
	seen := map[string]bool{}
	keys := make([]string, 0, len(in.FieldKeys))
	for _, key := range in.FieldKeys {
		key = strings.TrimSpace(key)
		if key == "" || utf8.RuneCountInString(key) > 64 || strings.ContainsFunc(key, unicode.IsControl) {
			return in, errors.New("invalid index field key")
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			continue
		}
		seen[folded] = true
		keys = append(keys, key)
	}
	in.FieldKeys = keys
	return in, nil
}

func upsertIndex(ctx context.Context, tx pgx.Tx, accountID string, item IndexItemInput) error {
	m, err := NormalizeIndexMutation(item.IndexMutation)
	if err != nil {
		return err
	}
	keys, _ := json.Marshal(m.FieldKeys)
	_, err = tx.Exec(ctx, `INSERT INTO vault_item_index(account_id,item_id,rev,title,field_keys,deleted,updated_at)
		VALUES($1::uuid,$2,$3,$4,$5,false,now())
		ON CONFLICT (account_id,item_id) DO UPDATE SET rev=EXCLUDED.rev,title=EXCLUDED.title,
		field_keys=EXCLUDED.field_keys,deleted=false,updated_at=now()
		WHERE vault_item_index.rev <= EXCLUDED.rev`, accountID, item.ItemID, m.Rev, m.Title, keys)
	return err
}

func markIndexDeleted(ctx context.Context, tx pgx.Tx, accountID string, itemID []byte, rev int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO vault_item_index(account_id,item_id,rev,title,field_keys,deleted,updated_at)
		SELECT $1::uuid,$2,$3,'', '[]'::jsonb,true,now()
		ON CONFLICT (account_id,item_id) DO UPDATE SET rev=EXCLUDED.rev,deleted=true,updated_at=now()
		WHERE vault_item_index.rev <= EXCLUDED.rev`, accountID, itemID, rev)
	return err
}

// ApplyIndexBackfill 只给云端已有密文条目补索引；低 rev 不覆盖。
func (s *Store) ApplyIndexBackfill(ctx context.Context, accountID string, items []IndexItemInput) ([]string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, err := NormalizeIndexMutation(item.IndexMutation); err != nil {
			out = append(out, "error")
			continue
		}
		var currentRev int64
		var deleted bool
		err := tx.QueryRow(ctx, `SELECT rev,deleted FROM vault_item WHERE account_id=$1::uuid AND id=$2`, accountID, item.ItemID).Scan(&currentRev, &deleted)
		if errors.Is(err, pgx.ErrNoRows) {
			out = append(out, "error")
			continue
		}
		if err != nil {
			return nil, err
		}
		if deleted || item.Rev < currentRev {
			out = append(out, "stale")
			continue
		}
		if err := upsertIndex(ctx, tx, accountID, item); err != nil {
			return nil, err
		}
		out = append(out, "applied")
	}
	return out, tx.Commit(ctx)
}

func (s *Store) SearchIndex(ctx context.Context, accountID, query string, page, pageSize int) (*IndexPage, error) {
	where := `account_id=$1::uuid AND deleted=false`
	args := []any{accountID}
	if query != "" {
		where += ` AND (title ILIKE $2 ESCAPE '\' OR EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(field_keys) AS key WHERE key ILIKE $2 ESCAPE '\'))`
		args = append(args, "%"+EscapeLike(query)+"%")
	}
	total := 0
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM vault_item_index WHERE `+where, args...).Scan(&total); err != nil {
		return nil, err
	}
	cloudCount, indexCount := 0, 0
	if err := s.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM vault_item WHERE account_id=$1::uuid),
		(SELECT count(*) FROM vault_item_index WHERE account_id=$1::uuid)`, accountID).Scan(&cloudCount, &indexCount); err != nil {
		return nil, err
	}
	limitArg, offsetArg := len(args)+1, len(args)+2
	args = append(args, pageSize, (page-1)*pageSize)
	rows, err := s.Pool.Query(ctx, `SELECT item_id,rev,title,field_keys FROM vault_item_index
		WHERE `+where+` ORDER BY lower(title),item_id LIMIT $`+strconv.Itoa(limitArg)+` OFFSET $`+strconv.Itoa(offsetArg), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ItemIndexView, 0)
	for rows.Next() {
		var view ItemIndexView
		var raw []byte
		if err := rows.Scan(&view.ItemID, &view.Rev, &view.Title, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &view.FieldKeys); err != nil {
			return nil, err
		}
		items = append(items, view)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &IndexPage{Items: items, Total: total, Page: page, PageSize: pageSize, IndexPending: cloudCount > indexCount}, nil
}

func EscapeLike(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	return strings.ReplaceAll(value, `_`, `\_`)
}

package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/YuniQ1/vault/service/internal/store"
)

type indexJSON struct {
	Title     string   `json:"title"`
	FieldKeys []string `json:"field_keys"`
}

func (s *Server) handleIndexSearch(w http.ResponseWriter, r *http.Request, c devCtx) {
	q, page, pageSize, ok := parseIndexQuery(w, r)
	if !ok {
		return
	}
	result, err := s.Store.SearchIndex(r.Context(), c.accountID, q, page, pageSize)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	items := make([]map[string]any, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, map[string]any{
			"item_id": hex.EncodeToString(item.ItemID), "rev": item.Rev,
			"title": item.Title, "field_keys": item.FieldKeys,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": result.Total, "page": result.Page,
		"page_size": result.PageSize, "index_pending": result.IndexPending,
	})
}

func parseIndexQuery(w http.ResponseWriter, r *http.Request) (string, int, int, bool) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(q) > 128 || strings.ContainsFunc(q, unicode.IsControl) {
		writeErr(w, http.StatusBadRequest, "INVALID_QUERY", "invalid q")
		return "", 0, 0, false
	}
	page, err := positiveIndexParam(r.URL.Query().Get("page"), 1)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PAGE", "invalid page")
		return "", 0, 0, false
	}
	pageSize, err := positiveIndexParam(r.URL.Query().Get("page_size"), 20)
	if err != nil || pageSize > 100 {
		writeErr(w, http.StatusBadRequest, "INVALID_PAGE_SIZE", "invalid page_size")
		return "", 0, 0, false
	}
	return q, page, pageSize, true
}

func positiveIndexParam(raw string, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return 0, strconv.ErrSyntax
	}
	return value, nil
}

type backfillReq struct {
	Items []struct {
		ItemID string `json:"item_id"`
		Rev    int64  `json:"rev"`
		indexJSON
	} `json:"items"`
}

func (s *Server) handleIndexBackfill(w http.ResponseWriter, r *http.Request, c devCtx) {
	if err := s.active(r, c); err != nil {
		writeStoreErr(w, err)
		return
	}
	var req backfillReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 1000 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "items must be 1..1000")
		return
	}
	items := make([]store.IndexItemInput, 0, len(req.Items))
	for _, item := range req.Items {
		id, err := hex.DecodeString(item.ItemID)
		if err != nil || len(id) != 16 || item.Rev < 1 {
			writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad index item")
			return
		}
		items = append(items, store.IndexItemInput{ItemID: id, IndexMutation: store.IndexMutation{
			Rev: item.Rev, Title: item.Title, FieldKeys: item.FieldKeys,
		}})
	}
	results, err := s.Store.ApplyIndexBackfill(r.Context(), c.accountID, items)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

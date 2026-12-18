package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
)

// handleSecure 只向第一方 Web 会话返回本地解密所需的密文，不返回恢复材料或明文。
func (s *Server) handleSecure(w http.ResponseWriter, r *http.Request, c devCtx) {
	if !c.bff {
		writeErr(w, http.StatusForbidden, "BFF_REQUIRED", "web session required")
		return
	}
	keys, err := s.Store.GetKeys(r.Context(), c.accountID, nil)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	titles := map[string]string{}
	index, err := s.Store.SearchIndex(r.Context(), c.accountID, "", 1, 10000)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	for _, item := range index.Items {
		titles[hex.EncodeToString(item.ItemID)] = item.Title
	}
	items := make([]map[string]any, 0)
	var after []byte
	for {
		batch, next, _, err := s.Store.Snapshot(r.Context(), c.accountID, after, 500)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		for _, item := range batch {
			if !item.Deleted {
				id := hex.EncodeToString(item.ID)
				value := itemJSON(item, true)
				title := titles[id]
				if title == "" {
					title = "未命名"
				}
				value["title"] = title
				items = append(items, value)
			}
		}
		if next == nil {
			break
		}
		after = next
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kdf": json.RawMessage(keys.KDFJSON), "salt": b64(keys.Salt),
		"master_wrap": b64(keys.MasterWrap), "meta_wrap": b64(keys.MetaWrap),
		"key_version": keys.KeyVersion, "items": items,
	})
}

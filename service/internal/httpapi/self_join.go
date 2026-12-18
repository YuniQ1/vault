package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
)

// handleSelfJoin 允许已登录账户用主密码在客户端自助加入：只下发加密 wraps。
func (s *Server) handleSelfJoin(w http.ResponseWriter, r *http.Request, c devCtx) {
	if c.bff {
		writeErr(w, http.StatusForbidden, "BFF_FORBIDDEN", "self join requires a device client")
		return
	}
	var req struct {
		Pubkey   string `json:"pubkey"`
		NameCT   string `json:"name_ct"`
		Platform string `json:"platform"`
		Hostname string `json:"hostname"` // 0009：可选主机名
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad json")
		return
	}
	pub, err1 := unb64(req.Pubkey)
	name, err2 := unb64(req.NameCT)
	if err1 != nil || err2 != nil || len(pub) == 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "bad fields")
		return
	}
	id, err := s.Store.RegisterDevice(r.Context(), c.accountID, pub, name, req.Platform, req.Hostname)
	status := "pending"
	if err != nil {
		if existing, lookupErr := s.Store.DeviceByPubkey(r.Context(), c.accountID, pub); lookupErr == nil {
			// 同一设备重复 login/self-join 是正常操作：active 也直接复用并继续同步。
			id = existing.ID
			status = existing.Status
		} else {
			writeStoreErr(w, err)
			return
		}
	}
	keys, err := s.Store.GetKeys(r.Context(), c.accountID, nil)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": hex.EncodeToString(id), "status": status,
		"kdf": json.RawMessage(keys.KDFJSON), "salt": b64(keys.Salt),
		"master_wrap": b64(keys.MasterWrap), "meta_wrap": b64(keys.MetaWrap),
		"key_version": keys.KeyVersion,
	})
}

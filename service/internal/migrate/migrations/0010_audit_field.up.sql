-- 0010：审计事件补充「哪一条/哪个字段」的明文锚点（2026-11-10 使用者反馈）
-- 条目名与字段名与 vault_item_index 同一事实源（搜索索引本来就明文），
-- 因此在审计里存明文不会引入新的零知识缺口；密码内容仍全密文。
ALTER TABLE audit_event ADD COLUMN IF NOT EXISTS field text NOT NULL DEFAULT '';

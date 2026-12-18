-- 0009：设备主机名（管理页可读展示；2026-11-10，使用者反馈三处只显示 ID）
-- 主机名是用户自己设备管理数据，不属于零知识保护对象（密码内容仍全密文）。
ALTER TABLE device ADD COLUMN IF NOT EXISTS hostname text NOT NULL DEFAULT '';

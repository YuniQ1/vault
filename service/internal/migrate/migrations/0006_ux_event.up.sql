-- 0006：匿名界面使用事件（skills/ux-heart 指标口径；只在服务端聚合用，不含任何用户内容）
CREATE TABLE IF NOT EXISTS ux_event (
    id          bigserial PRIMARY KEY,
    event       text NOT NULL,
    page        text NOT NULL DEFAULT 'vault',
    step        smallint,
    duration_ms integer,
    result      text NOT NULL DEFAULT 'ok',
    props       jsonb,
    client_id   text,
    viewport    text,
    ts_client   timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ux_event_created_idx ON ux_event (created_at DESC);
CREATE INDEX IF NOT EXISTS ux_event_name_created_idx ON ux_event (event, created_at DESC);

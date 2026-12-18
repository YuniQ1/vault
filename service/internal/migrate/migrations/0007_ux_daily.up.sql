-- 0007：界面事件的日聚合（原始事件只留 30 天，趋势看这张表）
CREATE TABLE IF NOT EXISTS ux_event_daily (
    day    date NOT NULL,
    event  text NOT NULL,
    result text NOT NULL,
    count  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (day, event, result)
);
CREATE INDEX IF NOT EXISTS ux_event_daily_day_idx ON ux_event_daily (day DESC);

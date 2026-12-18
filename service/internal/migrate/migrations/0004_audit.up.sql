-- 0004：审计事件与锁定状态（specs/028 data-model §1.7/§1.10c）
CREATE TABLE IF NOT EXISTS audit_event (
    id           bytea PRIMARY KEY,
    seq          bigserial NOT NULL,
    account_id   uuid NOT NULL REFERENCES account_keys(account_id) ON DELETE CASCADE,
    device_id    bytea,
    client_id    text NOT NULL,
    action       text NOT NULL,
    item_id      bytea,
    result       text NOT NULL,
    reason_code  text,
    label_ct     bytea,
    context_ct   bytea,
    signer_type  text NOT NULL DEFAULT 'system',
    signer_sig   bytea,
    prev_hash    bytea NOT NULL,
    event_hash   bytea NOT NULL,
    ts_server    timestamptz NOT NULL DEFAULT now(),
    ts_client    timestamptz,
    ip           inet
);
CREATE INDEX IF NOT EXISTS audit_event_account_ts_idx ON audit_event (account_id, ts_server DESC, id);
CREATE INDEX IF NOT EXISTS audit_event_account_device_idx ON audit_event (account_id, device_id, ts_server DESC);
CREATE INDEX IF NOT EXISTS audit_event_account_action_idx ON audit_event (account_id, action, ts_server DESC);

CREATE TABLE IF NOT EXISTS audit_root (
    account_id  uuid NOT NULL,
    day         date NOT NULL,
    event_count integer NOT NULL,
    merkle_root bytea NOT NULL,
    server_sig  bytea,
    PRIMARY KEY (account_id, day)
);

CREATE TABLE IF NOT EXISTS account_state (
    account_id uuid PRIMARY KEY REFERENCES account_keys(account_id) ON DELETE CASCADE,
    lock_epoch bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
);

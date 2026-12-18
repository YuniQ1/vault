-- 0005：新设备批准 grant（specs/028 data-model §1.10b）
CREATE TABLE IF NOT EXISTS device_grant (
    id            bytea PRIMARY KEY,
    account_id    uuid NOT NULL REFERENCES account_keys(account_id) ON DELETE CASCADE,
    new_device_id bytea NOT NULL,
    ephemeral_pub bytea NOT NULL,
    grant_ct      bytea NOT NULL,
    nonce         bytea NOT NULL,
    exp           timestamptz NOT NULL,
    used_at       timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, nonce)
);
CREATE INDEX IF NOT EXISTS device_grant_new_device_idx ON device_grant (account_id, new_device_id);

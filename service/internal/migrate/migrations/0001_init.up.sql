-- 0001：账户密钥包装与设备（specs/028 data-model §1.2/§1.3/§1.6）
CREATE TABLE IF NOT EXISTS account_keys (
    account_id     uuid PRIMARY KEY,
    kdf_json       jsonb NOT NULL,
    salt           bytea NOT NULL,
    master_wrap    bytea NOT NULL,
    meta_wrap      bytea NOT NULL,
    recovery_wrap  bytea,
    key_version    integer NOT NULL DEFAULT 1,
    needs_rewrap   boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS device (
    id             bytea PRIMARY KEY,
    account_id     uuid NOT NULL REFERENCES account_keys(account_id) ON DELETE CASCADE,
    name_ct        bytea NOT NULL,
    platform       text NOT NULL CHECK (platform IN ('macos','linux','windows','ios','android','harmony')),
    pubkey         bytea NOT NULL,
    device_wrap    bytea,
    status         text NOT NULL CHECK (status IN ('pending','active','revoked')),
    approved_by    bytea,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz,
    revoked_at     timestamptz
);
CREATE INDEX IF NOT EXISTS device_account_status_idx ON device (account_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS device_account_pubkey_uidx ON device (account_id, pubkey);

CREATE TABLE IF NOT EXISTS account_seq (
    account_id  uuid PRIMARY KEY REFERENCES account_keys(account_id) ON DELETE CASCADE,
    next_seq    bigint NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

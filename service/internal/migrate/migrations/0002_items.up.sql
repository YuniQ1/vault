-- 0002：条目与历史版本（specs/028 data-model §1.4/§1.5）
CREATE TABLE IF NOT EXISTS vault_item (
    id            bytea PRIMARY KEY,
    account_id    uuid NOT NULL REFERENCES account_keys(account_id) ON DELETE CASCADE,
    rev           bigint NOT NULL DEFAULT 1,
    meta_ct       bytea NOT NULL,
    secret_ct     bytea NOT NULL,
    deleted       boolean NOT NULL DEFAULT false,
    conflict_of   bytea,
    size          integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS vault_item_account_updated_idx ON vault_item (account_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS vault_item_account_deleted_idx ON vault_item (account_id, deleted);

CREATE TABLE IF NOT EXISTS item_version (
    item_id     bytea NOT NULL,
    account_id  uuid NOT NULL,
    rev         bigint NOT NULL,
    meta_ct     bytea NOT NULL,
    secret_ct   bytea NOT NULL,
    device_id   bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (item_id, rev)
);
CREATE INDEX IF NOT EXISTS item_version_account_created_idx ON item_version (account_id, created_at);

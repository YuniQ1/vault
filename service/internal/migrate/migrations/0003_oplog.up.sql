-- 0003：同步 oplog（specs/028 data-model §1.6；账户内 seq 由 account_seq 分配）
CREATE TABLE IF NOT EXISTS vault_oplog (
    account_id  uuid NOT NULL REFERENCES account_keys(account_id) ON DELETE CASCADE,
    seq         bigint NOT NULL,
    op_id       bytea NOT NULL,
    item_id     bytea NOT NULL,
    rev         bigint NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('upsert','delete','restore')),
    meta_ct     bytea,
    secret_ct   bytea,
    device_id   bytea NOT NULL,
    client_ts   timestamptz,
    server_ts   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, seq),
    UNIQUE (account_id, op_id),
    CHECK (kind = 'delete' OR (meta_ct IS NOT NULL AND secret_ct IS NOT NULL)),
    CHECK (kind <> 'delete' OR (meta_ct IS NULL AND secret_ct IS NULL))
);
CREATE INDEX IF NOT EXISTS vault_oplog_account_seq_idx ON vault_oplog (account_id, seq);

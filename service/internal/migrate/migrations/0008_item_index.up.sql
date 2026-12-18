CREATE TABLE IF NOT EXISTS vault_item_index (
    account_id uuid NOT NULL,
    item_id bytea NOT NULL,
    rev bigint NOT NULL,
    title text NOT NULL,
    field_keys jsonb NOT NULL,
    deleted boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, item_id)
);
CREATE INDEX IF NOT EXISTS vault_item_index_account_title_idx
    ON vault_item_index(account_id, deleted, title, item_id);
CREATE INDEX IF NOT EXISTS vault_item_index_account_rev_idx
    ON vault_item_index(account_id, rev);

-- Creation records are separate from the administrator's explicit share list.
-- Only the authenticated creation transaction can populate this table.
CREATE TABLE IF NOT EXISTS shared_mailbox_created (
  creation_id TEXT PRIMARY KEY NOT NULL,
  share_id TEXT NOT NULL,
  account_id INTEGER NOT NULL UNIQUE REFERENCES account(account_id) ON DELETE CASCADE,
  owner_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
  mailbox TEXT NOT NULL COLLATE NOCASE UNIQUE,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_shared_mailbox_created_share
  ON shared_mailbox_created(share_id, owner_id, active);

-- Read-only access; mailbox ownership and original message rows stay unchanged.
CREATE TABLE IF NOT EXISTS mailbox_view_grant (
  grant_id TEXT PRIMARY KEY NOT NULL,
  account_id INTEGER NOT NULL REFERENCES account(account_id) ON DELETE CASCADE,
  owner_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
  viewer_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
  mailbox TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  granted_by INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(account_id, viewer_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_mailbox_view_grant_viewer
  ON mailbox_view_grant(viewer_id, active, account_id);

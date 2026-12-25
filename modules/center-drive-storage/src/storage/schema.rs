//! Namespaced `STRICT` `SQLite` table definitions for `center-drive-storage`.

use rusqlite::Connection;

use crate::domain::DomainError;

const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mod_center_drive_storage__kv_config (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__account (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    auth_mode TEXT NOT NULL,
    access_token_enc TEXT,
    refresh_token_enc TEXT,
    token_expires_at INTEGER,
    quota_limit_bytes INTEGER NOT NULL,
    quota_used_bytes INTEGER NOT NULL,
    quota_trash_bytes INTEGER NOT NULL DEFAULT 0,
    reserved_bytes INTEGER NOT NULL DEFAULT 0,
    weight INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    root_drive_folder_id TEXT,
    cooldown_until INTEGER,
    cooldown_reason TEXT,
    upload_count INTEGER NOT NULL DEFAULT 0,
    last_assigned_at INTEGER,
    last_synced_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__oauth_flow (
    state TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    auto_derive_id INTEGER NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    flow_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    resolved_email TEXT,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_cds_oauth_expires_at
    ON mod_center_drive_storage__oauth_flow(expires_at);

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__folder (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    placement_policy TEXT NOT NULL,
    preferred_account_id TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__folder_binding (
    folder_id TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    account_id TEXT NOT NULL,
    drive_folder_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (folder_id, account_id)
) STRICT;

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__lease (
    lease_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    reserved_bytes INTEGER NOT NULL,
    sentinel TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_cds_lease_account
    ON mod_center_drive_storage__lease(account_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_cds_lease_expires_at
    ON mod_center_drive_storage__lease(expires_at);

CREATE TABLE IF NOT EXISTS mod_center_drive_storage__file (
    id TEXT PRIMARY KEY,
    file_name TEXT NOT NULL,
    virtual_folder_id TEXT NOT NULL,
    virtual_folder_path TEXT NOT NULL,
    virtual_full_path TEXT NOT NULL,
    account_id TEXT NOT NULL,
    account_email TEXT NOT NULL,
    drive_file_id TEXT NOT NULL,
    drive_folder_id TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    web_view_link TEXT,
    web_content_link TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_cds_file_vfolder_id
    ON mod_center_drive_storage__file(virtual_folder_id);
CREATE INDEX IF NOT EXISTS idx_cds_file_folder_path
    ON mod_center_drive_storage__file(virtual_folder_path);
CREATE INDEX IF NOT EXISTS idx_cds_file_account_id
    ON mod_center_drive_storage__file(account_id);
CREATE INDEX IF NOT EXISTS idx_cds_file_created_at
    ON mod_center_drive_storage__file(created_at DESC);";

pub fn init_schema(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|e| DomainError::Storage(format!("initialize sqlite schema: {e}")))
}

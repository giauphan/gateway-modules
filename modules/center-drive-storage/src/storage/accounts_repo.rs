//! `SQLite` repository operations for runtime config, quota-drop alerts, Drive accounts, and `OAuth2` PKCE flows.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;

use crate::crypto::{constant_time_eq, TokenVault};
use crate::domain::{
    AccountId, CenterDriveConfig, DomainError, DriveAccountRecord, DriveAuthMode, QuotaDropAlert,
};
use crate::ports::{DriveQuotaInfo, OAuthTokenBundle, PendingOAuthFlowRecord};

use super::files_repo::reap_expired_in_tx;
use super::{begin_immediate, map_sql_err, to_i64, to_u64, SqliteDriveStorage};

const CONFIG_KEY: &str = "runtime_config_v1";
const QUOTA_ALERTS_KEY: &str = "quota_drop_alerts_v1";
const MAX_QUOTA_ALERTS: usize = 50;
const ACCOUNT_COLS: &str = "\
id, email, display_name, auth_mode, access_token_enc, refresh_token_enc, token_expires_at,
quota_limit_bytes, quota_used_bytes, quota_trash_bytes, reserved_bytes, weight, enabled,
root_drive_folder_id, cooldown_until, cooldown_reason, upload_count, last_assigned_at,
last_synced_at, created_at, updated_at";

pub fn discover_sibling_profiles(
    st: &SqliteDriveStorage,
) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError> {
    let raw_payload: Option<String> = {
        let conn = st.lock_conn()?;
        let has_table: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'colab_cron_snapshot')",
                [],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        if has_table == 0 {
            return Ok(Vec::new());
        }
        conn.query_row(
            "SELECT payload FROM colab_cron_snapshot ORDER BY id ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sql_err)?
    };
    let Some(payload) = raw_payload else {
        return Ok(Vec::new());
    };
    let Ok(root) = serde_json::from_str::<Value>(&payload) else {
        return Ok(Vec::new());
    };
    let Some(arr) = root.get("colab_accounts").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };

    let mut enabled_profiles = Vec::new();
    let mut disabled_profiles = Vec::new();
    for item in arr {
        let pick = |k: &str| {
            item.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let access = pick("access_token")
            .filter(|s| !s.starts_with("enc:"))
            .unwrap_or_default()
            .to_owned();
        let refresh = pick("refresh_token")
            .filter(|s| !s.starts_with("enc:"))
            .map(str::to_owned);
        if access.is_empty() && refresh.is_none() {
            continue;
        }
        let label = pick("id")
            .or_else(|| pick("colab_profile"))
            .unwrap_or("colab")
            .to_owned();
        let email = pick("email").map(str::to_owned);
        let display_name = pick("colab_profile")
            .map(str::to_owned)
            .or_else(|| Some(label.clone()));
        let bundle = OAuthTokenBundle {
            access_token: access,
            refresh_token: refresh,
            expires_in_secs: None,
            email,
            display_name,
        };
        if item.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
            enabled_profiles.push((label, bundle));
        } else {
            disabled_profiles.push((label, bundle));
        }
    }
    enabled_profiles.extend(disabled_profiles);
    Ok(enabled_profiles)
}

pub fn load_quota_alerts(st: &SqliteDriveStorage) -> Result<Vec<QuotaDropAlert>, DomainError> {
    let conn = st.lock_conn()?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM mod_center_drive_storage__kv_config WHERE key = ?1",
            params![QUOTA_ALERTS_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sql_err)?;
    let Some(json_str) = raw else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&json_str)
        .map_err(|e| DomainError::Storage(format!("parse stored quota alerts: {e}")))
}

pub fn save_quota_alerts(
    st: &SqliteDriveStorage,
    alerts: &[QuotaDropAlert],
) -> Result<(), DomainError> {
    let slice = if alerts.len() > MAX_QUOTA_ALERTS {
        &alerts[..MAX_QUOTA_ALERTS]
    } else {
        alerts
    };
    let json_str = serde_json::to_string(slice)
        .map_err(|e| DomainError::Storage(format!("serialize quota alerts: {e}")))?;
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "INSERT INTO mod_center_drive_storage__kv_config (key, value_json, updated_at)
         VALUES (?1, ?2, strftime('%s','now'))
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![QUOTA_ALERTS_KEY, json_str],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn load_config(st: &SqliteDriveStorage) -> Result<Option<CenterDriveConfig>, DomainError> {
    let conn = st.lock_conn()?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM mod_center_drive_storage__kv_config WHERE key = ?1",
            params![CONFIG_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sql_err)?;
    let Some(json_str) = raw else {
        return Ok(None);
    };
    let mut cfg: CenterDriveConfig = serde_json::from_str(&json_str)
        .map_err(|e| DomainError::Storage(format!("parse stored config: {e}")))?;
    if let Some(ref enc) = cfg.oauth_client_secret {
        cfg.oauth_client_secret = Some(st.vault().open_token(enc)?);
    }
    if let Some(ref enc) = cfg.admin_token {
        cfg.admin_token = Some(st.vault().open_token(enc)?);
    }
    Ok(Some(cfg))
}

pub fn save_config(st: &SqliteDriveStorage, cfg: &CenterDriveConfig) -> Result<(), DomainError> {
    let mut sealed = cfg.clone();
    if let Some(ref plain) = sealed.oauth_client_secret {
        sealed.oauth_client_secret = Some(st.vault().seal_token(plain)?);
    }
    if let Some(ref plain) = sealed.admin_token {
        sealed.admin_token = Some(st.vault().seal_token(plain)?);
    }
    let json_str = serde_json::to_string(&sealed)
        .map_err(|e| DomainError::Storage(format!("serialize config: {e}")))?;
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "INSERT INTO mod_center_drive_storage__kv_config (key, value_json, updated_at)
         VALUES (?1, ?2, strftime('%s','now'))
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![CONFIG_KEY, json_str],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn upsert_account(
    st: &SqliteDriveStorage,
    acc: &DriveAccountRecord,
) -> Result<(), DomainError> {
    let access_enc = seal_opt(st.vault(), acc.access_token.as_deref())?;
    let refresh_enc = seal_opt(st.vault(), acc.refresh_token.as_deref())?;
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "INSERT INTO mod_center_drive_storage__account (
            id, email, display_name, auth_mode, access_token_enc, refresh_token_enc,
            token_expires_at, quota_limit_bytes, quota_used_bytes, quota_trash_bytes,
            reserved_bytes, weight, enabled, root_drive_folder_id, cooldown_until,
            cooldown_reason, upload_count, last_assigned_at, last_synced_at, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
        ON CONFLICT(id) DO UPDATE SET
            email = excluded.email,
            display_name = excluded.display_name,
            auth_mode = excluded.auth_mode,
            access_token_enc = excluded.access_token_enc,
            refresh_token_enc = excluded.refresh_token_enc,
            token_expires_at = excluded.token_expires_at,
            quota_limit_bytes = excluded.quota_limit_bytes,
            quota_used_bytes = excluded.quota_used_bytes,
            quota_trash_bytes = excluded.quota_trash_bytes,
            weight = excluded.weight,
            enabled = excluded.enabled,
            root_drive_folder_id = COALESCE(excluded.root_drive_folder_id, mod_center_drive_storage__account.root_drive_folder_id),
            cooldown_until = excluded.cooldown_until,
            cooldown_reason = excluded.cooldown_reason,
            last_synced_at = excluded.last_synced_at,
            updated_at = excluded.updated_at",
        params![
            acc.id.as_str(),
            acc.email,
            acc.display_name,
            acc.auth_mode.as_str(),
            access_enc,
            refresh_enc,
            opt_i64(acc.token_expires_at)?,
            to_i64(acc.quota_limit_bytes)?,
            to_i64(acc.quota_used_bytes)?,
            to_i64(acc.quota_trash_bytes)?,
            to_i64(acc.reserved_bytes)?,
            i64::from(acc.weight.max(1)),
            i64::from(u8::from(acc.enabled)),
            acc.root_drive_folder_id,
            opt_i64(acc.cooldown_until)?,
            acc.cooldown_reason,
            to_i64(acc.upload_count)?,
            opt_i64(acc.last_assigned_at)?,
            opt_i64(acc.last_synced_at)?,
            to_i64(acc.created_at)?,
            to_i64(acc.updated_at)?,
        ],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn get_account(
    st: &SqliteDriveStorage,
    id: &AccountId,
) -> Result<Option<DriveAccountRecord>, DomainError> {
    let conn = st.lock_conn()?;
    query_account_by_id(&conn, st.vault(), id)
}

pub(crate) fn query_account_by_id(
    conn: &Connection,
    vault: &TokenVault,
    id: &AccountId,
) -> Result<Option<DriveAccountRecord>, DomainError> {
    let sql = format!("SELECT {ACCOUNT_COLS} FROM mod_center_drive_storage__account WHERE id = ?1");
    let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
    let mut rows = stmt.query(params![id.as_str()]).map_err(map_sql_err)?;
    let Some(row) = rows.next().map_err(map_sql_err)? else {
        return Ok(None);
    };
    decode_account_row(row, vault).map(Some)
}

pub fn list_accounts(st: &SqliteDriveStorage) -> Result<Vec<DriveAccountRecord>, DomainError> {
    let conn = st.lock_conn()?;
    let sql =
        format!("SELECT {ACCOUNT_COLS} FROM mod_center_drive_storage__account ORDER BY id ASC");
    let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
    let mut rows = stmt.query([]).map_err(map_sql_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_sql_err)? {
        out.push(decode_account_row(row, st.vault())?);
    }
    Ok(out)
}

pub fn delete_account(st: &SqliteDriveStorage, id: &AccountId) -> Result<bool, DomainError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    delete_account_at(st, id, now)
}

pub fn delete_account_at(
    st: &SqliteDriveStorage,
    id: &AccountId,
    now: u64,
) -> Result<bool, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let _ = reap_expired_in_tx(&tx, now)?;
    let active_leases: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM mod_center_drive_storage__lease WHERE account_id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .map_err(map_sql_err)?;
    if active_leases > 0 {
        return Err(DomainError::Conflict(format!(
            "cannot remove account '{id}' while {active_leases} upload/rebalance lease(s) are in flight"
        )));
    }
    tx.execute(
        "DELETE FROM mod_center_drive_storage__folder_binding WHERE account_id = ?1",
        params![id.as_str()],
    )
    .map_err(map_sql_err)?;
    let deleted = tx
        .execute(
            "DELETE FROM mod_center_drive_storage__account WHERE id = ?1",
            params![id.as_str()],
        )
        .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)?;
    Ok(deleted > 0)
}

pub fn update_account_tokens(
    st: &SqliteDriveStorage,
    id: &AccountId,
    access_token: &str,
    refresh_token: Option<&str>,
    expires_at: Option<u64>,
    now: u64,
) -> Result<(), DomainError> {
    let access_enc = st.vault().seal_token(access_token)?;
    let refresh_enc = seal_opt(st.vault(), refresh_token)?;
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let changed = tx
        .execute(
            "UPDATE mod_center_drive_storage__account
             SET access_token_enc = ?2,
                 refresh_token_enc = COALESCE(?3, refresh_token_enc),
                 token_expires_at = ?4,
                 cooldown_until = CASE WHEN cooldown_reason = 'auth_expired' THEN NULL ELSE cooldown_until END,
                 cooldown_reason = CASE WHEN cooldown_reason = 'auth_expired' THEN NULL ELSE cooldown_reason END,
                 updated_at = ?5
             WHERE id = ?1",
            params![id.as_str(), access_enc, refresh_enc, opt_i64(expires_at)?, to_i64(now)?],
        )
        .map_err(map_sql_err)?;
    if changed == 0 {
        return Err(DomainError::NotFound {
            kind: "drive_account",
            id: id.to_string(),
        });
    }
    tx.commit().map_err(map_sql_err)
}

pub fn update_account_quota(
    st: &SqliteDriveStorage,
    id: &AccountId,
    quota: &DriveQuotaInfo,
    now: u64,
) -> Result<DriveAccountRecord, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let changed = tx
        .execute(
            "UPDATE mod_center_drive_storage__account
             SET email = CASE WHEN ?2 != '' THEN ?2 ELSE email END,
                 display_name = CASE WHEN ?3 != '' THEN ?3 ELSE display_name END,
                 quota_limit_bytes = ?4,
                 quota_used_bytes = ?5,
                 quota_trash_bytes = ?6,
                 cooldown_until = CASE WHEN cooldown_reason = 'quota_exceeded' AND ?4 > ?5 THEN NULL ELSE cooldown_until END,
                 cooldown_reason = CASE WHEN cooldown_reason = 'quota_exceeded' AND ?4 > ?5 THEN NULL ELSE cooldown_reason END,
                 last_synced_at = ?7,
                 updated_at = ?7
             WHERE id = ?1",
            params![
                id.as_str(),
                quota.email.as_deref().unwrap_or(""),
                quota.display_name.as_deref().unwrap_or(""),
                to_i64(quota.limit_bytes)?,
                to_i64(quota.usage_bytes)?,
                to_i64(quota.trash_bytes)?,
                to_i64(now)?,
            ],
        )
        .map_err(map_sql_err)?;
    if changed == 0 {
        return Err(DomainError::NotFound {
            kind: "drive_account",
            id: id.to_string(),
        });
    }
    let updated =
        query_account_by_id(&tx, st.vault(), id)?.ok_or_else(|| DomainError::NotFound {
            kind: "drive_account",
            id: id.to_string(),
        })?;
    tx.commit().map_err(map_sql_err)?;
    Ok(updated)
}

pub fn set_account_cooldown(
    st: &SqliteDriveStorage,
    id: &AccountId,
    until: Option<u64>,
    reason: Option<&str>,
    now: u64,
) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account
         SET cooldown_until = ?2, cooldown_reason = ?3, updated_at = ?4
         WHERE id = ?1",
        params![id.as_str(), opt_i64(until)?, reason, to_i64(now)?],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn set_account_enabled(
    st: &SqliteDriveStorage,
    id: &AccountId,
    enabled: bool,
    now: u64,
) -> Result<DriveAccountRecord, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let changed = tx
        .execute(
            "UPDATE mod_center_drive_storage__account SET enabled = ?2, updated_at = ?3 WHERE id = ?1",
            params![id.as_str(), i64::from(u8::from(enabled)), to_i64(now)?],
        )
        .map_err(map_sql_err)?;
    if changed == 0 {
        return Err(DomainError::NotFound {
            kind: "drive_account",
            id: id.to_string(),
        });
    }
    let updated =
        query_account_by_id(&tx, st.vault(), id)?.ok_or_else(|| DomainError::NotFound {
            kind: "drive_account",
            id: id.to_string(),
        })?;
    tx.commit().map_err(map_sql_err)?;
    Ok(updated)
}

pub fn set_account_root_folder(
    st: &SqliteDriveStorage,
    id: &AccountId,
    drive_folder_id: &str,
    now: u64,
) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account SET root_drive_folder_id = ?2, updated_at = ?3 WHERE id = ?1",
        params![id.as_str(), drive_folder_id, to_i64(now)?],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn save_oauth_flow(
    st: &SqliteDriveStorage,
    flow: &PendingOAuthFlowRecord,
) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "DELETE FROM mod_center_drive_storage__oauth_flow WHERE expires_at <= ?1",
        params![to_i64(flow.expires_at.saturating_sub(600))?],
    )
    .map_err(map_sql_err)?;
    tx.execute(
        "INSERT OR REPLACE INTO mod_center_drive_storage__oauth_flow (
            state, account_id, auto_derive_id, code_verifier, redirect_uri,
            flow_mode, status, resolved_email, expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            flow.state,
            flow.account_id.as_str(),
            i64::from(u8::from(flow.auto_derive_id)),
            flow.code_verifier,
            flow.redirect_uri,
            flow.flow_mode,
            flow.status,
            flow.resolved_email,
            to_i64(flow.expires_at)?,
        ],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn consume_pending_oauth_flow(
    st: &SqliteDriveStorage,
    state: &str,
    now: u64,
) -> Result<PendingOAuthFlowRecord, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let flows = load_active_oauth_flows(&tx, now)?;
    let matched = flows
        .into_iter()
        .find(|f| f.status == "pending" && constant_time_eq(f.state.as_bytes(), state.as_bytes()))
        .ok_or_else(|| DomainError::Unauthorized("invalid or expired OAuth state".to_string()))?;
    tx.execute(
        "DELETE FROM mod_center_drive_storage__oauth_flow WHERE state = ?1",
        params![matched.state],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)?;
    Ok(matched)
}

pub fn mark_oauth_flow_completed(
    st: &SqliteDriveStorage,
    flow: &PendingOAuthFlowRecord,
    email: Option<&str>,
    expires_at: u64,
) -> Result<(), DomainError> {
    let mut completed = flow.clone();
    completed.code_verifier = String::new();
    completed.status = "completed".to_string();
    completed.resolved_email = email.map(str::to_string);
    completed.expires_at = expires_at;
    save_oauth_flow(st, &completed)
}

pub fn get_oauth_flow(
    st: &SqliteDriveStorage,
    state: &str,
    now: u64,
) -> Result<Option<PendingOAuthFlowRecord>, DomainError> {
    let conn = st.lock_conn()?;
    let flows = load_active_oauth_flows(&conn, now)?;
    Ok(flows
        .into_iter()
        .find(|f| constant_time_eq(f.state.as_bytes(), state.as_bytes())))
}

fn load_active_oauth_flows(
    conn: &Connection,
    now: u64,
) -> Result<Vec<PendingOAuthFlowRecord>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT state, account_id, auto_derive_id, code_verifier, redirect_uri,
                    flow_mode, status, resolved_email, expires_at
             FROM mod_center_drive_storage__oauth_flow WHERE expires_at > ?1",
        )
        .map_err(map_sql_err)?;
    let mut rows = stmt.query(params![to_i64(now)?]).map_err(map_sql_err)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(map_sql_err)? {
        let id_str: String = r.get(1).map_err(map_sql_err)?;
        out.push(PendingOAuthFlowRecord {
            state: r.get(0).map_err(map_sql_err)?,
            account_id: AccountId::parse(id_str)?,
            auto_derive_id: r.get::<_, i64>(2).map_err(map_sql_err)? != 0,
            code_verifier: r.get(3).map_err(map_sql_err)?,
            redirect_uri: r.get(4).map_err(map_sql_err)?,
            flow_mode: r.get(5).map_err(map_sql_err)?,
            status: r.get(6).map_err(map_sql_err)?,
            resolved_email: r.get(7).map_err(map_sql_err)?,
            expires_at: to_u64(r.get(8).map_err(map_sql_err)?),
        });
    }
    Ok(out)
}

fn decode_account_row(
    row: &Row<'_>,
    vault: &TokenVault,
) -> Result<DriveAccountRecord, DomainError> {
    let raw_id: String = row.get(0).map_err(map_sql_err)?;
    let auth_str: String = row.get(3).map_err(map_sql_err)?;
    let acc_enc: Option<String> = row.get(4).map_err(map_sql_err)?;
    let ref_enc: Option<String> = row.get(5).map_err(map_sql_err)?;
    let weight_i64: i64 = row.get(11).map_err(map_sql_err)?;

    Ok(DriveAccountRecord {
        id: AccountId::parse(raw_id)?,
        email: row.get(1).map_err(map_sql_err)?,
        display_name: row.get(2).map_err(map_sql_err)?,
        auth_mode: DriveAuthMode::parse_lossy(&auth_str),
        access_token: open_opt(vault, acc_enc)?,
        refresh_token: open_opt(vault, ref_enc)?,
        token_expires_at: row
            .get::<_, Option<i64>>(6)
            .map_err(map_sql_err)?
            .map(to_u64),
        quota_limit_bytes: to_u64(row.get(7).map_err(map_sql_err)?),
        quota_used_bytes: to_u64(row.get(8).map_err(map_sql_err)?),
        quota_trash_bytes: to_u64(row.get(9).map_err(map_sql_err)?),
        reserved_bytes: to_u64(row.get(10).map_err(map_sql_err)?),
        weight: u32::try_from(weight_i64.max(1)).unwrap_or(1),
        enabled: row.get::<_, i64>(12).map_err(map_sql_err)? != 0,
        root_drive_folder_id: row.get(13).map_err(map_sql_err)?,
        cooldown_until: row
            .get::<_, Option<i64>>(14)
            .map_err(map_sql_err)?
            .map(to_u64),
        cooldown_reason: row.get(15).map_err(map_sql_err)?,
        upload_count: to_u64(row.get(16).map_err(map_sql_err)?),
        last_assigned_at: row
            .get::<_, Option<i64>>(17)
            .map_err(map_sql_err)?
            .map(to_u64),
        last_synced_at: row
            .get::<_, Option<i64>>(18)
            .map_err(map_sql_err)?
            .map(to_u64),
        created_at: to_u64(row.get(19).map_err(map_sql_err)?),
        updated_at: to_u64(row.get(20).map_err(map_sql_err)?),
    })
}

fn seal_opt(vault: &TokenVault, plain: Option<&str>) -> Result<Option<String>, DomainError> {
    match plain.map(str::trim).filter(|s| !s.is_empty()) {
        Some(val) => vault.seal_token(val).map(Some),
        None => Ok(None),
    }
}

fn open_opt(vault: &TokenVault, stored: Option<String>) -> Result<Option<String>, DomainError> {
    match stored.filter(|s| !s.is_empty()) {
        Some(val) => vault.open_token(&val).map(Some),
        None => Ok(None),
    }
}

fn opt_i64(val: Option<u64>) -> Result<Option<i64>, DomainError> {
    val.map(to_i64).transpose()
}

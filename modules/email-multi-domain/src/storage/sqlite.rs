//! `SQLite` WAL Storage Adapter (`gateway.db` `mod_email_multi_domain__email` & `mod_email_multi_domain__domain`).

use crate::domain::{
    now_epoch_ms, DomainError, DomainName, EmailAddress, MailHubConfig, ManagedDomain, MessageId,
    StoredEmail, MODULE_ID, PHYSICAL_TABLE_CONFIG, PHYSICAL_TABLE_DOMAIN, PHYSICAL_TABLE_EMAIL,
    TABLE_DOMAIN, TABLE_EMAIL,
};
use crate::ports::{
    DeleteTarget, EmailListFilter, MailHubStats, MailStoragePort, NewInboundEmail, OtpLookupQuery,
};
use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension,
    TransactionBehavior,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

const EMAIL_COLS: &str = "id, recipient, domain, sender, sender_name, subject, otp, verify_link, links_json, text_body, html_body, is_read, source, received_at";

const EMAIL_TABLE_SPEC: &[(&str, &str, bool, bool)] = &[
    ("id", "TEXT", true, true),
    ("recipient", "TEXT", false, true),
    ("domain", "TEXT", false, true),
    ("sender", "TEXT", false, true),
    ("sender_name", "TEXT", false, true),
    ("subject", "TEXT", false, true),
    ("otp", "TEXT", false, false),
    ("verify_link", "TEXT", false, false),
    ("links_json", "TEXT", false, true),
    ("text_body", "TEXT", false, true),
    ("html_body", "TEXT", false, true),
    ("is_read", "INTEGER", false, true),
    ("source", "TEXT", false, true),
    ("received_at", "INTEGER", false, true),
];

const DOMAIN_TABLE_SPEC: &[(&str, &str, bool, bool)] = &[
    ("domain", "TEXT", true, true),
    ("enabled", "INTEGER", false, true),
    ("catch_all", "INTEGER", false, true),
    ("note", "TEXT", false, true),
    ("created_at", "INTEGER", false, true),
];

pub struct SqliteMailStorage {
    conn: Mutex<Connection>,
}

impl SqliteMailStorage {
    /// Opens or initializes the `SQLite` WAL database and registers module tables in `gateway.db`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if `SQLite` open or schema migration fails.
    pub fn open(db_path: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| DomainError::Storage(format!("create db dir failed: {e}")))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| DomainError::Storage(format!("open sqlite failed: {e}")))?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| DomainError::Storage(format!("sqlite busy_timeout failed: {e}")))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

fn encode_columns_spec(spec: &[(&str, &str, bool, bool)]) -> String {
    let items: Vec<Value> = spec
        .iter()
        .map(|&(name, col_type, pk, nn)| {
            json!({
                "name": name,
                "type": col_type,
                "primary_key": pk,
                "not_null": nn,
            })
        })
        .collect();
    Value::Array(items).to_string()
}

fn init_schema(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS module_tables (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             module_id TEXT NOT NULL,
             table_name TEXT NOT NULL,
             physical_table TEXT NOT NULL UNIQUE,
             columns_json TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             UNIQUE(module_id, table_name)
         );
         CREATE TABLE IF NOT EXISTS \"{PHYSICAL_TABLE_EMAIL}\" (
             id TEXT PRIMARY KEY NOT NULL,
             recipient TEXT NOT NULL,
             domain TEXT NOT NULL,
             sender TEXT NOT NULL,
             sender_name TEXT NOT NULL DEFAULT '',
             subject TEXT NOT NULL DEFAULT '',
             otp TEXT,
             verify_link TEXT,
             links_json TEXT NOT NULL DEFAULT '[]',
             text_body TEXT NOT NULL DEFAULT '',
             html_body TEXT NOT NULL DEFAULT '',
             is_read INTEGER NOT NULL DEFAULT 0,
             source TEXT NOT NULL DEFAULT 'smtp',
             received_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_emd_recipient_unread_time
             ON \"{PHYSICAL_TABLE_EMAIL}\" (recipient, is_read, received_at DESC);
         CREATE INDEX IF NOT EXISTS idx_emd_domain_time
             ON \"{PHYSICAL_TABLE_EMAIL}\" (domain, received_at DESC);
         CREATE INDEX IF NOT EXISTS idx_emd_received_at
             ON \"{PHYSICAL_TABLE_EMAIL}\" (received_at);
         CREATE TABLE IF NOT EXISTS \"{PHYSICAL_TABLE_DOMAIN}\" (
             domain TEXT PRIMARY KEY NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 1,
             catch_all INTEGER NOT NULL DEFAULT 1,
             note TEXT NOT NULL DEFAULT '',
             created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS \"{PHYSICAL_TABLE_CONFIG}\" (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             payload TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );"
    ))
    .map_err(|e| DomainError::Storage(format!("sqlite schema init failed: {e}")))?;

    for (t_name, p_name, spec) in [
        (TABLE_EMAIL, PHYSICAL_TABLE_EMAIL, EMAIL_TABLE_SPEC),
        (TABLE_DOMAIN, PHYSICAL_TABLE_DOMAIN, DOMAIN_TABLE_SPEC),
    ] {
        let cols_json = encode_columns_spec(spec);
        conn.execute(
            "INSERT INTO module_tables (module_id, table_name, physical_table, columns_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(module_id, table_name) DO UPDATE SET
                 physical_table = excluded.physical_table,
                 columns_json = excluded.columns_json",
            params![MODULE_ID, t_name, p_name, cols_json],
        )
        .map_err(|e| DomainError::Storage(format!("register module_tables failed: {e}")))?;
    }
    Ok(())
}

fn decode_email_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredEmail> {
    let links_raw: String = row.get(8)?;
    let links: Vec<String> = serde_json::from_str(&links_raw).unwrap_or_default();
    let is_read_int: i64 = row.get(11)?;
    Ok(StoredEmail {
        id: row.get(0)?,
        recipient: row.get(1)?,
        domain: row.get(2)?,
        sender: row.get(3)?,
        sender_name: row.get(4)?,
        subject: row.get(5)?,
        otp: row.get(6)?,
        verify_link: row.get(7)?,
        links,
        text_body: row.get(9)?,
        html_body: row.get(10)?,
        is_read: is_read_int != 0,
        source: row.get(12)?,
        received_at: row.get(13)?,
    })
}

fn build_where_clauses(
    recipient: Option<&str>,
    domain: Option<&str>,
    unread_only: bool,
    since_ms: i64,
    sender_filter: Option<&str>,
) -> (String, Vec<SqlValue>) {
    let mut conds = vec!["received_at >= ?".to_string()];
    let mut sql_params: Vec<SqlValue> = vec![SqlValue::Integer(since_ms)];

    if let Some(rec) = recipient {
        conds.push("recipient = ?".to_string());
        sql_params.push(SqlValue::Text(rec.to_string()));
    }
    if let Some(dom) = domain {
        conds.push("domain = ?".to_string());
        sql_params.push(SqlValue::Text(dom.to_string()));
    }
    if unread_only {
        conds.push("is_read = 0".to_string());
    }
    if let Some(sender) = sender_filter.map(str::trim).filter(|s| !s.is_empty()) {
        conds.push("LOWER(sender) LIKE ?".to_string());
        sql_params.push(SqlValue::Text(format!("%{}%", sender.to_ascii_lowercase())));
    }
    (conds.join(" AND "), sql_params)
}

impl MailStoragePort for SqliteMailStorage {
    fn insert_emails(&self, batch: &[NewInboundEmail]) -> Result<Vec<StoredEmail>, DomainError> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| DomainError::Storage(format!("sqlite tx start failed: {e}")))?;

        let sql = format!(
            "INSERT INTO \"{PHYSICAL_TABLE_EMAIL}\" ({EMAIL_COLS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, ?13)"
        );
        let mut inserted = Vec::with_capacity(batch.len());
        {
            let mut stmt = tx
                .prepare(&sql)
                .map_err(|e| DomainError::Storage(format!("prepare insert email failed: {e}")))?;
            for item in batch {
                let id = MessageId::new_v4().as_str().to_string();
                let links_json =
                    serde_json::to_string(&item.links).unwrap_or_else(|_| "[]".to_string());
                let stored = item.to_stored_email(id);
                stmt.execute(params![
                    stored.id,
                    stored.recipient,
                    stored.domain,
                    stored.sender,
                    stored.sender_name,
                    stored.subject,
                    stored.otp,
                    stored.verify_link,
                    links_json,
                    stored.text_body,
                    stored.html_body,
                    stored.source,
                    stored.received_at,
                ])
                .map_err(|e| DomainError::Storage(format!("insert email failed: {e}")))?;
                inserted.push(stored);
            }
        }
        tx.commit()
            .map_err(|e| DomainError::Storage(format!("commit insert email failed: {e}")))?;
        Ok(inserted)
    }

    fn find_and_maybe_consume_latest(
        &self,
        query: &OtpLookupQuery,
    ) -> Result<Option<StoredEmail>, DomainError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| DomainError::Storage(format!("sqlite tx start failed: {e}")))?;

        let (where_sql, sql_params) = build_where_clauses(
            query.recipient.as_ref().map(EmailAddress::as_str),
            query.domain.as_ref().map(DomainName::as_str),
            query.unread_only,
            query.since_ms,
            query.sender_filter.as_deref(),
        );

        let select_sql = format!(
            "SELECT {EMAIL_COLS} FROM \"{PHYSICAL_TABLE_EMAIL}\"
             WHERE {where_sql} ORDER BY received_at DESC, rowid DESC LIMIT 1"
        );
        let found = tx
            .query_row(&select_sql, params_from_iter(sql_params), decode_email_row)
            .optional()
            .map_err(|e| DomainError::Storage(format!("query latest otp failed: {e}")))?;

        if let Some(ref email) = found {
            if query.consume && !email.is_read {
                tx.execute(
                    &format!("UPDATE \"{PHYSICAL_TABLE_EMAIL}\" SET is_read = 1 WHERE id = ?1"),
                    params![email.id],
                )
                .map_err(|e| DomainError::Storage(format!("mark email read failed: {e}")))?;
            }
        }

        tx.commit()
            .map_err(|e| DomainError::Storage(format!("commit consume otp failed: {e}")))?;
        Ok(found)
    }

    fn get_email(&self, id: &MessageId) -> Result<Option<StoredEmail>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let sql =
            format!("SELECT {EMAIL_COLS} FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE id = ?1 LIMIT 1");
        guard
            .query_row(&sql, params![id.as_str()], decode_email_row)
            .optional()
            .map_err(|e| DomainError::Storage(format!("get email failed: {e}")))
    }

    fn list_emails(&self, filter: &EmailListFilter) -> Result<Vec<StoredEmail>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let (where_sql, mut sql_params) = build_where_clauses(
            filter.recipient.as_ref().map(EmailAddress::as_str),
            filter.domain.as_ref().map(DomainName::as_str),
            filter.unread_only,
            filter.since_ms,
            filter.sender_filter.as_deref(),
        );
        let capped_limit = i64::try_from(filter.limit.clamp(1, 100)).unwrap_or(20);
        sql_params.push(SqlValue::Integer(capped_limit));

        let sql = format!(
            "SELECT {EMAIL_COLS} FROM \"{PHYSICAL_TABLE_EMAIL}\"
             WHERE {where_sql} ORDER BY received_at DESC, rowid DESC LIMIT ?"
        );
        let mut stmt = guard
            .prepare(&sql)
            .map_err(|e| DomainError::Storage(format!("prepare list emails failed: {e}")))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params), decode_email_row)
            .map_err(|e| DomainError::Storage(format!("query list emails failed: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| DomainError::Storage(format!("decode email row failed: {e}")))?);
        }
        Ok(out)
    }

    fn delete_emails(&self, target: &DeleteTarget) -> Result<usize, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let deleted = match target {
            DeleteTarget::ById(id) => guard.execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE id = ?1"),
                params![id.as_str()],
            ),
            DeleteTarget::ByRecipient(to) => guard.execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE recipient = ?1"),
                params![to.as_str()],
            ),
            DeleteTarget::ByDomain(dom) => guard.execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE domain = ?1"),
                params![dom.as_str()],
            ),
            DeleteTarget::ExpiredBefore(cutoff) => guard.execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE received_at < ?1"),
                params![cutoff],
            ),
        }
        .map_err(|e| DomainError::Storage(format!("delete emails failed: {e}")))?;
        Ok(deleted)
    }

    fn upsert_domains(
        &self,
        domains: &[DomainName],
        enabled: bool,
        catch_all: bool,
        note: &str,
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        if !domains.is_empty() {
            let mut guard = self
                .conn
                .lock()
                .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| DomainError::Storage(format!("sqlite tx start failed: {e}")))?;
            let now = now_epoch_ms();
            let en_int = i64::from(enabled);
            let ca_int = i64::from(catch_all);
            let sql = format!(
                "INSERT INTO \"{PHYSICAL_TABLE_DOMAIN}\" (domain, enabled, catch_all, note, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(domain) DO UPDATE SET
                     enabled = excluded.enabled,
                     catch_all = excluded.catch_all,
                     note = CASE WHEN excluded.note = '' THEN \"{PHYSICAL_TABLE_DOMAIN}\".note ELSE excluded.note END"
            );
            {
                let mut stmt = tx.prepare(&sql).map_err(|e| {
                    DomainError::Storage(format!("prepare upsert domain failed: {e}"))
                })?;
                for dom in domains {
                    stmt.execute(params![dom.as_str(), en_int, ca_int, note.trim(), now])
                        .map_err(|e| DomainError::Storage(format!("upsert domain failed: {e}")))?;
                }
            }
            tx.commit()
                .map_err(|e| DomainError::Storage(format!("commit upsert domain failed: {e}")))?;
        }
        self.list_domains(false)
    }

    fn list_domains(&self, enabled_only: bool) -> Result<Vec<ManagedDomain>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let where_clause = if enabled_only {
            "WHERE d.enabled = 1"
        } else {
            ""
        };
        let sql = format!(
            "SELECT d.domain, d.enabled, d.catch_all, d.note, d.created_at,
                    COUNT(e.id) AS total_cnt,
                    COALESCE(SUM(CASE WHEN e.id IS NOT NULL AND e.is_read = 0 THEN 1 ELSE 0 END), 0) AS unread_cnt,
                    MAX(e.received_at) AS last_ts
             FROM \"{PHYSICAL_TABLE_DOMAIN}\" d
             LEFT JOIN \"{PHYSICAL_TABLE_EMAIL}\" e ON e.domain = d.domain
             {where_clause}
             GROUP BY d.domain, d.enabled, d.catch_all, d.note, d.created_at
             ORDER BY d.domain ASC"
        );
        let mut stmt = guard
            .prepare(&sql)
            .map_err(|e| DomainError::Storage(format!("prepare list domains failed: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let en: i64 = r.get(1)?;
                let ca: i64 = r.get(2)?;
                let total: i64 = r.get(5)?;
                let unread: i64 = r.get(6)?;
                Ok(ManagedDomain {
                    domain: r.get(0)?,
                    enabled: en != 0,
                    catch_all: ca != 0,
                    note: r.get(3)?,
                    created_at: r.get(4)?,
                    emails_received: usize::try_from(total).unwrap_or(0),
                    unread_count: usize::try_from(unread).unwrap_or(0),
                    last_received_at: r.get(7)?,
                })
            })
            .map_err(|e| DomainError::Storage(format!("query list domains failed: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| DomainError::Storage(format!("decode domain row failed: {e}")))?,
            );
        }
        Ok(out)
    }

    fn remove_domain(&self, domain: &DomainName, purge_emails: bool) -> Result<bool, DomainError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| DomainError::Storage(format!("sqlite tx start failed: {e}")))?;
        let removed = tx
            .execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_DOMAIN}\" WHERE domain = ?1"),
                params![domain.as_str()],
            )
            .map_err(|e| DomainError::Storage(format!("delete domain failed: {e}")))?;
        if purge_emails {
            tx.execute(
                &format!("DELETE FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE domain = ?1"),
                params![domain.as_str()],
            )
            .map_err(|e| DomainError::Storage(format!("purge domain emails failed: {e}")))?;
        }
        tx.commit()
            .map_err(|e| DomainError::Storage(format!("commit remove domain failed: {e}")))?;
        Ok(removed > 0)
    }

    fn domain_registration_state(&self, domain: &DomainName) -> Result<Option<bool>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let state: Option<i64> = guard
            .query_row(
                &format!("SELECT enabled FROM \"{PHYSICAL_TABLE_DOMAIN}\" WHERE domain = ?1"),
                params![domain.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| DomainError::Storage(format!("check domain state failed: {e}")))?;
        Ok(state.map(|v| v != 0))
    }

    fn candidate_domains(&self) -> Result<Vec<DomainName>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let mut pool = query_domain_list(
            &guard,
            &format!(
                "SELECT domain FROM \"{PHYSICAL_TABLE_DOMAIN}\" WHERE enabled = 1 ORDER BY domain ASC"
            ),
        )?;
        if pool.is_empty() {
            pool = query_domain_list(
                &guard,
                &format!(
                    "SELECT DISTINCT domain FROM \"{PHYSICAL_TABLE_EMAIL}\" WHERE domain != '' ORDER BY domain ASC LIMIT 100"
                ),
            )?;
        }
        Ok(pool)
    }

    fn load_config(&self) -> Result<Option<MailHubConfig>, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let raw: Option<String> = guard
            .query_row(
                &format!("SELECT payload FROM \"{PHYSICAL_TABLE_CONFIG}\" WHERE id = 1"),
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| DomainError::Storage(format!("load config failed: {e}")))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| DomainError::Storage(format!("parse stored config failed: {e}"))),
            None => Ok(None),
        }
    }

    fn save_config(&self, cfg: &MailHubConfig) -> Result<(), DomainError> {
        let payload = serde_json::to_string(cfg)
            .map_err(|e| DomainError::Storage(format!("serialize config failed: {e}")))?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        guard
            .execute(
                &format!(
                    "INSERT INTO \"{PHYSICAL_TABLE_CONFIG}\" (id, payload, updated_at)
                     VALUES (1, ?1, ?2)
                     ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at"
                ),
                params![payload, now_epoch_ms()],
            )
            .map_err(|e| DomainError::Storage(format!("save config failed: {e}")))?;
        Ok(())
    }

    fn stats(&self) -> Result<MailHubStats, DomainError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| DomainError::Storage("sqlite lock poisoned".to_string()))?;
        let (total_emails, unread_emails, distinct_email_domains) = guard
            .query_row(
                &format!(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END), 0),
                            COUNT(DISTINCT domain)
                     FROM \"{PHYSICAL_TABLE_EMAIL}\""
                ),
                [],
                |r| {
                    Ok((
                        usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                        usize::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                        usize::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    ))
                },
            )
            .map_err(|e| DomainError::Storage(format!("query email stats failed: {e}")))?;

        let (managed_domains, enabled_domains) = guard
            .query_row(
                &format!(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0)
                     FROM \"{PHYSICAL_TABLE_DOMAIN}\""
                ),
                [],
                |r| {
                    Ok((
                        usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                        usize::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    ))
                },
            )
            .map_err(|e| DomainError::Storage(format!("query domain stats failed: {e}")))?;

        Ok(MailHubStats {
            total_emails,
            unread_emails,
            managed_domains,
            enabled_domains,
            distinct_email_domains,
        })
    }
}

fn query_domain_list(conn: &Connection, sql: &str) -> Result<Vec<DomainName>, DomainError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| DomainError::Storage(format!("prepare domain list failed: {e}")))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| DomainError::Storage(format!("query domain list failed: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        let raw = row.map_err(|e| DomainError::Storage(format!("read domain row failed: {e}")))?;
        if let Ok(dom) = DomainName::parse(&raw) {
            out.push(dom);
        }
    }
    Ok(out)
}

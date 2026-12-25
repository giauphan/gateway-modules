//! `SQLite` repository operations for virtual folders, bindings, atomic byte leases, and stored files.

use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension, Row,
};
use uuid::Uuid;

use crate::domain::{
    AccountId, DomainError, FolderBinding, FolderPlacementPolicy, StoredFileRecord, VirtualFolder,
    VirtualPath,
};
use crate::ports::{AcquireLeaseRequest, AllocationLease, FileFilter, RelocateFileCommit};

use super::accounts_repo::query_account_by_id;
use super::{begin_immediate, map_sql_err, to_i64, to_u64, SqliteDriveStorage};

const FILE_COLS: &str = "\
id, file_name, virtual_folder_id, virtual_folder_path, virtual_full_path, account_id,
account_email, drive_file_id, drive_folder_id, mime_type, size_bytes, sha256_hex,
web_view_link, web_content_link, created_at, updated_at";

pub fn upsert_virtual_folder(
    st: &SqliteDriveStorage,
    path: &VirtualPath,
    policy: FolderPlacementPolicy,
    preferred_account: Option<&AccountId>,
    now: u64,
) -> Result<VirtualFolder, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let new_id = format!("vf-{}", Uuid::new_v4().simple());
    tx.execute(
        "INSERT INTO mod_center_drive_storage__folder (
            id, path, placement_policy, preferred_account_id, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?5)
        ON CONFLICT(path) DO UPDATE SET
            placement_policy = excluded.placement_policy,
            preferred_account_id = excluded.preferred_account_id,
            updated_at = excluded.updated_at",
        params![
            new_id,
            path.as_str(),
            policy.as_str(),
            preferred_account.map(AccountId::as_str),
            to_i64(now)?,
        ],
    )
    .map_err(map_sql_err)?;
    let folder = query_folder_by_path(&tx, path)?.ok_or_else(|| DomainError::NotFound {
        kind: "virtual_folder",
        id: path.to_string(),
    })?;
    tx.commit().map_err(map_sql_err)?;
    Ok(folder)
}

pub fn get_virtual_folder_by_path(
    st: &SqliteDriveStorage,
    path: &VirtualPath,
) -> Result<Option<VirtualFolder>, DomainError> {
    let conn = st.lock_conn()?;
    query_folder_by_path(&conn, path)
}

fn query_folder_by_path(
    conn: &Connection,
    path: &VirtualPath,
) -> Result<Option<VirtualFolder>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.path, f.placement_policy, f.preferred_account_id,
                    COUNT(fi.id), COALESCE(SUM(fi.size_bytes), 0), f.created_at, f.updated_at
             FROM mod_center_drive_storage__folder f
             LEFT JOIN mod_center_drive_storage__file fi ON fi.virtual_folder_id = f.id
             WHERE f.path = ?1
             GROUP BY f.id",
        )
        .map_err(map_sql_err)?;
    let mut rows = stmt.query(params![path.as_str()]).map_err(map_sql_err)?;
    let Some(row) = rows.next().map_err(map_sql_err)? else {
        return Ok(None);
    };
    decode_folder_row(row).map(Some)
}

pub fn list_virtual_folders(st: &SqliteDriveStorage) -> Result<Vec<VirtualFolder>, DomainError> {
    let conn = st.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.path, f.placement_policy, f.preferred_account_id,
                    COUNT(fi.id), COALESCE(SUM(fi.size_bytes), 0), f.created_at, f.updated_at
             FROM mod_center_drive_storage__folder f
             LEFT JOIN mod_center_drive_storage__file fi ON fi.virtual_folder_id = f.id
             GROUP BY f.id
             ORDER BY f.path ASC",
        )
        .map_err(map_sql_err)?;
    let mut rows = stmt.query([]).map_err(map_sql_err)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(map_sql_err)? {
        out.push(decode_folder_row(r)?);
    }
    Ok(out)
}

pub fn delete_virtual_folder(
    st: &SqliteDriveStorage,
    folder_id: &str,
) -> Result<bool, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let file_cnt: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM mod_center_drive_storage__file WHERE virtual_folder_id = ?1",
            params![folder_id],
            |r| r.get(0),
        )
        .map_err(map_sql_err)?;
    if file_cnt > 0 {
        return Err(DomainError::Conflict(format!(
            "virtual folder '{folder_id}' still contains {file_cnt} stored file(s)"
        )));
    }
    tx.execute(
        "DELETE FROM mod_center_drive_storage__folder_binding WHERE folder_id = ?1",
        params![folder_id],
    )
    .map_err(map_sql_err)?;
    let deleted = tx
        .execute(
            "DELETE FROM mod_center_drive_storage__folder WHERE id = ?1",
            params![folder_id],
        )
        .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)?;
    Ok(deleted > 0)
}

pub fn get_folder_binding(
    st: &SqliteDriveStorage,
    folder_id: &str,
    account_id: &AccountId,
) -> Result<Option<String>, DomainError> {
    let conn = st.lock_conn()?;
    conn.query_row(
        "SELECT drive_folder_id FROM mod_center_drive_storage__folder_binding
         WHERE folder_id = ?1 AND account_id = ?2",
        params![folder_id, account_id.as_str()],
        |r| r.get(0),
    )
    .optional()
    .map_err(map_sql_err)
}

pub fn save_folder_binding(
    st: &SqliteDriveStorage,
    binding: &FolderBinding,
) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    tx.execute(
        "INSERT OR REPLACE INTO mod_center_drive_storage__folder_binding (
            folder_id, folder_path, account_id, drive_folder_id, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            binding.folder_id,
            binding.folder_path,
            binding.account_id.as_str(),
            binding.drive_folder_id,
            to_i64(binding.created_at)?,
        ],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn list_folder_bindings(
    st: &SqliteDriveStorage,
    folder_id: Option<&str>,
) -> Result<Vec<FolderBinding>, DomainError> {
    let conn = st.lock_conn()?;
    let mut out = Vec::new();
    let sql = if folder_id.is_some() {
        "SELECT folder_id, folder_path, account_id, drive_folder_id, created_at
         FROM mod_center_drive_storage__folder_binding WHERE folder_id = ?1 ORDER BY account_id ASC"
    } else {
        "SELECT folder_id, folder_path, account_id, drive_folder_id, created_at
         FROM mod_center_drive_storage__folder_binding ORDER BY folder_path ASC, account_id ASC"
    };
    let mut stmt = conn.prepare(sql).map_err(map_sql_err)?;
    let mut rows = if let Some(fid) = folder_id {
        stmt.query(params![fid]).map_err(map_sql_err)?
    } else {
        stmt.query([]).map_err(map_sql_err)?
    };
    while let Some(r) = rows.next().map_err(map_sql_err)? {
        let aid: String = r.get(2).map_err(map_sql_err)?;
        out.push(FolderBinding {
            folder_id: r.get(0).map_err(map_sql_err)?,
            folder_path: r.get(1).map_err(map_sql_err)?,
            account_id: AccountId::parse(aid)?,
            drive_folder_id: r.get(3).map_err(map_sql_err)?,
            created_at: to_u64(r.get(4).map_err(map_sql_err)?),
        });
    }
    Ok(out)
}

pub fn reap_expired_leases(st: &SqliteDriveStorage, now: u64) -> Result<usize, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let reaped = reap_expired_in_tx(&tx, now)?;
    tx.commit().map_err(map_sql_err)?;
    Ok(reaped)
}

pub(crate) fn reap_expired_in_tx(conn: &Connection, now: u64) -> Result<usize, DomainError> {
    let now_i64 = to_i64(now)?;
    let mut stmt = conn
        .prepare(
            "SELECT lease_id, account_id, reserved_bytes
             FROM mod_center_drive_storage__lease WHERE expires_at <= ?1",
        )
        .map_err(map_sql_err)?;
    let mut rows = stmt.query(params![now_i64]).map_err(map_sql_err)?;
    let mut expired: Vec<(String, String, i64)> = Vec::new();
    while let Some(r) = rows.next().map_err(map_sql_err)? {
        expired.push((
            r.get(0).map_err(map_sql_err)?,
            r.get(1).map_err(map_sql_err)?,
            r.get(2).map_err(map_sql_err)?,
        ));
    }
    drop(rows);
    drop(stmt);

    for (lid, aid, bytes) in &expired {
        conn.execute(
            "UPDATE mod_center_drive_storage__account
             SET reserved_bytes = MAX(0, reserved_bytes - ?2) WHERE id = ?1",
            params![aid, bytes],
        )
        .map_err(map_sql_err)?;
        conn.execute(
            "DELETE FROM mod_center_drive_storage__lease WHERE lease_id = ?1",
            params![lid],
        )
        .map_err(map_sql_err)?;
    }
    Ok(expired.len())
}

pub fn acquire_lease(
    st: &SqliteDriveStorage,
    req: &AcquireLeaseRequest<'_>,
) -> Result<AllocationLease, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let _ = reap_expired_in_tx(&tx, req.now)?;
    let acc = query_account_by_id(&tx, st.vault(), req.account_id)?.ok_or_else(|| {
        DomainError::NotFound {
            kind: "drive_account",
            id: req.account_id.to_string(),
        }
    })?;
    if !acc.is_eligible_for_bytes(
        req.size_bytes,
        req.now,
        req.reserve_margin_bytes,
        req.max_fill_ratio,
    ) {
        return Err(DomainError::InsufficientStorage(format!(
            "account '{}' cannot reserve {} bytes under atomic WAL check",
            req.account_id, req.size_bytes
        )));
    }
    let lease_id = format!("lease-{}", Uuid::new_v4().simple());
    let expires_at = req.now.saturating_add(req.ttl_secs.max(1));
    tx.execute(
        "INSERT INTO mod_center_drive_storage__lease (
            lease_id, account_id, reserved_bytes, sentinel, expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            lease_id,
            req.account_id.as_str(),
            to_i64(req.size_bytes)?,
            req.sentinel,
            to_i64(expires_at)?,
        ],
    )
    .map_err(map_sql_err)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account
         SET reserved_bytes = reserved_bytes + ?2, last_assigned_at = ?3, updated_at = ?3
         WHERE id = ?1",
        params![
            req.account_id.as_str(),
            to_i64(req.size_bytes)?,
            to_i64(req.now)?
        ],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)?;
    Ok(AllocationLease {
        lease_id,
        account_id: req.account_id.clone(),
        reserved_bytes: req.size_bytes,
        sentinel: req.sentinel.to_string(),
        expires_at,
    })
}

pub fn release_lease(st: &SqliteDriveStorage, lease_id: &str, now: u64) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    release_lease_in_tx(&tx, lease_id, now)?;
    tx.commit().map_err(map_sql_err)
}

fn release_lease_in_tx(conn: &Connection, lease_id: &str, now: u64) -> Result<(), DomainError> {
    let found: Option<(String, i64)> = conn
        .query_row(
            "SELECT account_id, reserved_bytes FROM mod_center_drive_storage__lease WHERE lease_id = ?1",
            params![lease_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sql_err)?;
    if let Some((aid, bytes)) = found {
        conn.execute(
            "DELETE FROM mod_center_drive_storage__lease WHERE lease_id = ?1",
            params![lease_id],
        )
        .map_err(map_sql_err)?;
        conn.execute(
            "UPDATE mod_center_drive_storage__account
             SET reserved_bytes = MAX(0, reserved_bytes - ?2), updated_at = ?3 WHERE id = ?1",
            params![aid, bytes, to_i64(now)?],
        )
        .map_err(map_sql_err)?;
    }
    Ok(())
}

pub fn commit_uploaded_file(
    st: &SqliteDriveStorage,
    file: &StoredFileRecord,
    lease_id: &str,
    now: u64,
) -> Result<(), DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    release_lease_in_tx(&tx, lease_id, now)?;
    tx.execute(
        "INSERT INTO mod_center_drive_storage__file (
            id, file_name, virtual_folder_id, virtual_folder_path, virtual_full_path,
            account_id, account_email, drive_file_id, drive_folder_id, mime_type,
            size_bytes, sha256_hex, web_view_link, web_content_link, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            file.id,
            file.file_name,
            file.virtual_folder_id,
            file.virtual_folder_path,
            file.virtual_full_path,
            file.account_id.as_str(),
            file.account_email,
            file.drive_file_id,
            file.drive_folder_id,
            file.mime_type,
            to_i64(file.size_bytes)?,
            file.sha256_hex,
            file.web_view_link,
            file.web_content_link,
            to_i64(file.created_at)?,
            to_i64(file.updated_at)?,
        ],
    )
    .map_err(map_sql_err)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account
         SET quota_used_bytes = quota_used_bytes + ?2,
             upload_count = upload_count + 1,
             last_assigned_at = ?3,
             updated_at = ?3
         WHERE id = ?1",
        params![
            file.account_id.as_str(),
            to_i64(file.size_bytes)?,
            to_i64(now)?
        ],
    )
    .map_err(map_sql_err)?;
    tx.commit().map_err(map_sql_err)
}

pub fn get_file(
    st: &SqliteDriveStorage,
    file_id: &str,
) -> Result<Option<StoredFileRecord>, DomainError> {
    let conn = st.lock_conn()?;
    query_file_by_id(&conn, file_id)
}

fn query_file_by_id(
    conn: &Connection,
    file_id: &str,
) -> Result<Option<StoredFileRecord>, DomainError> {
    let sql = format!("SELECT {FILE_COLS} FROM mod_center_drive_storage__file WHERE id = ?1");
    let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
    let mut rows = stmt.query(params![file_id]).map_err(map_sql_err)?;
    let Some(r) = rows.next().map_err(map_sql_err)? else {
        return Ok(None);
    };
    decode_file_row(r).map(Some)
}

pub fn list_files(
    st: &SqliteDriveStorage,
    filter: &FileFilter,
) -> Result<Vec<StoredFileRecord>, DomainError> {
    let conn = st.lock_conn()?;
    let mut clauses = Vec::new();
    let mut args: Vec<SqlValue> = Vec::new();

    if let Some(fp) = filter
        .folder_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let norm = VirtualPath::parse(fp)?;
        clauses.push("virtual_folder_path = ?");
        args.push(SqlValue::Text(norm.as_str().to_string()));
    }
    if let Some(aid) = filter
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push("account_id = ?");
        args.push(SqlValue::Text(aid.to_string()));
    }
    if let Some(mime) = filter
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push("mime_type = ?");
        args.push(SqlValue::Text(mime.to_string()));
    }
    if let Some(q) = filter
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(
            "(LOWER(file_name) LIKE ? ESCAPE '\\' OR LOWER(virtual_full_path) LIKE ? ESCAPE '\\')",
        );
        let pat = format!("%{}%", escape_sqlite_like(&q.to_ascii_lowercase()));
        args.push(SqlValue::Text(pat.clone()));
        args.push(SqlValue::Text(pat));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let limit = if filter.limit == 0 {
        100
    } else {
        filter.limit.min(500)
    };
    args.push(SqlValue::Integer(to_i64(limit as u64)?));
    args.push(SqlValue::Integer(to_i64(filter.offset as u64)?));

    let sql = format!(
        "SELECT {FILE_COLS} FROM mod_center_drive_storage__file {where_sql}
         ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
    let mut rows = stmt.query(params_from_iter(args)).map_err(map_sql_err)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(map_sql_err)? {
        out.push(decode_file_row(r)?);
    }
    Ok(out)
}

fn escape_sqlite_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub fn relocate_file_record(
    st: &SqliteDriveStorage,
    req: &RelocateFileCommit<'_>,
) -> Result<StoredFileRecord, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    release_lease_in_tx(&tx, req.lease_id, req.now)?;
    let existing = query_file_by_id(&tx, req.file_id)?.ok_or_else(|| DomainError::NotFound {
        kind: "stored_file",
        id: req.file_id.to_string(),
    })?;
    if &existing.account_id != req.from_account {
        return Err(DomainError::Conflict(format!(
            "file '{}' owner changed concurrently from '{}'",
            req.file_id, req.from_account
        )));
    }
    let changed = tx
        .execute(
            "UPDATE mod_center_drive_storage__file
             SET account_id = ?3, account_email = ?4, drive_file_id = ?5,
                 drive_folder_id = ?6, updated_at = ?7
             WHERE id = ?1 AND account_id = ?2",
            params![
                req.file_id,
                req.from_account.as_str(),
                req.to_account.as_str(),
                req.to_email,
                req.new_drive_file_id,
                req.new_drive_folder_id,
                to_i64(req.now)?,
            ],
        )
        .map_err(map_sql_err)?;
    if changed != 1 {
        return Err(DomainError::Conflict(format!(
            "failed to relocate '{}'",
            req.file_id
        )));
    }
    let sz_i64 = to_i64(existing.size_bytes)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account
         SET quota_used_bytes = MAX(0, quota_used_bytes - ?2), updated_at = ?3 WHERE id = ?1",
        params![req.from_account.as_str(), sz_i64, to_i64(req.now)?],
    )
    .map_err(map_sql_err)?;
    tx.execute(
        "UPDATE mod_center_drive_storage__account
         SET quota_used_bytes = quota_used_bytes + ?2, upload_count = upload_count + 1, updated_at = ?3
         WHERE id = ?1",
        params![req.to_account.as_str(), sz_i64, to_i64(req.now)?],
    )
    .map_err(map_sql_err)?;
    let updated = query_file_by_id(&tx, req.file_id)?.ok_or_else(|| DomainError::NotFound {
        kind: "stored_file",
        id: req.file_id.to_string(),
    })?;
    tx.commit().map_err(map_sql_err)?;
    Ok(updated)
}

pub fn delete_file_record(
    st: &SqliteDriveStorage,
    file_id: &str,
    account_id: &AccountId,
    now: u64,
) -> Result<bool, DomainError> {
    let mut conn = st.lock_conn()?;
    let tx = begin_immediate(&mut conn)?;
    let Some(existing) = query_file_by_id(&tx, file_id)? else {
        return Ok(false);
    };
    let changed = tx
        .execute(
            "DELETE FROM mod_center_drive_storage__file WHERE id = ?1 AND account_id = ?2",
            params![file_id, account_id.as_str()],
        )
        .map_err(map_sql_err)?;
    if changed == 1 {
        tx.execute(
            "UPDATE mod_center_drive_storage__account
             SET quota_used_bytes = MAX(0, quota_used_bytes - ?2), updated_at = ?3 WHERE id = ?1",
            params![
                account_id.as_str(),
                to_i64(existing.size_bytes)?,
                to_i64(now)?
            ],
        )
        .map_err(map_sql_err)?;
    }
    tx.commit().map_err(map_sql_err)?;
    Ok(changed == 1)
}

pub fn count_files_and_folders(st: &SqliteDriveStorage) -> Result<(u64, u64), DomainError> {
    let conn = st.lock_conn()?;
    let files: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mod_center_drive_storage__file",
            [],
            |r| r.get(0),
        )
        .map_err(map_sql_err)?;
    let folders: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mod_center_drive_storage__folder",
            [],
            |r| r.get(0),
        )
        .map_err(map_sql_err)?;
    Ok((to_u64(files), to_u64(folders)))
}

fn decode_folder_row(row: &Row<'_>) -> Result<VirtualFolder, DomainError> {
    let raw_path: String = row.get(1).map_err(map_sql_err)?;
    let raw_policy: String = row.get(2).map_err(map_sql_err)?;
    let pref: Option<String> = row.get(3).map_err(map_sql_err)?;
    Ok(VirtualFolder {
        id: row.get(0).map_err(map_sql_err)?,
        path: VirtualPath::parse(&raw_path)?,
        placement_policy: FolderPlacementPolicy::parse_lossy(&raw_policy),
        preferred_account_id: pref.map(AccountId::parse).transpose()?,
        file_count: to_u64(row.get(4).map_err(map_sql_err)?),
        total_bytes: to_u64(row.get(5).map_err(map_sql_err)?),
        created_at: to_u64(row.get(6).map_err(map_sql_err)?),
        updated_at: to_u64(row.get(7).map_err(map_sql_err)?),
    })
}

fn decode_file_row(row: &Row<'_>) -> Result<StoredFileRecord, DomainError> {
    let aid: String = row.get(5).map_err(map_sql_err)?;
    Ok(StoredFileRecord {
        id: row.get(0).map_err(map_sql_err)?,
        file_name: row.get(1).map_err(map_sql_err)?,
        virtual_folder_id: row.get(2).map_err(map_sql_err)?,
        virtual_folder_path: row.get(3).map_err(map_sql_err)?,
        virtual_full_path: row.get(4).map_err(map_sql_err)?,
        account_id: AccountId::parse(aid)?,
        account_email: row.get(6).map_err(map_sql_err)?,
        drive_file_id: row.get(7).map_err(map_sql_err)?,
        drive_folder_id: row.get(8).map_err(map_sql_err)?,
        mime_type: row.get(9).map_err(map_sql_err)?,
        size_bytes: to_u64(row.get(10).map_err(map_sql_err)?),
        sha256_hex: row.get(11).map_err(map_sql_err)?,
        web_view_link: row.get(12).map_err(map_sql_err)?,
        web_content_link: row.get(13).map_err(map_sql_err)?,
        created_at: to_u64(row.get(14).map_err(map_sql_err)?),
        updated_at: to_u64(row.get(15).map_err(map_sql_err)?),
    })
}

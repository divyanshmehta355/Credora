use std::path::Path;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use crate::crypto::{nonce_from_slice, EncryptedEnvelope, KdfParams};
use crate::error::Result;
use crate::models::{
    AuditEvent, Category, CustomProvider, CustomTemplate, Project, VaultSettings,
};

pub const CURRENT_SCHEMA_VERSION: i64 = 3;

pub struct StoredVaultMeta {
    pub vault_id: String,
    pub vault_name: String,
    pub kdf: KdfParams,
    pub wrapped_vek: EncryptedEnvelope,
    pub recovery_kdf: KdfParams,
    pub recovery_wrapped_vek: EncryptedEnvelope,
    pub failed_attempts: u32,
    pub lockout_until: Option<String>,
    pub settings: VaultSettings,
    pub created_at: String,
    pub updated_at: String,
}

pub struct StoredRecordRow {
    pub id: String,
    pub vault_id: String,
    pub record_type: String,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    pub environment: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub envelope: EncryptedEnvelope,
}

pub struct StoredAttachmentRow {
    pub id: String,
    pub record_id: String,
    pub size_bytes: u64,
    pub created_at: String,
    pub envelope: EncryptedEnvelope,
}

pub struct StoredRecordKeyRow {
    pub record_id: String,
    pub vault_id: String,
    pub key_version: u32,
    pub envelope: EncryptedEnvelope,
    pub created_at: String,
    pub rotated_at: String,
}

pub fn open_database(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    configure_pragmas(&conn)?;
    run_migrations(&conn)?;
    Ok(conn)
}

#[cfg(test)]
pub fn open_memory_database() -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    configure_pragmas(&conn)?;
    run_migrations(&conn)?;
    Ok(conn)
}

fn configure_pragmas(conn: &Connection) -> Result<()> {
    // DELETE journal avoids long-lived -wal sidecar files that can retain old pages.
    // temp_store = MEMORY avoids spilling temporary query artifacts to disk.
    // secure_delete = ON overwrites freed pages and deleted rows with zeroes.
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA temp_store = MEMORY;
         PRAGMA secure_delete = ON;",
    )?;
    Ok(())
}

fn run_migrations(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );",
    )?;

    let current: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    if current < 1 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_metadata (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                vault_id TEXT NOT NULL,
                vault_name TEXT NOT NULL,
                kdf_json TEXT NOT NULL,
                wrapped_vek_version INTEGER NOT NULL,
                wrapped_vek_nonce BLOB NOT NULL,
                wrapped_vek_ciphertext BLOB NOT NULL,
                recovery_kdf_json TEXT NOT NULL,
                recovery_wrapped_vek_version INTEGER NOT NULL,
                recovery_wrapped_vek_nonce BLOB NOT NULL,
                recovery_wrapped_vek_ciphertext BLOB NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                lockout_until TEXT,
                settings_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS categories (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                color TEXT NOT NULL,
                icon TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                color TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tags (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS encrypted_records (
                id TEXT PRIMARY KEY,
                vault_id TEXT NOT NULL,
                record_type TEXT NOT NULL,
                category_id TEXT REFERENCES categories(id) ON DELETE SET NULL,
                project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
                environment TEXT NOT NULL DEFAULT '',
                expires_at TEXT,
                envelope_version INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                payload BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_records_type ON encrypted_records(record_type);
            CREATE INDEX IF NOT EXISTS idx_records_category ON encrypted_records(category_id);
            CREATE INDEX IF NOT EXISTS idx_records_project ON encrypted_records(project_id);
            CREATE INDEX IF NOT EXISTS idx_records_updated ON encrypted_records(updated_at);

            CREATE TABLE IF NOT EXISTS record_tags (
                record_id TEXT NOT NULL REFERENCES encrypted_records(id) ON DELETE CASCADE,
                tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
                PRIMARY KEY (record_id, tag_id)
            );

            CREATE TABLE IF NOT EXISTS favorites (
                record_id TEXT PRIMARY KEY REFERENCES encrypted_records(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_providers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                record_type TEXT NOT NULL,
                fields_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS attachment_metadata (
                id TEXT PRIMARY KEY,
                record_id TEXT NOT NULL REFERENCES encrypted_records(id) ON DELETE CASCADE,
                size_bytes INTEGER NOT NULL,
                envelope_version INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                encrypted_blob BLOB NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_attachments_record ON attachment_metadata(record_id);

            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            params![Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
    }

    if current < 2 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS favicon_cache (
                domain_hash TEXT PRIMARY KEY,
                envelope_version INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                encrypted_data BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
            params![Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
    }

    if current < 3 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS record_key_envelopes (
                record_id TEXT PRIMARY KEY REFERENCES encrypted_records(id) ON DELETE CASCADE,
                vault_id TEXT NOT NULL,
                key_version INTEGER NOT NULL DEFAULT 1,
                envelope_version INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                wrapped_key BLOB NOT NULL,
                created_at TEXT NOT NULL,
                rotated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS merkle_nodes (
                level INTEGER NOT NULL,
                node_index INTEGER NOT NULL,
                hash_hex TEXT NOT NULL,
                PRIMARY KEY (level, node_index)
            );

            CREATE TABLE IF NOT EXISTS cryptographic_metadata (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS backup_metadata (
                id TEXT PRIMARY KEY,
                format_version INTEGER NOT NULL,
                record_count INTEGER NOT NULL,
                merkle_root_hex TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
    }

    Ok(())
}

pub fn load_vault_meta(conn: &Connection) -> Result<Option<StoredVaultMeta>> {
    let row = conn
        .query_row(
            "SELECT vault_id, vault_name, kdf_json,
                    wrapped_vek_version, wrapped_vek_nonce, wrapped_vek_ciphertext,
                    recovery_kdf_json,
                    recovery_wrapped_vek_version, recovery_wrapped_vek_nonce, recovery_wrapped_vek_ciphertext,
                    failed_attempts, lockout_until, settings_json, created_at, updated_at
             FROM vault_metadata WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, u32>(7)?,
                    r.get::<_, Vec<u8>>(8)?,
                    r.get::<_, Vec<u8>>(9)?,
                    r.get::<_, u32>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                ))
            },
        )
        .optional()?;

    let Some(t) = row else {
        return Ok(None);
    };

    Ok(Some(StoredVaultMeta {
        vault_id: t.0,
        vault_name: t.1,
        kdf: serde_json::from_str(&t.2)?,
        wrapped_vek: EncryptedEnvelope {
            version: t.3,
            nonce: nonce_from_slice(&t.4)?,
            ciphertext: t.5,
        },
        recovery_kdf: serde_json::from_str(&t.6)?,
        recovery_wrapped_vek: EncryptedEnvelope {
            version: t.7,
            nonce: nonce_from_slice(&t.8)?,
            ciphertext: t.9,
        },
        failed_attempts: t.10,
        lockout_until: t.11,
        settings: serde_json::from_str(&t.12).unwrap_or_default(),
        created_at: t.13,
        updated_at: t.14,
    }))
}

pub fn save_vault_meta(conn: &Connection, meta: &StoredVaultMeta) -> Result<()> {
    let kdf_json = serde_json::to_string(&meta.kdf)?;
    let recovery_kdf_json = serde_json::to_string(&meta.recovery_kdf)?;
    let settings_json = serde_json::to_string(&meta.settings)?;
    conn.execute(
        "INSERT OR REPLACE INTO vault_metadata (
            id, vault_id, vault_name, kdf_json,
            wrapped_vek_version, wrapped_vek_nonce, wrapped_vek_ciphertext,
            recovery_kdf_json,
            recovery_wrapped_vek_version, recovery_wrapped_vek_nonce, recovery_wrapped_vek_ciphertext,
            failed_attempts, lockout_until, settings_json, created_at, updated_at
        ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            meta.vault_id,
            meta.vault_name,
            kdf_json,
            meta.wrapped_vek.version,
            meta.wrapped_vek.nonce.as_slice(),
            meta.wrapped_vek.ciphertext,
            recovery_kdf_json,
            meta.recovery_wrapped_vek.version,
            meta.recovery_wrapped_vek.nonce.as_slice(),
            meta.recovery_wrapped_vek.ciphertext,
            meta.failed_attempts,
            meta.lockout_until,
            settings_json,
            meta.created_at,
            meta.updated_at,
        ],
    )?;
    Ok(())
}

pub fn update_throttle(
    conn: &Connection,
    failed_attempts: u32,
    lockout_until: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE vault_metadata SET failed_attempts = ?1, lockout_until = ?2, updated_at = ?3 WHERE id = 1",
        params![failed_attempts, lockout_until, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn update_password_wrap(
    conn: &Connection,
    kdf: &KdfParams,
    wrapped: &EncryptedEnvelope,
) -> Result<()> {
    let kdf_json = serde_json::to_string(kdf)?;
    conn.execute(
        "UPDATE vault_metadata
         SET kdf_json = ?1, wrapped_vek_version = ?2, wrapped_vek_nonce = ?3, wrapped_vek_ciphertext = ?4,
             failed_attempts = 0, lockout_until = NULL, updated_at = ?5
         WHERE id = 1",
        params![
            kdf_json,
            wrapped.version,
            wrapped.nonce.as_slice(),
            wrapped.ciphertext,
            Utc::now().to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn update_recovery_wrap(
    conn: &Connection,
    recovery_kdf: &KdfParams,
    wrapped: &EncryptedEnvelope,
) -> Result<()> {
    let recovery_kdf_json = serde_json::to_string(recovery_kdf)?;
    conn.execute(
        "UPDATE vault_metadata
         SET recovery_kdf_json = ?1, recovery_wrapped_vek_version = ?2,
             recovery_wrapped_vek_nonce = ?3, recovery_wrapped_vek_ciphertext = ?4, updated_at = ?5
         WHERE id = 1",
        params![
            recovery_kdf_json,
            wrapped.version,
            wrapped.nonce.as_slice(),
            wrapped.ciphertext,
            Utc::now().to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn update_settings(conn: &Connection, settings: &VaultSettings) -> Result<()> {
    let json = serde_json::to_string(settings)?;
    conn.execute(
        "UPDATE vault_metadata SET settings_json = ?1, updated_at = ?2 WHERE id = 1",
        params![json, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn insert_audit_event(conn: &Connection, event_type: &str, summary: &str) -> Result<()> {
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO audit_events (id, event_type, summary, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, event_type, summary, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn list_audit_events(conn: &Connection, limit: u32) -> Result<Vec<AuditEvent>> {
    let mut stmt = conn.prepare(
        "SELECT id, event_type, summary, created_at FROM audit_events ORDER BY created_at DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |r| {
        Ok(AuditEvent {
            id: r.get(0)?,
            event_type: r.get(1)?,
            summary: r.get(2)?,
            created_at: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn list_categories(conn: &Connection) -> Result<Vec<Category>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, color, icon, created_at FROM categories ORDER BY LOWER(name) ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Category {
            id: r.get(0)?,
            name: r.get(1)?,
            color: r.get(2)?,
            icon: r.get(3)?,
            created_at: r.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn upsert_category(conn: &Connection, c: &Category) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO categories (id, name, color, icon, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![c.id, c.name, c.color, c.icon, c.created_at],
    )?;
    Ok(())
}

pub fn delete_category(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM categories WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn list_projects(conn: &Connection) -> Result<Vec<Project>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, description, color, created_at FROM projects ORDER BY LOWER(name) ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Project {
            id: r.get(0)?,
            name: r.get(1)?,
            description: r.get(2)?,
            color: r.get(3)?,
            created_at: r.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn upsert_project(conn: &Connection, p: &Project) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO projects (id, name, description, color, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![p.id, p.name, p.description, p.color, p.created_at],
    )?;
    Ok(())
}

pub fn delete_project(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM projects WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn list_custom_providers(conn: &Connection) -> Result<Vec<CustomProvider>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, url, created_at FROM custom_providers ORDER BY LOWER(name) ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(CustomProvider {
            id: r.get(0)?,
            name: r.get(1)?,
            url: r.get(2)?,
            created_at: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn upsert_custom_provider(conn: &Connection, p: &CustomProvider) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO custom_providers (id, name, url, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![p.id, p.name, p.url, p.created_at],
    )?;
    Ok(())
}

pub fn delete_custom_provider(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM custom_providers WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn list_custom_templates(conn: &Connection) -> Result<Vec<CustomTemplate>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, record_type, fields_json, created_at FROM custom_templates ORDER BY LOWER(name) ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        let rt: String = r.get(2)?;
        let fields_json: String = r.get(3)?;
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, rt, fields_json, r.get::<_, String>(4)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name, rt, fields_json, created_at) = row?;
        out.push(CustomTemplate {
            id,
            name,
            record_type: crate::models::RecordType::from_db(&rt),
            fields: serde_json::from_str(&fields_json).unwrap_or_default(),
            created_at,
        });
    }
    Ok(out)
}

pub fn upsert_custom_template(conn: &Connection, t: &CustomTemplate) -> Result<()> {
    let fields_json = serde_json::to_string(&t.fields)?;
    conn.execute(
        "INSERT OR REPLACE INTO custom_templates (id, name, record_type, fields_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![t.id, t.name, t.record_type.as_str(), fields_json, t.created_at],
    )?;
    Ok(())
}

pub fn delete_custom_template(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM custom_templates WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn upsert_record_row(conn: &Connection, row: &StoredRecordRow) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO encrypted_records (
            id, vault_id, record_type, category_id, project_id, environment,
            expires_at, envelope_version, nonce, payload, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            row.id,
            row.vault_id,
            row.record_type,
            row.category_id,
            row.project_id,
            row.environment,
            row.expires_at,
            row.envelope.version,
            row.envelope.nonce.as_slice(),
            row.envelope.ciphertext,
            row.created_at,
            row.updated_at,
        ],
    )?;
    Ok(())
}

pub fn delete_record_row(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM encrypted_records WHERE id = ?1", params![id])?;
    // Clean up orphaned tags.
    conn.execute(
        "DELETE FROM tags WHERE id NOT IN (SELECT DISTINCT tag_id FROM record_tags)",
        [],
    )?;
    Ok(())
}

pub fn list_record_rows(conn: &Connection) -> Result<Vec<StoredRecordRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, vault_id, record_type, category_id, project_id, environment,
                expires_at, envelope_version, nonce, payload, created_at, updated_at
         FROM encrypted_records",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, u32>(7)?,
            r.get::<_, Vec<u8>>(8)?,
            r.get::<_, Vec<u8>>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let t = row?;
        out.push(StoredRecordRow {
            id: t.0,
            vault_id: t.1,
            record_type: t.2,
            category_id: t.3,
            project_id: t.4,
            environment: t.5,
            expires_at: t.6,
            created_at: t.10,
            updated_at: t.11,
            envelope: EncryptedEnvelope {
                version: t.7,
                nonce: nonce_from_slice(&t.8)?,
                ciphertext: t.9,
            },
        });
    }
    Ok(out)
}

pub fn set_record_tags(conn: &Connection, record_id: &str, tags: &[String]) -> Result<()> {
    conn.execute("DELETE FROM record_tags WHERE record_id = ?1", params![record_id])?;
    for raw in tags {
        let name = raw.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM tags WHERE LOWER(name) = LOWER(?1)",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        let tag_id = match existing {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                conn.execute("INSERT INTO tags (id, name) VALUES (?1, ?2)", params![id, name])?;
                id
            }
        };
        conn.execute(
            "INSERT OR IGNORE INTO record_tags (record_id, tag_id) VALUES (?1, ?2)",
            params![record_id, tag_id],
        )?;
    }
    conn.execute(
        "DELETE FROM tags WHERE id NOT IN (SELECT DISTINCT tag_id FROM record_tags)",
        [],
    )?;
    Ok(())
}

pub fn get_record_tags(conn: &Connection, record_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT t.name FROM tags t
         INNER JOIN record_tags rt ON rt.tag_id = t.id
         WHERE rt.record_id = ?1
         ORDER BY LOWER(t.name) ASC",
    )?;
    let rows = stmt.query_map(params![record_id], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn set_favorite(conn: &Connection, record_id: &str, is_favorite: bool) -> Result<()> {
    if is_favorite {
        conn.execute(
            "INSERT OR IGNORE INTO favorites (record_id, created_at) VALUES (?1, ?2)",
            params![record_id, Utc::now().to_rfc3339()],
        )?;
    } else {
        conn.execute("DELETE FROM favorites WHERE record_id = ?1", params![record_id])?;
    }
    Ok(())
}

pub fn is_favorite(conn: &Connection, record_id: &str) -> Result<bool> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM favorites WHERE record_id = ?1",
            params![record_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

pub fn insert_attachment_row(conn: &Connection, row: &StoredAttachmentRow) -> Result<()> {
    conn.execute(
        "INSERT INTO attachment_metadata (
            id, record_id, size_bytes, envelope_version, nonce, encrypted_blob, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.id,
            row.record_id,
            row.size_bytes as i64,
            row.envelope.version,
            row.envelope.nonce.as_slice(),
            row.envelope.ciphertext,
            row.created_at,
        ],
    )?;
    Ok(())
}

pub fn list_attachments_for_record(
    conn: &Connection,
    record_id: &str,
) -> Result<Vec<StoredAttachmentRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, record_id, size_bytes, envelope_version, nonce, encrypted_blob, created_at
         FROM attachment_metadata WHERE record_id = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(params![record_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, u32>(3)?,
            r.get::<_, Vec<u8>>(4)?,
            r.get::<_, Vec<u8>>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let t = row?;
        out.push(StoredAttachmentRow {
            id: t.0,
            record_id: t.1,
            size_bytes: t.2.max(0) as u64,
            created_at: t.6,
            envelope: EncryptedEnvelope {
                version: t.3,
                nonce: nonce_from_slice(&t.4)?,
                ciphertext: t.5,
            },
        });
    }
    Ok(out)
}

pub fn get_attachment_row(conn: &Connection, id: &str) -> Result<StoredAttachmentRow> {
    let t = conn.query_row(
        "SELECT id, record_id, size_bytes, envelope_version, nonce, encrypted_blob, created_at
         FROM attachment_metadata WHERE id = ?1",
        params![id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, String>(6)?,
            ))
        },
    )?;
    Ok(StoredAttachmentRow {
        id: t.0,
        record_id: t.1,
        size_bytes: t.2.max(0) as u64,
        created_at: t.6,
        envelope: EncryptedEnvelope {
            version: t.3,
            nonce: nonce_from_slice(&t.4)?,
            ciphertext: t.5,
        },
    })
}

pub fn delete_attachment_row(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM attachment_metadata WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn get_favicon_cache(conn: &Connection, domain_hash: &str) -> Result<Option<EncryptedEnvelope>> {
    let row = conn
        .query_row(
            "SELECT envelope_version, nonce, encrypted_data FROM favicon_cache WHERE domain_hash = ?1",
            params![domain_hash],
            |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)),
        )
        .optional()?;
    let Some((version, nonce_vec, ciphertext)) = row else {
        return Ok(None);
    };
    Ok(Some(EncryptedEnvelope {
        version,
        nonce: nonce_from_slice(&nonce_vec)?,
        ciphertext,
    }))
}

pub fn put_favicon_cache(
    conn: &Connection,
    domain_hash: &str,
    envelope: &EncryptedEnvelope,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO favicon_cache (
            domain_hash, envelope_version, nonce, encrypted_data, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            domain_hash,
            envelope.version,
            envelope.nonce.as_slice(),
            envelope.ciphertext,
            Utc::now().to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn upsert_record_key_row(conn: &Connection, row: &StoredRecordKeyRow) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO record_key_envelopes (
            record_id, vault_id, key_version, envelope_version, nonce, wrapped_key, created_at, rotated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            row.record_id,
            row.vault_id,
            row.key_version,
            row.envelope.version,
            row.envelope.nonce.as_slice(),
            row.envelope.ciphertext,
            row.created_at,
            row.rotated_at,
        ],
    )?;
    Ok(())
}

pub fn get_record_key_row(conn: &Connection, record_id: &str) -> Result<Option<StoredRecordKeyRow>> {
    let row = conn
        .query_row(
            "SELECT record_id, vault_id, key_version, envelope_version, nonce, wrapped_key, created_at, rotated_at
             FROM record_key_envelopes WHERE record_id = ?1",
            params![record_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;
    let Some(t) = row else {
        return Ok(None);
    };
    Ok(Some(StoredRecordKeyRow {
        record_id: t.0,
        vault_id: t.1,
        key_version: t.2,
        envelope: EncryptedEnvelope {
            version: t.3,
            nonce: nonce_from_slice(&t.4)?,
            ciphertext: t.5,
        },
        created_at: t.6,
        rotated_at: t.7,
    }))
}

pub fn list_record_key_rows(conn: &Connection) -> Result<Vec<StoredRecordKeyRow>> {
    let mut stmt = conn.prepare(
        "SELECT record_id, vault_id, key_version, envelope_version, nonce, wrapped_key, created_at, rotated_at
         FROM record_key_envelopes",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, u32>(2)?,
            r.get::<_, u32>(3)?,
            r.get::<_, Vec<u8>>(4)?,
            r.get::<_, Vec<u8>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let t = row?;
        out.push(StoredRecordKeyRow {
            record_id: t.0,
            vault_id: t.1,
            key_version: t.2,
            envelope: EncryptedEnvelope {
                version: t.3,
                nonce: nonce_from_slice(&t.4)?,
                ciphertext: t.5,
            },
            created_at: t.6,
            rotated_at: t.7,
        });
    }
    Ok(out)
}

pub fn delete_record_key_row(conn: &Connection, record_id: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM record_key_envelopes WHERE record_id = ?1",
        params![record_id],
    )?;
    Ok(())
}

pub fn replace_merkle_nodes(conn: &Connection, nodes: &[crate::merkle::MerkleNodeRow]) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM merkle_nodes", [])?;
    for n in nodes {
        tx.execute(
            "INSERT INTO merkle_nodes (level, node_index, hash_hex) VALUES (?1, ?2, ?3)",
            params![n.level, n.node_index, n.hash_hex],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub fn set_crypto_meta(conn: &Connection, key: &str, value_json: &str) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO cryptographic_metadata (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
        params![key, value_json, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

pub fn get_crypto_meta(conn: &Connection, key: &str) -> Result<Option<String>> {
    let val = conn
        .query_row(
            "SELECT value_json FROM cryptographic_metadata WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(val)
}

pub fn delete_crypto_meta(conn: &Connection, key: &str) -> Result<()> {
    conn.execute("DELETE FROM cryptographic_metadata WHERE key = ?1", params![key])?;
    Ok(())
}

pub fn insert_backup_metadata(
    conn: &Connection,
    format_version: u32,
    record_count: usize,
    merkle_root_hex: &str,
) -> Result<()> {
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO backup_metadata (id, format_version, record_count, merkle_root_hex, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id,
            format_version,
            record_count as i64,
            merkle_root_hex,
            Utc::now().to_rfc3339()
        ],
    )?;
    Ok(())
}

pub fn get_latest_backup_metadata(conn: &Connection) -> Result<Option<crate::models::BackupMetaInfo>> {
    let row = conn
        .query_row(
            "SELECT format_version, record_count, merkle_root_hex, created_at
             FROM backup_metadata ORDER BY created_at DESC LIMIT 1",
            [],
            |r| {
                let root: String = r.get(2)?;
                Ok(crate::models::BackupMetaInfo {
                    format_version: r.get(0)?,
                    record_count: r.get::<_, i64>(1)?.max(0) as usize,
                    merkle_root_short: root.chars().take(16).collect(),
                    created_at: r.get(3)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

pub fn schema_version(conn: &Connection) -> Result<i64> {
    let v: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    Ok(v)
}

pub fn clear_all_vault_data(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM attachment_metadata;
         DELETE FROM favorites;
         DELETE FROM record_tags;
         DELETE FROM tags;
         DELETE FROM record_key_envelopes;
         DELETE FROM encrypted_records;
         DELETE FROM merkle_nodes;
         DELETE FROM custom_templates;
         DELETE FROM custom_providers;
         DELETE FROM projects;
         DELETE FROM categories;",
    )?;
    Ok(())
}

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::backup::{
    create_backup_file, decrypt_backup_file, parse_csv_import, parse_json_import,
    verify_backup_file, write_plaintext_export,
};
use crate::ccie;
use crate::clipboard::ClipboardManager;
use crate::crypto::{
    aad_for, b64_decode, b64_encode, decrypt, derive_key, encrypt, generate_recovery_key,
    generate_vault_key, normalize_recovery_key, sha256_hex, unwrap_vault_key, wrap_vault_key,
    KdfParams, VaultKey,
};
use crate::db::{self, StoredAttachmentRow, StoredRecordKeyRow, StoredRecordRow, StoredVaultMeta};
use crate::dpapi;
use crate::error::{CredoraError, Result};
use crate::merkle::{build_merkle_tree, MerkleLeafInput};
use crate::models::{
    AttachmentSummary, AuditEvent, BackupAttachmentEntry, BackupRecordEntry, BackupSnapshot,
    BackupVerifyResult, Category, CcieReport, CreateVaultResult, CustomField, CustomProvider,
    CustomTemplate, DashboardStats, ImportReport, PlaintextExportRecord, Project, RecordDetail,
    RecordKeyInfo, RecordPayload, RecordSummary, RecordType, SearchQuery, SecretField,
    SecretFieldDescriptor, SecurityOverview, ShamirSetMeta, ShamirShareBundle,
    ShareValidationResult, Tag, TemplateField, TypeCount, UpsertRecordInput, VaultSettings,
    VaultStatus,
};
use crate::shamir;

const MAX_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB per attachment
const MIN_PASSWORD_LEN: usize = 8;

#[derive(Serialize, Deserialize)]
struct AttachmentPayload {
    filename: String,
    mime_type: String,
    data_b64: String,
}

impl Zeroize for AttachmentPayload {
    fn zeroize(&mut self) {
        self.filename.zeroize();
        self.mime_type.zeroize();
        self.data_b64.zeroize();
    }
}

struct UnlockedState {
    vault_id: String,
    vek: VaultKey,
    // Decrypted records live exclusively in RAM while unlocked so search never touches disk.
    records: HashMap<String, RecordPayload>,
    last_activity: Instant,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        for payload in self.records.values_mut() {
            payload.zeroize();
        }
        self.records.clear();
    }
}

pub struct VaultEngine {
    db_path: PathBuf,
    conn: Connection,
    unlocked: Option<UnlockedState>,
    clipboard: ClipboardManager,
    kdf_override: Option<KdfParams>,
}

impl VaultEngine {
    pub fn open(db_path: PathBuf, clipboard: ClipboardManager) -> Result<Self> {
        let conn = db::open_database(&db_path)?;
        Ok(Self {
            db_path,
            conn,
            unlocked: None,
            clipboard,
            kdf_override: None,
        })
    }

    #[cfg(test)]
    pub fn open_in_memory_for_test(clipboard: ClipboardManager) -> Result<Self> {
        let conn = db::open_memory_database()?;
        Ok(Self {
            db_path: PathBuf::from(":memory:"),
            conn,
            unlocked: None,
            clipboard,
            kdf_override: Some(KdfParams::new_with(8_192, 1, 1)),
        })
    }

    fn new_kdf(&self) -> KdfParams {
        match &self.kdf_override {
            Some(base) => KdfParams::new_with(base.memory_kib, base.iterations, base.parallelism),
            None => KdfParams::new_default(),
        }
    }

    pub fn touch(&mut self) {
        if let Some(state) = self.unlocked.as_mut() {
            state.last_activity = Instant::now();
        }
    }

    pub fn check_auto_lock(&mut self) -> bool {
        let timeout_mins = db::load_vault_meta(&self.conn)
            .ok()
            .flatten()
            .map(|m| m.settings.auto_lock_minutes)
            .unwrap_or(15);
        if timeout_mins == 0 {
            return false;
        }
        let should_lock = self
            .unlocked
            .as_ref()
            .map(|s| s.last_activity.elapsed() >= Duration::from_secs(timeout_mins as u64 * 60))
            .unwrap_or(false);
        if should_lock {
            self.lock_internal("vault_auto_locked", "Vault locked automatically after inactivity.");
            return true;
        }
        false
    }

    pub fn status(&self) -> Result<VaultStatus> {
        let meta = db::load_vault_meta(&self.conn)?;
        let Some(meta) = meta else {
            return Ok(VaultStatus {
                initialized: false,
                unlocked: false,
                vault_id: None,
                vault_name: None,
                vault_path: self.db_path.to_string_lossy().to_string(),
                locked_out_seconds: 0,
                failed_attempts: 0,
                settings: VaultSettings::default(),
                kdf_summary: None,
                windows_hello_available: false,
                dpapi_available: dpapi::is_available(),
                dpapi_enabled: false,
                merkle_root_short: None,
                last_backup_at: None,
            });
        };

        let locked_out_seconds = remaining_lockout_seconds(&meta);
        let kdf_summary = format!(
            "Argon2id ({} MiB, t={}, p={}) + XChaCha20-Poly1305",
            meta.kdf.memory_kib / 1024,
            meta.kdf.iterations,
            meta.kdf.parallelism
        );
        let dpapi_enabled = db::get_crypto_meta(&self.conn, "dpapi_wrapped_vek")
            .ok()
            .flatten()
            .is_some();
        let merkle_root_short = db::get_crypto_meta(&self.conn, "merkle_root_hex")
            .ok()
            .flatten()
            .map(|s| s.trim_matches('"').chars().take(16).collect());
        let last_backup_at = db::get_latest_backup_metadata(&self.conn)
            .ok()
            .flatten()
            .map(|b| b.created_at);

        Ok(VaultStatus {
            initialized: true,
            unlocked: self.unlocked.is_some(),
            vault_id: Some(meta.vault_id),
            vault_name: Some(meta.vault_name),
            vault_path: self.db_path.to_string_lossy().to_string(),
            locked_out_seconds,
            failed_attempts: meta.failed_attempts,
            settings: meta.settings,
            kdf_summary: Some(kdf_summary),
            // Windows Hello requires OS-keystore-backed VEK enrollment (KeyCredentialManager).
            // Kept honestly false until hardware-backed enrollment is implemented.
            windows_hello_available: false,
            dpapi_available: dpapi::is_available(),
            dpapi_enabled,
            merkle_root_short,
            last_backup_at,
        })
    }

    pub fn create_vault(&mut self, vault_name: &str, master_password: &str) -> Result<CreateVaultResult> {
        if db::load_vault_meta(&self.conn)?.is_some() {
            return Err(CredoraError::VaultAlreadyInitialized);
        }
        validate_password(master_password)?;

        let clean_name = {
            let trimmed = vault_name.trim();
            if trimmed.is_empty() { "Credora BLACKBOX Vault" } else { trimmed }
        };

        let vault_id = Uuid::new_v4().to_string();
        let vek = generate_vault_key();

        let pw_secret = SecretString::from(master_password.to_string());
        let kdf = self.new_kdf();
        let kek = derive_key(pw_secret.expose_secret().as_bytes(), &kdf)?;
        let wrapped_vek = wrap_vault_key(&kek, &vek, "kek-wrap", &vault_id)?;

        let recovery_key = generate_recovery_key();
        let normalized_recovery = normalize_recovery_key(&recovery_key);
        let recovery_kdf = self.new_kdf();
        let recovery_kek = derive_key(normalized_recovery.as_bytes(), &recovery_kdf)?;
        let recovery_wrapped_vek =
            wrap_vault_key(&recovery_kek, &vek, "recovery-wrap", &vault_id)?;

        let now = Utc::now().to_rfc3339();
        let meta = StoredVaultMeta {
            vault_id: vault_id.clone(),
            vault_name: clean_name.to_string(),
            kdf,
            wrapped_vek,
            recovery_kdf,
            recovery_wrapped_vek,
            failed_attempts: 0,
            lockout_until: None,
            settings: VaultSettings::default(),
            created_at: now.clone(),
            updated_at: now,
        };
        db::save_vault_meta(&self.conn, &meta)?;
        seed_default_categories(&self.conn)?;
        let _ = Self::rebuild_merkle_tree(&self.conn, &vault_id, &vek)?;
        let _ = db::set_crypto_meta(
            &self.conn,
            "blackbox_spec",
            &serde_json::json!({
                "version": "1.0",
                "cipher": "XChaCha20-Poly1305",
                "kdf": "Argon2id",
                "integrity": "BLAKE3-Merkle-v1",
                "pqc_readiness": "envelope-v1-ready"
            })
            .to_string(),
        );
        let _ = db::insert_audit_event(&self.conn, "vault_created", "Credora BLACKBOX encrypted vault created.");

        self.unlocked = Some(UnlockedState {
            vault_id,
            vek,
            records: HashMap::new(),
            last_activity: Instant::now(),
        });

        Ok(CreateVaultResult {
            status: self.status()?,
            recovery_key: recovery_key.to_string(),
        })
    }

    pub fn unlock(&mut self, master_password: &str) -> Result<VaultStatus> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let remaining = remaining_lockout_seconds(&meta);
        if remaining > 0 {
            return Err(CredoraError::LockedOut(remaining));
        }

        let pw_bytes = Zeroizing::new(master_password.as_bytes().to_vec());
        let kek = derive_key(&pw_bytes, &meta.kdf)?;
        let vek = match unwrap_vault_key(&kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id) {
            Ok(key) => key,
            Err(_) => {
                let attempts = meta.failed_attempts.saturating_add(1);
                let lockout_secs = backoff_seconds(attempts);
                let lockout_until = if lockout_secs > 0 {
                    Some((Utc::now() + chrono::Duration::seconds(lockout_secs)).to_rfc3339())
                } else {
                    None
                };
                let _ = db::update_throttle(&self.conn, attempts, lockout_until.as_deref());
                let _ = db::insert_audit_event(
                    &self.conn,
                    "unlock_failed",
                    &format!("Failed unlock attempt #{attempts}."),
                );
                if lockout_secs > 0 {
                    return Err(CredoraError::LockedOut(lockout_secs));
                }
                return Err(CredoraError::InvalidCredentials);
            }
        };

        db::update_throttle(&self.conn, 0, None)?;
        let records = self.decrypt_all_records(&meta.vault_id, &vek)?;
        let _ = db::insert_audit_event(&self.conn, "vault_unlocked", "Vault unlocked.");

        self.unlocked = Some(UnlockedState {
            vault_id: meta.vault_id,
            vek,
            records,
            last_activity: Instant::now(),
        });

        self.status()
    }

    pub fn lock(&mut self) -> Result<VaultStatus> {
        self.lock_internal("vault_locked", "Vault locked.");
        self.status()
    }

    fn lock_internal(&mut self, event_type: &str, summary: &str) {
        if self.unlocked.take().is_some() {
            self.clipboard.clear_now();
            let _ = db::insert_audit_event(&self.conn, event_type, summary);
        }
    }

    pub fn shutdown(&mut self) {
        self.lock_internal("app_shutdown", "Vault locked during shutdown.");
    }

    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<()> {
        validate_password(new_password)?;
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let current_bytes = Zeroizing::new(current_password.as_bytes().to_vec());
        let current_kek = derive_key(&current_bytes, &meta.kdf)?;
        let vek = unwrap_vault_key(&current_kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id)
            .map_err(|_| CredoraError::InvalidCredentials)?;

        let new_bytes = Zeroizing::new(new_password.as_bytes().to_vec());
        let new_kdf = self.new_kdf();
        let new_kek = derive_key(&new_bytes, &new_kdf)?;
        let new_wrapped = wrap_vault_key(&new_kek, &vek, "kek-wrap", &meta.vault_id)?;
        db::update_password_wrap(&self.conn, &new_kdf, &new_wrapped)?;
        let _ = db::insert_audit_event(&self.conn, "password_changed", "Master password changed.");
        self.touch();
        Ok(())
    }

    pub fn recover_with_recovery_key(
        &mut self,
        recovery_key: &str,
        new_password: &str,
    ) -> Result<VaultStatus> {
        validate_password(new_password)?;
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let remaining = remaining_lockout_seconds(&meta);
        if remaining > 0 {
            return Err(CredoraError::LockedOut(remaining));
        }

        let normalized = normalize_recovery_key(recovery_key);
        let recovery_kek = derive_key(normalized.as_bytes(), &meta.recovery_kdf)?;
        let vek = unwrap_vault_key(
            &recovery_kek,
            &meta.recovery_wrapped_vek,
            "recovery-wrap",
            &meta.vault_id,
        )
        .map_err(|_| CredoraError::InvalidRecoveryKey)?;

        let new_bytes = Zeroizing::new(new_password.as_bytes().to_vec());
        let new_kdf = self.new_kdf();
        let new_kek = derive_key(&new_bytes, &new_kdf)?;
        let new_wrapped = wrap_vault_key(&new_kek, &vek, "kek-wrap", &meta.vault_id)?;
        db::update_password_wrap(&self.conn, &new_kdf, &new_wrapped)?;

        let records = self.decrypt_all_records(&meta.vault_id, &vek)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "vault_recovered",
            "Master password reset using offline recovery key.",
        );
        self.unlocked = Some(UnlockedState {
            vault_id: meta.vault_id,
            vek,
            records,
            last_activity: Instant::now(),
        });
        self.status()
    }

    pub fn regenerate_recovery_key(&mut self, current_password: &str) -> Result<String> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let pw_bytes = Zeroizing::new(current_password.as_bytes().to_vec());
        let kek = derive_key(&pw_bytes, &meta.kdf)?;
        let vek = unwrap_vault_key(&kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id)
            .map_err(|_| CredoraError::InvalidCredentials)?;

        let recovery_key = generate_recovery_key();
        let normalized = normalize_recovery_key(&recovery_key);
        let recovery_kdf = self.new_kdf();
        let recovery_kek = derive_key(normalized.as_bytes(), &recovery_kdf)?;
        let recovery_wrapped = wrap_vault_key(&recovery_kek, &vek, "recovery-wrap", &meta.vault_id)?;
        db::update_recovery_wrap(&self.conn, &recovery_kdf, &recovery_wrapped)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "recovery_key_rotated",
            "Offline recovery key regenerated.",
        );
        self.touch();
        Ok(recovery_key.to_string())
    }

    pub fn update_settings(&mut self, settings: VaultSettings) -> Result<VaultSettings> {
        self.require_unlocked()?;
        let clamped = VaultSettings {
            auto_lock_minutes: settings.auto_lock_minutes.min(240),
            clipboard_clear_seconds: settings.clipboard_clear_seconds.min(300),
            reveal_timeout_seconds: settings.reveal_timeout_seconds.clamp(5, 120),
            fetch_favicons: settings.fetch_favicons,
        };
        db::update_settings(&self.conn, &clamped)?;
        self.touch();
        Ok(clamped)
    }

    pub fn favicon_enabled(&self) -> bool {
        self.unlocked.is_some()
            && db::load_vault_meta(&self.conn)
                .ok()
                .flatten()
                .map(|m| m.settings.fetch_favicons)
                .unwrap_or(true)
    }

    pub fn lookup_cached_favicon(&self, domain: &str) -> Result<Option<String>> {
        let state = self.require_unlocked()?;
        let hash = sha256_hex(format!("{}:{domain}", state.vault_id).as_bytes());
        let Some(env) = db::get_favicon_cache(&self.conn, &hash)? else {
            return Ok(None);
        };
        let aad = aad_for("favicon", &state.vault_id, Some(&hash));
        let plain = decrypt(&state.vek, &env, &aad)?;
        Ok(Some(String::from_utf8_lossy(&plain).to_string()))
    }

    pub fn store_cached_favicon(&self, domain: &str, data_uri: &str) -> Result<()> {
        let state = self.require_unlocked()?;
        let hash = sha256_hex(format!("{}:{domain}", state.vault_id).as_bytes());
        let aad = aad_for("favicon", &state.vault_id, Some(&hash));
        let env = encrypt(&state.vek, data_uri.as_bytes(), &aad)?;
        db::put_favicon_cache(&self.conn, &hash, &env)?;
        Ok(())
    }

    fn require_unlocked(&self) -> Result<&UnlockedState> {
        self.unlocked.as_ref().ok_or(CredoraError::VaultLocked)
    }

    fn rebuild_merkle_tree(conn: &Connection, vault_id: &str, vek: &VaultKey) -> Result<String> {
        let rows = db::list_record_rows(conn)?;
        let key_rows = db::list_record_key_rows(conn)?;
        let key_map: HashMap<&str, &StoredRecordKeyRow> =
            key_rows.iter().map(|k| (k.record_id.as_str(), k)).collect();

        let leaves: Vec<MerkleLeafInput<'_>> = rows
            .iter()
            .map(|row| {
                let krow = key_map.get(row.id.as_str()).copied();
                MerkleLeafInput {
                    record_id: &row.id,
                    envelope_version: row.envelope.version,
                    record_nonce: &row.envelope.nonce,
                    record_ciphertext: &row.envelope.ciphertext,
                    rek_version: krow.map(|k| k.envelope.version),
                    rek_nonce: krow.map(|k| k.envelope.nonce.as_slice()),
                    rek_ciphertext: krow.map(|k| k.envelope.ciphertext.as_slice()),
                }
            })
            .collect();

        let tree = build_merkle_tree(leaves);
        db::replace_merkle_nodes(conn, &tree.nodes)?;
        ccie::store_authenticated_merkle_root(conn, vault_id, vek, &tree.root_hex)?;
        db::set_crypto_meta(conn, "merkle_root_hex", &serde_json::to_string(&tree.root_hex)?)?;
        Ok(tree.root_hex)
    }

    fn decrypt_all_records(
        &self,
        vault_id: &str,
        vek: &VaultKey,
    ) -> Result<HashMap<String, RecordPayload>> {
        let rows = db::list_record_rows(&self.conn)?;
        let key_rows = db::list_record_key_rows(&self.conn)?;
        let key_map: HashMap<&str, &StoredRecordKeyRow> =
            key_rows.iter().map(|k| (k.record_id.as_str(), k)).collect();

        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let aad = aad_for("record", vault_id, Some(&row.id));
            let plaintext = if let Some(krow) = key_map.get(row.id.as_str()) {
                // BLACKBOX v3 record: unwrap independent Record Encryption Key (REK) first.
                let rek = unwrap_vault_key(
                    vek,
                    &krow.envelope,
                    "rek-wrap",
                    &format!("{vault_id}:{}", row.id),
                )?;
                decrypt(&rek, &row.envelope, &aad)?
            } else {
                // Backward-compatible v1/v2 legacy record encrypted directly under VEK.
                decrypt(vek, &row.envelope, &aad)?
            };
            let payload: RecordPayload = serde_json::from_slice(&plaintext)?;
            map.insert(row.id, payload);
        }
        Ok(map)
    }

    fn encrypt_and_store_record(
        conn: &Connection,
        vault_id: &str,
        vek: &VaultKey,
        row_meta: &StoredRecordMetaInput,
        payload: &RecordPayload,
    ) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(payload)?);
        let aad = aad_for("record", vault_id, Some(&row_meta.id));

        // Reuse existing REK version increment on update, or generate fresh 256-bit REK for new record.
        let existing_key = db::get_record_key_row(conn, &row_meta.id)?;
        let (rek, key_version, key_created_at) = if let Some(prev) = existing_key {
            let unwrapped = unwrap_vault_key(
                vek,
                &prev.envelope,
                "rek-wrap",
                &format!("{vault_id}:{}", row_meta.id),
            )?;
            (unwrapped, prev.key_version, prev.created_at)
        } else {
            (generate_vault_key(), 1, row_meta.created_at.clone())
        };

        let envelope = encrypt(&rek, &json, &aad)?;
        let wrapped_rek = wrap_vault_key(
            vek,
            &rek,
            "rek-wrap",
            &format!("{vault_id}:{}", row_meta.id),
        )?;

        let row = StoredRecordRow {
            id: row_meta.id.clone(),
            vault_id: vault_id.to_string(),
            record_type: row_meta.record_type.as_str().to_string(),
            category_id: row_meta.category_id.clone(),
            project_id: row_meta.project_id.clone(),
            environment: row_meta.environment.clone(),
            expires_at: row_meta.expires_at.clone(),
            created_at: row_meta.created_at.clone(),
            updated_at: row_meta.updated_at.clone(),
            envelope,
        };
        db::upsert_record_row(conn, &row)?;
        db::upsert_record_key_row(
            conn,
            &StoredRecordKeyRow {
                record_id: row_meta.id.clone(),
                vault_id: vault_id.to_string(),
                key_version,
                envelope: wrapped_rek,
                created_at: key_created_at,
                rotated_at: row_meta.updated_at.clone(),
            },
        )?;
        db::set_record_tags(conn, &row_meta.id, &row_meta.tags)?;
        db::set_favorite(conn, &row_meta.id, row_meta.is_favorite)?;
        let _ = Self::rebuild_merkle_tree(conn, vault_id, vek)?;
        Ok(())
    }

    pub fn upsert_record(&mut self, input: UpsertRecordInput) -> Result<RecordDetail> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err(CredoraError::InvalidInput("Record name is required.".into()));
        }

        let (vault_id, vek, existing_payload) = {
            let state = self.require_unlocked()?;
            let prev = input.id.as_deref().and_then(|id| state.records.get(id).cloned());
            (state.vault_id.clone(), state.vek.clone(), prev)
        };

        let is_new = input.id.is_none();
        let record_id = input.id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let existing_row = if is_new {
            None
        } else {
            db::list_record_rows(&self.conn)?.into_iter().find(|r| r.id == record_id)
        };

        let now = Utc::now().to_rfc3339();
        let created_at = existing_row
            .as_ref()
            .map(|r| r.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let notes = if input.keep_existing_notes {
            existing_payload
                .as_ref()
                .map(|p| p.notes.clone())
                .unwrap_or_default()
        } else {
            input.notes.unwrap_or_default()
        };

        let mut secret_fields = Vec::with_capacity(input.secret_fields.len());
        for f in input.secret_fields {
            let label = f.label.trim().to_string();
            if label.is_empty() {
                continue;
            }
            let fid = f.id.unwrap_or_else(|| Uuid::new_v4().to_string());
            let value = if f.keep_existing {
                existing_payload
                    .as_ref()
                    .and_then(|p| p.secret_fields.iter().find(|ef| ef.id == fid))
                    .map(|ef| ef.value.clone())
                    .unwrap_or_default()
            } else {
                f.value.unwrap_or_default()
            };
            secret_fields.push(SecretField {
                id: fid,
                label,
                value,
                kind: if f.kind.trim().is_empty() {
                    "password".to_string()
                } else {
                    f.kind
                },
            });
        }

        let custom_fields: Vec<CustomField> = input
            .custom_fields
            .into_iter()
            .filter(|f| !f.label.trim().is_empty())
            .map(|mut f| {
                if f.id.trim().is_empty() {
                    f.id = Uuid::new_v4().to_string();
                }
                f.label = f.label.trim().to_string();
                f
            })
            .collect();

        let payload = RecordPayload {
            name,
            provider: input.provider.trim().to_string(),
            username: input.username.trim().to_string(),
            url: input.url.trim().to_string(),
            notes,
            secret_fields,
            custom_fields,
        };

        let expires_at = input
            .expires_at
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let row_meta = StoredRecordMetaInput {
            id: record_id.clone(),
            record_type: input.record_type,
            category_id: input.category_id.filter(|s| !s.trim().is_empty()),
            project_id: input.project_id.filter(|s| !s.trim().is_empty()),
            environment: input.environment.trim().to_string(),
            tags: input.tags,
            is_favorite: input.is_favorite,
            expires_at,
            created_at,
            updated_at: now,
        };

        Self::encrypt_and_store_record(&self.conn, &vault_id, &vek, &row_meta, &payload)?;

        if let Some(state) = self.unlocked.as_mut() {
            if let Some(mut old) = state.records.insert(record_id.clone(), payload) {
                old.zeroize();
            }
            state.last_activity = Instant::now();
        }

        let _ = db::insert_audit_event(
            &self.conn,
            if is_new { "record_created" } else { "record_updated" },
            if is_new {
                "Credential record created."
            } else {
                "Credential record updated."
            },
        );

        self.get_record_detail(&record_id)
    }

    pub fn delete_record(&mut self, record_id: &str) -> Result<()> {
        let (vault_id, vek) = {
            let state = self.require_unlocked()?;
            (state.vault_id.clone(), state.vek.clone())
        };
        // Cryptographic erasure: delete wrapped REK envelope first, then encrypted payload.
        db::delete_record_key_row(&self.conn, record_id)?;
        db::delete_record_row(&self.conn, record_id)?;
        if let Some(state) = self.unlocked.as_mut() {
            if let Some(mut old) = state.records.remove(record_id) {
                old.zeroize();
            }
            state.last_activity = Instant::now();
        }
        let _ = Self::rebuild_merkle_tree(&self.conn, &vault_id, &vek)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "record_deleted",
            "Credential record and wrapped REK cryptographically erased.",
        );
        Ok(())
    }

    pub fn rotate_record_key(&mut self, record_id: &str) -> Result<RecordKeyInfo> {
        let (vault_id, vek, payload) = {
            let state = self.require_unlocked()?;
            let payload = state
                .records
                .get(record_id)
                .cloned()
                .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
            (state.vault_id.clone(), state.vek.clone(), payload)
        };
        let mut row = db::list_record_rows(&self.conn)?
            .into_iter()
            .find(|r| r.id == record_id)
            .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
        let existing_key = db::get_record_key_row(&self.conn, record_id)?;
        let next_version = existing_key.as_ref().map(|k| k.key_version + 1).unwrap_or(1);
        let created_at = existing_key
            .as_ref()
            .map(|k| k.created_at.clone())
            .unwrap_or_else(|| row.created_at.clone());

        let new_rek = generate_vault_key();
        let json = Zeroizing::new(serde_json::to_vec(&payload)?);
        let aad = aad_for("record", &vault_id, Some(record_id));
        let now = Utc::now().to_rfc3339();
        row.envelope = encrypt(&new_rek, &json, &aad)?;
        row.updated_at = now.clone();
        let wrapped_rek = wrap_vault_key(&vek, &new_rek, "rek-wrap", &format!("{vault_id}:{record_id}"))?;

        db::upsert_record_row(&self.conn, &row)?;
        db::upsert_record_key_row(
            &self.conn,
            &StoredRecordKeyRow {
                record_id: record_id.to_string(),
                vault_id: vault_id.clone(),
                key_version: next_version,
                envelope: wrapped_rek,
                created_at,
                rotated_at: now.clone(),
            },
        )?;
        let _ = Self::rebuild_merkle_tree(&self.conn, &vault_id, &vek)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "rek_rotated",
            &format!("Independent record encryption key rotated (v{next_version})."),
        );
        self.touch();

        Ok(RecordKeyInfo {
            has_independent_rek: true,
            key_version: next_version,
            rotated_at: Some(now),
        })
    }

    pub fn get_record_key_info(&self, record_id: &str) -> Result<RecordKeyInfo> {
        self.require_unlocked()?;
        if let Some(row) = db::get_record_key_row(&self.conn, record_id)? {
            Ok(RecordKeyInfo {
                has_independent_rek: true,
                key_version: row.key_version,
                rotated_at: Some(row.rotated_at),
            })
        } else {
            Ok(RecordKeyInfo {
                has_independent_rek: false,
                key_version: 0,
                rotated_at: None,
            })
        }
    }

    pub fn upgrade_legacy_records(&mut self) -> Result<usize> {
        let rows = db::list_record_rows(&self.conn)?;
        let mut upgraded = 0usize;
        for row in rows {
            if db::get_record_key_row(&self.conn, &row.id)?.is_none() {
                self.rotate_record_key(&row.id)?;
                upgraded += 1;
            }
        }
        if upgraded > 0 {
            let _ = db::insert_audit_event(
                &self.conn,
                "legacy_rek_upgrade",
                &format!("Upgraded {upgraded} legacy record(s) to independent REKs."),
            );
        } else {
            let (vault_id, vek) = {
                let s = self.require_unlocked()?;
                (s.vault_id.clone(), s.vek.clone())
            };
            let _ = Self::rebuild_merkle_tree(&self.conn, &vault_id, &vek)?;
        }
        Ok(upgraded)
    }

    pub fn run_ccie_diagnostics(&mut self) -> Result<CcieReport> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let (vault_id, vek) = {
            let state = self.require_unlocked()?;
            (state.vault_id.clone(), state.vek.clone())
        };
        self.touch();
        ccie::run_diagnostics(&self.conn, &meta, &vault_id, &vek)
    }

    pub fn security_overview(&mut self) -> Result<SecurityOverview> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        self.require_unlocked()?;
        let rows = db::list_record_rows(&self.conn)?;
        let key_rows = db::list_record_key_rows(&self.conn)?;
        let rek_protected = key_rows.len().min(rows.len());
        let legacy = rows.len().saturating_sub(rek_protected);

        let merkle_root_hex = db::get_crypto_meta(&self.conn, "merkle_root_hex")?
            .map(|s| s.trim_matches('"').to_string());
        let dpapi_enabled = db::get_crypto_meta(&self.conn, "dpapi_wrapped_vek")?.is_some();
        let shamir_active_set = db::get_crypto_meta(&self.conn, "shamir_set_meta")?
            .and_then(|j| serde_json::from_str::<ShamirSetMeta>(&j).ok());
        let last_backup = db::get_latest_backup_metadata(&self.conn)?;
        self.touch();

        Ok(SecurityOverview {
            blackbox_version: "1.0".to_string(),
            cipher: "XChaCha20-Poly1305 (256-bit, 192-bit nonce)".to_string(),
            integrity_scheme: "BLAKE3 Merkle Tree (domain-separated v1)".to_string(),
            memory_kib: meta.kdf.memory_kib,
            iterations: meta.kdf.iterations,
            parallelism: meta.kdf.parallelism,
            merkle_root_hex,
            total_records: rows.len(),
            rek_protected_records: rek_protected,
            legacy_records: legacy,
            dpapi_available: dpapi::is_available(),
            dpapi_enabled,
            shamir_active_set,
            last_backup,
            pqc_status: "Versioned envelope v1 ready for future hybrid ML-KEM key encapsulation (not yet enabled).".to_string(),
        })
    }

    pub fn update_argon2_params(
        &mut self,
        current_password: &str,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<()> {
        if !(32_768..=262_144).contains(&memory_kib) {
            return Err(CredoraError::InvalidInput(
                "Argon2id memory must be between 32 MiB and 256 MiB.".into(),
            ));
        }
        if !(2..=6).contains(&iterations) {
            return Err(CredoraError::InvalidInput(
                "Argon2id iterations must be between 2 and 6.".into(),
            ));
        }
        if !(1..=8).contains(&parallelism) {
            return Err(CredoraError::InvalidInput(
                "Argon2id parallelism must be between 1 and 8.".into(),
            ));
        }

        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let pw_secret = SecretString::from(current_password.to_string());
        let current_kek = derive_key(pw_secret.expose_secret().as_bytes(), &meta.kdf)?;
        let vek = unwrap_vault_key(&current_kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id)
            .map_err(|_| CredoraError::InvalidCredentials)?;

        let new_kdf = KdfParams::new_with(memory_kib, iterations, parallelism);
        let new_kek = derive_key(pw_secret.expose_secret().as_bytes(), &new_kdf)?;
        let new_wrapped = wrap_vault_key(&new_kek, &vek, "kek-wrap", &meta.vault_id)?;
        db::update_password_wrap(&self.conn, &new_kdf, &new_wrapped)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "kdf_updated",
            &format!(
                "Argon2id parameters updated ({} MiB, t={iterations}, p={parallelism}).",
                memory_kib / 1024
            ),
        );
        self.touch();
        Ok(())
    }

    pub fn generate_recovery_shares(
        &mut self,
        current_password: &str,
        threshold: u8,
        total: u8,
    ) -> Result<ShamirShareBundle> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let pw_secret = SecretString::from(current_password.to_string());
        let kek = derive_key(pw_secret.expose_secret().as_bytes(), &meta.kdf)?;
        let vek = unwrap_vault_key(&kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id)
            .map_err(|_| CredoraError::InvalidCredentials)?;

        let set_id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let gen = shamir::split_secret(vek.as_bytes(), &set_id, threshold, total)?;
        let set_meta = ShamirSetMeta {
            set_id: gen.set_id.clone(),
            threshold: gen.threshold,
            total: gen.total,
            created_at: Utc::now().to_rfc3339(),
        };
        db::set_crypto_meta(&self.conn, "shamir_set_meta", &serde_json::to_string(&set_meta)?)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "shamir_shares_generated",
            &format!("Generated {threshold}-of-{total} offline recovery share set."),
        );
        self.touch();
        Ok(ShamirShareBundle {
            set_id: gen.set_id,
            threshold: gen.threshold,
            total: gen.total,
            shares: gen.shares,
        })
    }

    pub fn validate_recovery_share(&self, share: &str) -> ShareValidationResult {
        match shamir::parse_and_validate_share(share) {
            Ok(ps) => ShareValidationResult {
                valid: true,
                set_id: Some(ps.set_id),
                threshold: Some(ps.threshold),
                total: Some(ps.total),
                index: Some(ps.index),
                message: format!(
                    "Valid share #{} ({}-of-{} threshold, set {}).",
                    ps.index, ps.threshold, ps.total, "verified"
                ),
            },
            Err(e) => ShareValidationResult {
                valid: false,
                set_id: None,
                threshold: None,
                total: None,
                index: None,
                message: e.to_string(),
            },
        }
    }

    pub fn recover_with_shares(
        &mut self,
        shares: &[String],
        new_password: &str,
    ) -> Result<VaultStatus> {
        validate_password(new_password)?;
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let remaining = remaining_lockout_seconds(&meta);
        if remaining > 0 {
            return Err(CredoraError::LockedOut(remaining));
        }

        let (set_id, raw_vek) = shamir::recover_secret(shares)?;
        let active_set = db::get_crypto_meta(&self.conn, "shamir_set_meta")?
            .and_then(|j| serde_json::from_str::<ShamirSetMeta>(&j).ok());
        if let Some(active) = active_set {
            if active.set_id != set_id {
                return Err(CredoraError::InvalidInput(
                    "These recovery shares do not match the active share set for this vault.".into(),
                ));
            }
        }

        let vek = VaultKey::from_bytes(*raw_vek);
        // Verify reconstructed VEK actually decrypts the vault before modifying the password wrap.
        let records = self
            .decrypt_all_records(&meta.vault_id, &vek)
            .map_err(|_| CredoraError::InvalidRecoveryKey)?;
        if db::get_crypto_meta(&self.conn, "trusted_merkle_root")?.is_some() {
            let report = ccie::run_diagnostics(&self.conn, &meta, &meta.vault_id, &vek)?;
            if report.checks.iter().any(|c| c.id == "merkle_root" && c.status == "fail") {
                return Err(CredoraError::InvalidRecoveryKey);
            }
        }

        let pw_secret = SecretString::from(new_password.to_string());
        let new_kdf = self.new_kdf();
        let new_kek = derive_key(pw_secret.expose_secret().as_bytes(), &new_kdf)?;
        let new_wrapped = wrap_vault_key(&new_kek, &vek, "kek-wrap", &meta.vault_id)?;
        db::update_password_wrap(&self.conn, &new_kdf, &new_wrapped)?;

        let _ = db::insert_audit_event(
            &self.conn,
            "vault_recovered_shamir",
            "Master password reset using Shamir threshold recovery shares.",
        );
        self.unlocked = Some(UnlockedState {
            vault_id: meta.vault_id,
            vek,
            records,
            last_activity: Instant::now(),
        });
        self.status()
    }

    pub fn enable_dpapi_binding(&mut self, current_password: &str) -> Result<()> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let pw_secret = SecretString::from(current_password.to_string());
        let kek = derive_key(pw_secret.expose_secret().as_bytes(), &meta.kdf)?;
        let vek = unwrap_vault_key(&kek, &meta.wrapped_vek, "kek-wrap", &meta.vault_id)
            .map_err(|_| CredoraError::InvalidCredentials)?;

        let protected = dpapi::protect_bytes(vek.as_bytes(), "Credora BLACKBOX Vault Key")?;
        db::set_crypto_meta(
            &self.conn,
            "dpapi_wrapped_vek",
            &serde_json::to_string(&b64_encode(&protected))?,
        )?;
        let _ = db::insert_audit_event(
            &self.conn,
            "dpapi_enabled",
            "Optional Windows DPAPI user-profile binding enabled.",
        );
        self.touch();
        Ok(())
    }

    pub fn disable_dpapi_binding(&mut self) -> Result<()> {
        self.require_unlocked()?;
        db::delete_crypto_meta(&self.conn, "dpapi_wrapped_vek")?;
        let _ = db::insert_audit_event(
            &self.conn,
            "dpapi_disabled",
            "Optional Windows DPAPI binding removed.",
        );
        self.touch();
        Ok(())
    }

    pub fn toggle_favorite(&mut self, record_id: &str, is_favorite: bool) -> Result<()> {
        self.require_unlocked()?;
        db::set_favorite(&self.conn, record_id, is_favorite)?;
        self.touch();
        Ok(())
    }

    pub fn list_records(&mut self, query: SearchQuery) -> Result<Vec<RecordSummary>> {
        self.touch();
        let state = self.require_unlocked()?;
        let rows = db::list_record_rows(&self.conn)?;

        let needle = query
            .text
            .as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());

        let mut results = Vec::new();
        for row in rows {
            let Some(payload) = state.records.get(&row.id) else {
                continue;
            };
            let rt = RecordType::from_db(&row.record_type);
            let tags = db::get_record_tags(&self.conn, &row.id)?;
            let is_fav = db::is_favorite(&self.conn, &row.id)?;
            let attach_count = db::list_attachments_for_record(&self.conn, &row.id)?.len();

            if let Some(ref filter_rt) = query.record_type {
                if &rt != filter_rt {
                    continue;
                }
            }
            if let Some(ref cid) = query.category_id {
                if row.category_id.as_deref() != Some(cid.as_str()) {
                    continue;
                }
            }
            if let Some(ref pid) = query.project_id {
                if row.project_id.as_deref() != Some(pid.as_str()) {
                    continue;
                }
            }
            if let Some(ref prov) = query.provider {
                if !payload.provider.eq_ignore_ascii_case(prov) {
                    continue;
                }
            }
            if let Some(ref env) = query.environment {
                if !row.environment.eq_ignore_ascii_case(env) {
                    continue;
                }
            }
            if let Some(ref tag) = query.tag {
                if !tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                    continue;
                }
            }
            if query.favorites_only.unwrap_or(false) && !is_fav {
                continue;
            }
            if let Some(ref exp_filter) = query.expiry_filter {
                let status = expiry_status(row.expires_at.as_deref());
                match exp_filter.as_str() {
                    "expired" if status != ExpiryStatus::Expired => continue,
                    "soon" if status != ExpiryStatus::Soon => continue,
                    _ => {}
                }
            }
            if let Some(ref q) = needle {
                // Intentionally searches only descriptive metadata (never plaintext secret values!).
                let hit = payload.name.to_lowercase().contains(q)
                    || payload.provider.to_lowercase().contains(q)
                    || payload.username.to_lowercase().contains(q)
                    || payload.url.to_lowercase().contains(q)
                    || row.environment.to_lowercase().contains(q)
                    || tags.iter().any(|t| t.to_lowercase().contains(q))
                    || payload
                        .secret_fields
                        .iter()
                        .any(|f| f.label.to_lowercase().contains(q))
                    || payload
                        .custom_fields
                        .iter()
                        .any(|f| f.label.to_lowercase().contains(q) || f.value.to_lowercase().contains(q));
                if !hit {
                    continue;
                }
            }

            results.push(RecordSummary {
                id: row.id,
                record_type: rt,
                name: payload.name.clone(),
                provider: payload.provider.clone(),
                username: payload.username.clone(),
                url: payload.url.clone(),
                category_id: row.category_id,
                project_id: row.project_id,
                environment: row.environment,
                tags,
                is_favorite: is_fav,
                expires_at: row.expires_at,
                created_at: row.created_at,
                updated_at: row.updated_at,
                secret_count: payload.secret_fields.len(),
                attachment_count: attach_count,
                has_notes: !payload.notes.is_empty(),
            });
        }

        let sort_by = query.sort_by.as_deref().unwrap_or("updated");
        let asc = query.sort_dir.as_deref() == Some("asc");
        results.sort_by(|a, b| {
            let ord = match sort_by {
                "name" => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                "provider" => a.provider.to_lowercase().cmp(&b.provider.to_lowercase()),
                "created" => a.created_at.cmp(&b.created_at),
                "expiry" => match (&a.expires_at, &b.expires_at) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                },
                _ => a.updated_at.cmp(&b.updated_at),
            };
            if asc { ord } else { ord.reverse() }
        });

        if query.recent_only.unwrap_or(false) {
            results.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
            results.truncate(20);
        }

        Ok(results)
    }

    pub fn get_record_detail(&mut self, record_id: &str) -> Result<RecordDetail> {
        self.touch();
        let state = self.require_unlocked()?;
        let row = db::list_record_rows(&self.conn)?
            .into_iter()
            .find(|r| r.id == record_id)
            .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
        let payload = state
            .records
            .get(record_id)
            .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
        let tags = db::get_record_tags(&self.conn, record_id)?;
        let is_fav = db::is_favorite(&self.conn, record_id)?;
        let attachments = self.list_attachment_summaries(record_id)?;

        Ok(RecordDetail {
            id: row.id,
            record_type: RecordType::from_db(&row.record_type),
            name: payload.name.clone(),
            provider: payload.provider.clone(),
            username: payload.username.clone(),
            url: payload.url.clone(),
            category_id: row.category_id,
            project_id: row.project_id,
            environment: row.environment,
            tags,
            is_favorite: is_fav,
            expires_at: row.expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
            secret_fields: payload
                .secret_fields
                .iter()
                .map(|f| SecretFieldDescriptor {
                    id: f.id.clone(),
                    label: f.label.clone(),
                    kind: f.kind.clone(),
                    has_value: !f.value.is_empty(),
                })
                .collect(),
            custom_fields: payload.custom_fields.clone(),
            has_notes: !payload.notes.is_empty(),
            attachments,
        })
    }

    pub fn reveal_secret_field(&mut self, record_id: &str, field_id: &str) -> Result<String> {
        self.touch();
        let value = {
            let state = self.require_unlocked()?;
            let payload = state
                .records
                .get(record_id)
                .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
            let field = payload
                .secret_fields
                .iter()
                .find(|f| f.id == field_id)
                .ok_or_else(|| CredoraError::NotFound("Secret field".into()))?;
            field.value.clone()
        };
        let _ = db::insert_audit_event(&self.conn, "secret_revealed", "Secret field revealed.");
        Ok(value)
    }

    pub fn reveal_notes(&mut self, record_id: &str) -> Result<String> {
        self.touch();
        let notes = {
            let state = self.require_unlocked()?;
            let payload = state
                .records
                .get(record_id)
                .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
            payload.notes.clone()
        };
        let _ = db::insert_audit_event(&self.conn, "notes_revealed", "Record notes revealed.");
        Ok(notes)
    }

    pub fn copy_secret_field(&mut self, record_id: &str, field_id: &str) -> Result<()> {
        self.touch();
        let clear_secs = db::load_vault_meta(&self.conn)?
            .map(|m| m.settings.clipboard_clear_seconds)
            .unwrap_or(30);
        let value = {
            let state = self.require_unlocked()?;
            let payload = state
                .records
                .get(record_id)
                .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
            let field = payload
                .secret_fields
                .iter()
                .find(|f| f.id == field_id)
                .ok_or_else(|| CredoraError::NotFound("Secret field".into()))?;
            Zeroizing::new(field.value.clone())
        };
        self.clipboard.copy_secret(&value, clear_secs)?;
        let _ = db::insert_audit_event(&self.conn, "secret_copied", "Secret copied to clipboard.");
        Ok(())
    }

    pub fn copy_plain_field(&mut self, record_id: &str, field_kind: &str) -> Result<()> {
        self.touch();
        let value = {
            let state = self.require_unlocked()?;
            let payload = state
                .records
                .get(record_id)
                .ok_or_else(|| CredoraError::NotFound("Record".into()))?;
            match field_kind {
                "username" => Zeroizing::new(payload.username.clone()),
                "url" => Zeroizing::new(payload.url.clone()),
                "notes" => Zeroizing::new(payload.notes.clone()),
                _ => return Err(CredoraError::InvalidInput("Unknown field kind.".into())),
            }
        };
        let clear_secs = if field_kind == "notes" {
            db::load_vault_meta(&self.conn)?
                .map(|m| m.settings.clipboard_clear_seconds)
                .unwrap_or(30)
        } else {
            0
        };
        self.clipboard.copy_secret(&value, clear_secs)?;
        Ok(())
    }

    pub fn dashboard_stats(&mut self) -> Result<DashboardStats> {
        let all = self.list_records(SearchQuery::default())?;
        let categories = db::list_categories(&self.conn)?;
        let projects = db::list_projects(&self.conn)?;
        let tags = self.list_tags()?;

        let mut favorites_count = 0;
        let mut expiring_soon_count = 0;
        let mut expired_count = 0;
        let mut type_counts: BTreeMap<String, (RecordType, usize)> = BTreeMap::new();

        for rec in &all {
            if rec.is_favorite {
                favorites_count += 1;
            }
            match expiry_status(rec.expires_at.as_deref()) {
                ExpiryStatus::Soon => expiring_soon_count += 1,
                ExpiryStatus::Expired => expired_count += 1,
                ExpiryStatus::Ok => {}
            }
            let key = rec.record_type.as_str().to_string();
            type_counts
                .entry(key)
                .and_modify(|e| e.1 += 1)
                .or_insert((rec.record_type.clone(), 1));
        }

        let mut by_type: Vec<TypeCount> = type_counts
            .into_values()
            .map(|(record_type, count)| TypeCount { record_type, count })
            .collect();
        by_type.sort_by_key(|a| std::cmp::Reverse(a.count));

        let mut recent_records = all.clone();
        recent_records.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        recent_records.truncate(8);

        Ok(DashboardStats {
            total_records: all.len(),
            favorites_count,
            expiring_soon_count,
            expired_count,
            categories_count: categories.len(),
            projects_count: projects.len(),
            tags_count: tags.len(),
            by_type,
            recent_records,
        })
    }

    pub fn list_providers(&mut self) -> Result<Vec<String>> {
        self.touch();
        let state = self.require_unlocked()?;
        let mut set: BTreeMap<String, String> = BTreeMap::new();
        for p in db::list_custom_providers(&self.conn)? {
            if !p.name.trim().is_empty() {
                set.entry(p.name.to_lowercase()).or_insert(p.name);
            }
        }
        for payload in state.records.values() {
            let trimmed = payload.provider.trim();
            if !trimmed.is_empty() {
                set.entry(trimmed.to_lowercase())
                    .or_insert_with(|| trimmed.to_string());
            }
        }
        Ok(set.into_values().collect())
    }

    // Categories
    pub fn list_categories(&mut self) -> Result<Vec<Category>> {
        self.require_unlocked()?;
        db::list_categories(&self.conn)
    }

    pub fn upsert_category(&mut self, id: Option<String>, name: &str, color: &str, icon: &str) -> Result<Category> {
        self.require_unlocked()?;
        let clean = name.trim();
        if clean.is_empty() {
            return Err(CredoraError::InvalidInput("Category name is required.".into()));
        }
        let cat = Category {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: clean.to_string(),
            color: if color.trim().is_empty() { "#6366f1".into() } else { color.to_string() },
            icon: if icon.trim().is_empty() { "folder".into() } else { icon.to_string() },
            created_at: Utc::now().to_rfc3339(),
        };
        db::upsert_category(&self.conn, &cat)?;
        self.touch();
        Ok(cat)
    }

    pub fn delete_category(&mut self, id: &str) -> Result<()> {
        self.require_unlocked()?;
        db::delete_category(&self.conn, id)?;
        self.touch();
        Ok(())
    }

    // Projects
    pub fn list_projects(&mut self) -> Result<Vec<Project>> {
        self.require_unlocked()?;
        db::list_projects(&self.conn)
    }

    pub fn upsert_project(&mut self, id: Option<String>, name: &str, description: &str, color: &str) -> Result<Project> {
        self.require_unlocked()?;
        let clean = name.trim();
        if clean.is_empty() {
            return Err(CredoraError::InvalidInput("Project name is required.".into()));
        }
        let proj = Project {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: clean.to_string(),
            description: description.trim().to_string(),
            color: if color.trim().is_empty() { "#0ea5e9".into() } else { color.to_string() },
            created_at: Utc::now().to_rfc3339(),
        };
        db::upsert_project(&self.conn, &proj)?;
        self.touch();
        Ok(proj)
    }

    pub fn delete_project(&mut self, id: &str) -> Result<()> {
        self.require_unlocked()?;
        db::delete_project(&self.conn, id)?;
        self.touch();
        Ok(())
    }

    // Tags
    pub fn list_tags(&mut self) -> Result<Vec<Tag>> {
        self.require_unlocked()?;
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.name, COUNT(rt.record_id) AS cnt
             FROM tags t
             LEFT JOIN record_tags rt ON rt.tag_id = t.id
             GROUP BY t.id
             ORDER BY LOWER(t.name) ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Tag {
                id: r.get(0)?,
                name: r.get(1)?,
                count: r.get::<_, i64>(2)?.max(0) as usize,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // Custom providers
    pub fn list_custom_providers(&mut self) -> Result<Vec<CustomProvider>> {
        self.require_unlocked()?;
        db::list_custom_providers(&self.conn)
    }

    pub fn upsert_custom_provider(&mut self, id: Option<String>, name: &str, url: &str) -> Result<CustomProvider> {
        self.require_unlocked()?;
        let clean = name.trim();
        if clean.is_empty() {
            return Err(CredoraError::InvalidInput("Provider name is required.".into()));
        }
        let prov = CustomProvider {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: clean.to_string(),
            url: url.trim().to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        db::upsert_custom_provider(&self.conn, &prov)?;
        self.touch();
        Ok(prov)
    }

    pub fn delete_custom_provider(&mut self, id: &str) -> Result<()> {
        self.require_unlocked()?;
        db::delete_custom_provider(&self.conn, id)?;
        self.touch();
        Ok(())
    }

    // Custom templates
    pub fn list_custom_templates(&mut self) -> Result<Vec<CustomTemplate>> {
        self.require_unlocked()?;
        db::list_custom_templates(&self.conn)
    }

    pub fn upsert_custom_template(
        &mut self,
        id: Option<String>,
        name: &str,
        record_type: RecordType,
        fields: Vec<TemplateField>,
    ) -> Result<CustomTemplate> {
        self.require_unlocked()?;
        let clean = name.trim();
        if clean.is_empty() {
            return Err(CredoraError::InvalidInput("Template name is required.".into()));
        }
        let tmpl = CustomTemplate {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: clean.to_string(),
            record_type,
            fields: fields
                .into_iter()
                .filter(|f| !f.label.trim().is_empty())
                .collect(),
            created_at: Utc::now().to_rfc3339(),
        };
        db::upsert_custom_template(&self.conn, &tmpl)?;
        self.touch();
        Ok(tmpl)
    }

    pub fn delete_custom_template(&mut self, id: &str) -> Result<()> {
        self.require_unlocked()?;
        db::delete_custom_template(&self.conn, id)?;
        self.touch();
        Ok(())
    }

    // Encrypted attachments
    pub fn add_attachment(&mut self, record_id: &str, file_path: &Path) -> Result<AttachmentSummary> {
        let (vault_id, vek) = {
            let state = self.require_unlocked()?;
            if !state.records.contains_key(record_id) {
                return Err(CredoraError::NotFound("Record".into()));
            }
            (state.vault_id.clone(), state.vek.clone())
        };

        let meta = std::fs::metadata(file_path)?;
        if meta.len() > MAX_ATTACHMENT_BYTES {
            return Err(CredoraError::InvalidInput(
                "Attachment exceeds the 25 MiB limit.".into(),
            ));
        }
        let bytes = Zeroizing::new(std::fs::read(file_path)?);
        let filename = file_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "attachment.bin".into());
        let mime_type = guess_mime(&filename);
        let size_bytes = bytes.len() as u64;

        let att_id = Uuid::new_v4().to_string();
        let mut payload = AttachmentPayload {
            filename: filename.clone(),
            mime_type: mime_type.clone(),
            data_b64: b64_encode(&bytes),
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&payload)?);
        payload.zeroize();

        let aad = aad_for("attachment", &vault_id, Some(&att_id));
        let envelope = encrypt(&vek, &encoded, &aad)?;
        let created_at = Utc::now().to_rfc3339();
        db::insert_attachment_row(
            &self.conn,
            &StoredAttachmentRow {
                id: att_id.clone(),
                record_id: record_id.to_string(),
                size_bytes,
                created_at: created_at.clone(),
                envelope,
            },
        )?;
        let _ = db::insert_audit_event(&self.conn, "attachment_added", "Encrypted attachment added.");
        self.touch();

        Ok(AttachmentSummary {
            id: att_id,
            record_id: record_id.to_string(),
            filename,
            mime_type,
            size_bytes,
            created_at,
        })
    }

    fn list_attachment_summaries(&self, record_id: &str) -> Result<Vec<AttachmentSummary>> {
        let state = self.require_unlocked()?;
        let rows = db::list_attachments_for_record(&self.conn, record_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let aad = aad_for("attachment", &state.vault_id, Some(&row.id));
            let plaintext = decrypt(&state.vek, &row.envelope, &aad)?;
            let mut ap: AttachmentPayload = serde_json::from_slice(&plaintext)?;
            let summary = AttachmentSummary {
                id: row.id,
                record_id: row.record_id,
                filename: ap.filename.clone(),
                mime_type: ap.mime_type.clone(),
                size_bytes: row.size_bytes,
                created_at: row.created_at,
            };
            ap.zeroize();
            out.push(summary);
        }
        Ok(out)
    }

    pub fn export_attachment(&mut self, attachment_id: &str, dest_path: &Path) -> Result<()> {
        let (vault_id, vek) = {
            let state = self.require_unlocked()?;
            (state.vault_id.clone(), state.vek.clone())
        };
        let row = db::get_attachment_row(&self.conn, attachment_id)?;
        let aad = aad_for("attachment", &vault_id, Some(&row.id));
        let plaintext = decrypt(&vek, &row.envelope, &aad)?;
        let mut ap: AttachmentPayload = serde_json::from_slice(&plaintext)?;
        let bytes = Zeroizing::new(b64_decode(&ap.data_b64)?);
        ap.zeroize();
        std::fs::write(dest_path, bytes.as_slice())?;
        let _ = db::insert_audit_event(
            &self.conn,
            "attachment_exported",
            "Decrypted attachment saved to disk.",
        );
        self.touch();
        Ok(())
    }

    pub fn delete_attachment(&mut self, attachment_id: &str) -> Result<()> {
        self.require_unlocked()?;
        db::delete_attachment_row(&self.conn, attachment_id)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "attachment_deleted",
            "Encrypted attachment deleted.",
        );
        self.touch();
        Ok(())
    }

    pub fn list_audit_events(&mut self, limit: u32) -> Result<Vec<AuditEvent>> {
        self.require_unlocked()?;
        db::list_audit_events(&self.conn, limit.clamp(1, 500))
    }

    // Backup & Restore
    pub fn build_backup_snapshot(&self) -> Result<BackupSnapshot> {
        let meta = db::load_vault_meta(&self.conn)?.ok_or(CredoraError::VaultNotInitialized)?;
        let state = self.require_unlocked()?;
        let rows = db::list_record_rows(&self.conn)?;

        let mut records = Vec::with_capacity(rows.len());
        let mut attachments = Vec::new();
        for row in rows {
            let Some(payload) = state.records.get(&row.id) else {
                continue;
            };
            let tags = db::get_record_tags(&self.conn, &row.id)?;
            let is_favorite = db::is_favorite(&self.conn, &row.id)?;
            for arow in db::list_attachments_for_record(&self.conn, &row.id)? {
                let aad = aad_for("attachment", &state.vault_id, Some(&arow.id));
                let plaintext = decrypt(&state.vek, &arow.envelope, &aad)?;
                let mut ap: AttachmentPayload = serde_json::from_slice(&plaintext)?;
                attachments.push(BackupAttachmentEntry {
                    id: arow.id,
                    record_id: arow.record_id,
                    filename: ap.filename.clone(),
                    mime_type: ap.mime_type.clone(),
                    data_b64: ap.data_b64.clone(),
                    created_at: arow.created_at,
                });
                ap.zeroize();
            }
            records.push(BackupRecordEntry {
                id: row.id,
                record_type: RecordType::from_db(&row.record_type),
                category_id: row.category_id,
                project_id: row.project_id,
                environment: row.environment,
                tags,
                is_favorite,
                expires_at: row.expires_at,
                created_at: row.created_at,
                updated_at: row.updated_at,
                payload: payload.clone(),
            });
        }

        Ok(BackupSnapshot {
            vault_name: meta.vault_name,
            exported_at: Utc::now().to_rfc3339(),
            categories: db::list_categories(&self.conn)?,
            projects: db::list_projects(&self.conn)?,
            custom_providers: db::list_custom_providers(&self.conn)?,
            custom_templates: db::list_custom_templates(&self.conn)?,
            records,
            attachments,
        })
    }

    pub fn create_encrypted_backup(&mut self, dest_path: &Path, backup_password: &str) -> Result<()> {
        let vault_id = self.require_unlocked()?.vault_id.clone();
        let snapshot = self.build_backup_snapshot()?;
        let rec_count = snapshot.records.len();
        create_backup_file(dest_path, &vault_id, &snapshot, backup_password)?;
        let root_hex = db::get_crypto_meta(&self.conn, "merkle_root_hex")?
            .map(|s| s.trim_matches('"').to_string())
            .unwrap_or_default();
        let _ = db::insert_backup_metadata(
            &self.conn,
            crate::backup::BACKUP_FORMAT_VERSION,
            rec_count,
            &root_hex,
        );
        let _ = db::insert_audit_event(
            &self.conn,
            "backup_created",
            &format!("Encrypted .credora backup created ({rec_count} records)."),
        );
        self.touch();
        Ok(())
    }

    pub fn verify_backup(
        &self,
        backup_path: &Path,
        backup_password: Option<&str>,
    ) -> Result<BackupVerifyResult> {
        verify_backup_file(backup_path, backup_password)
    }

    pub fn restore_backup(
        &mut self,
        backup_path: &Path,
        backup_password: &str,
        new_master_password: Option<&str>,
    ) -> Result<(ImportReport, Option<String>)> {
        let (_, snapshot) = decrypt_backup_file(backup_path, backup_password)?;

        // If no vault exists yet, initialize one with the provided master password.
        let mut recovery_key_out = None;
        if self.unlocked.is_none() {
            if db::load_vault_meta(&self.conn)?.is_some() {
                return Err(CredoraError::VaultLocked);
            }
            let mp = new_master_password
                .ok_or_else(|| CredoraError::InvalidInput("Set a master password for the restored vault.".into()))?;
            let created = self.create_vault(&snapshot.vault_name, mp)?;
            recovery_key_out = Some(created.recovery_key);
        }

        let (vault_id, vek) = {
            let state = self.require_unlocked()?;
            (state.vault_id.clone(), state.vek.clone())
        };

        db::clear_all_vault_data(&self.conn)?;
        for c in &snapshot.categories {
            db::upsert_category(&self.conn, c)?;
        }
        for p in &snapshot.projects {
            db::upsert_project(&self.conn, p)?;
        }
        for prov in &snapshot.custom_providers {
            db::upsert_custom_provider(&self.conn, prov)?;
        }
        for tmpl in &snapshot.custom_templates {
            db::upsert_custom_template(&self.conn, tmpl)?;
        }

        let mut new_map = HashMap::with_capacity(snapshot.records.len());
        let mut imported = 0usize;
        for rec in snapshot.records {
            let meta = StoredRecordMetaInput {
                id: rec.id.clone(),
                record_type: rec.record_type,
                category_id: rec.category_id,
                project_id: rec.project_id,
                environment: rec.environment,
                tags: rec.tags,
                is_favorite: rec.is_favorite,
                expires_at: rec.expires_at,
                created_at: rec.created_at,
                updated_at: rec.updated_at,
            };
            Self::encrypt_and_store_record(&self.conn, &vault_id, &vek, &meta, &rec.payload)?;
            new_map.insert(rec.id, rec.payload);
            imported += 1;
        }

        for att in snapshot.attachments {
            if !new_map.contains_key(&att.record_id) {
                continue;
            }
            let size_bytes = b64_decode(&att.data_b64).map(|b| b.len() as u64).unwrap_or(0);
            let mut ap = AttachmentPayload {
                filename: att.filename,
                mime_type: att.mime_type,
                data_b64: att.data_b64,
            };
            let encoded = Zeroizing::new(serde_json::to_vec(&ap)?);
            ap.zeroize();
            let aad = aad_for("attachment", &vault_id, Some(&att.id));
            let envelope = encrypt(&vek, &encoded, &aad)?;
            db::insert_attachment_row(
                &self.conn,
                &StoredAttachmentRow {
                    id: att.id,
                    record_id: att.record_id,
                    size_bytes,
                    created_at: att.created_at,
                    envelope,
                },
            )?;
        }

        if let Some(state) = self.unlocked.as_mut() {
            for p in state.records.values_mut() {
                p.zeroize();
            }
            state.records = new_map;
            state.last_activity = Instant::now();
        }

        let _ = Self::rebuild_merkle_tree(&self.conn, &vault_id, &vek)?;
        let _ = db::insert_audit_event(
            &self.conn,
            "backup_restored",
            &format!("Restored backup ({imported} records)."),
        );

        Ok((
            ImportReport {
                imported,
                skipped: 0,
                errors: Vec::new(),
            },
            recovery_key_out,
        ))
    }

    pub fn import_from_file(&mut self, file_path: &Path, format: &str) -> Result<ImportReport> {
        self.require_unlocked()?;
        let raw = Zeroizing::new(std::fs::read_to_string(file_path)?);
        let inputs = match format.to_lowercase().as_str() {
            "json" => parse_json_import(&raw)?,
            "csv" => parse_csv_import(&raw)?,
            other => {
                return Err(CredoraError::InvalidInput(format!(
                    "Unsupported import format: {other}"
                )));
            }
        };

        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut errors = Vec::new();
        for inp in inputs {
            match self.upsert_record(inp) {
                Ok(_) => imported += 1,
                Err(e) => {
                    skipped += 1;
                    if errors.len() < 10 {
                        errors.push(e.to_string());
                    }
                }
            }
        }
        let _ = db::insert_audit_event(
            &self.conn,
            "records_imported",
            &format!("Imported {imported} records from {format} ({skipped} skipped)."),
        );
        Ok(ImportReport {
            imported,
            skipped,
            errors,
        })
    }

    pub fn export_selected_plaintext(
        &mut self,
        dest_path: &Path,
        format: &str,
        record_ids: &[String],
        confirmed_plaintext: bool,
    ) -> Result<usize> {
        if !confirmed_plaintext {
            return Err(CredoraError::PlaintextExportNotConfirmed);
        }
        self.touch();
        let state = self.require_unlocked()?;
        let rows = db::list_record_rows(&self.conn)?;

        let mut exports = Vec::new();
        for row in rows {
            if !record_ids.is_empty() && !record_ids.iter().any(|id| id == &row.id) {
                continue;
            }
            let Some(payload) = state.records.get(&row.id) else {
                continue;
            };
            let tags = db::get_record_tags(&self.conn, &row.id)?;
            let is_favorite = db::is_favorite(&self.conn, &row.id)?;
            exports.push(PlaintextExportRecord {
                name: payload.name.clone(),
                record_type: row.record_type,
                provider: payload.provider.clone(),
                username: payload.username.clone(),
                url: payload.url.clone(),
                environment: row.environment,
                notes: payload.notes.clone(),
                tags,
                is_favorite,
                expires_at: row.expires_at,
                secret_fields: payload.secret_fields.clone(),
                custom_fields: payload.custom_fields.clone(),
            });
        }

        write_plaintext_export(dest_path, format, &exports)?;
        let count = exports.len();
        let _ = db::insert_audit_event(
            &self.conn,
            "plaintext_exported",
            &format!("User-confirmed plaintext {format} export ({count} records)."),
        );
        Ok(count)
    }
}

struct StoredRecordMetaInput {
    id: String,
    record_type: RecordType,
    category_id: Option<String>,
    project_id: Option<String>,
    environment: String,
    tags: Vec<String>,
    is_favorite: bool,
    expires_at: Option<String>,
    created_at: String,
    updated_at: String,
}

fn validate_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(CredoraError::InvalidInput(format!(
            "Master password must be at least {MIN_PASSWORD_LEN} characters."
        )));
    }
    Ok(())
}

fn backoff_seconds(attempts: u32) -> i64 {
    match attempts {
        0..=4 => 0,
        5 => 5,
        6 => 15,
        7 => 30,
        8 => 60,
        9 => 120,
        _ => 300,
    }
}

fn remaining_lockout_seconds(meta: &StoredVaultMeta) -> i64 {
    let Some(ref until_str) = meta.lockout_until else {
        return 0;
    };
    let Ok(until) = DateTime::parse_from_rfc3339(until_str) else {
        return 0;
    };
    let diff = (until.with_timezone(&Utc) - Utc::now()).num_seconds();
    diff.max(0)
}

#[derive(PartialEq, Eq)]
enum ExpiryStatus {
    Ok,
    Soon,
    Expired,
}

fn expiry_status(expires_at: Option<&str>) -> ExpiryStatus {
    let Some(raw) = expires_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return ExpiryStatus::Ok;
    };
    let date = NaiveDate::parse_from_str(&raw[..raw.len().min(10)], "%Y-%m-%d").ok();
    let Some(date) = date else {
        return ExpiryStatus::Ok;
    };
    let today = Utc::now().date_naive();
    let days = (date - today).num_days();
    if days < 0 {
        ExpiryStatus::Expired
    } else if days <= 30 {
        ExpiryStatus::Soon
    } else {
        ExpiryStatus::Ok
    }
}

fn seed_default_categories(conn: &Connection) -> Result<()> {
    let defaults = [
        ("Databases", "#0ea5e9", "database"),
        ("Cloud & Infra", "#8b5cf6", "cloud"),
        ("API Keys", "#f59e0b", "key"),
        ("SSH & Git", "#10b981", "terminal"),
        ("Certificates", "#ec4899", "shield"),
        ("Service Accounts", "#6366f1", "server"),
        ("Secure Notes", "#64748b", "file-text"),
    ];
    for (name, color, icon) in defaults {
        let cat = Category {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            color: color.to_string(),
            icon: icon.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        db::upsert_category(conn, &cat)?;
    }
    Ok(())
}

fn guess_mime(filename: &str) -> String {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "pem" | "crt" | "cer" | "key" | "pub" => "application/x-pem-file",
        "json" => "application/json",
        "txt" | "env" | "log" | "md" => "text/plain",
        "p12" | "pfx" => "application/x-pkcs12",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::UpsertSecretFieldInput;

    #[test]
    fn full_vault_lifecycle_and_no_plaintext_leakage() {
        let cb = ClipboardManager::new();
        let mut engine = VaultEngine::open_in_memory_for_test(cb).unwrap();
        assert!(!engine.status().unwrap().initialized);

        let created = engine.create_vault("Work Vault", "MasterPass!123").unwrap();
        assert!(created.status.initialized && created.status.unlocked);
        let recovery_key = created.recovery_key;

        let saved = engine
            .upsert_record(UpsertRecordInput {
                id: None,
                record_type: RecordType::Database,
                name: "Primary Postgres".into(),
                provider: "PostgreSQL".into(),
                username: "app_user".into(),
                url: "https://db.internal".into(),
                notes: Some("rotation ticket #42".into()),
                keep_existing_notes: false,
                category_id: None,
                project_id: None,
                environment: "production".into(),
                tags: vec!["db".into(), "prod".into()],
                is_favorite: true,
                expires_at: None,
                secret_fields: vec![UpsertSecretFieldInput {
                    id: None,
                    label: "Connection String".into(),
                    value: Some("postgres://app_user:UltraSecret99@db:5432/prod".into()),
                    kind: "connection_string".into(),
                    keep_existing: false,
                }],
                custom_fields: vec![],
            })
            .unwrap();

        // Confirm raw SQLite payload does NOT contain plaintext secret or name.
        let rows = db::list_record_rows(&engine.conn).unwrap();
        let raw_bytes = &rows[0].envelope.ciphertext;
        let raw_lossy = String::from_utf8_lossy(raw_bytes);
        assert!(!raw_lossy.contains("UltraSecret99"));
        assert!(!raw_lossy.contains("Primary Postgres"));
        assert!(!raw_lossy.contains("rotation ticket"));

        // Explicit reveal works; detail view withheld secret value.
        let fid = saved.secret_fields[0].id.clone();
        assert_eq!(
            engine.reveal_secret_field(&saved.id, &fid).unwrap(),
            "postgres://app_user:UltraSecret99@db:5432/prod"
        );
        assert_eq!(engine.reveal_notes(&saved.id).unwrap(), "rotation ticket #42");

        // Editing metadata with keep_existing preserves secret & notes intact.
        engine
            .upsert_record(UpsertRecordInput {
                id: Some(saved.id.clone()),
                record_type: RecordType::Database,
                name: "Primary Postgres Renamed".into(),
                provider: "PostgreSQL".into(),
                username: "app_user".into(),
                url: "https://db.internal".into(),
                notes: None,
                keep_existing_notes: true,
                category_id: None,
                project_id: None,
                environment: "production".into(),
                tags: vec!["db".into()],
                is_favorite: true,
                expires_at: None,
                secret_fields: vec![UpsertSecretFieldInput {
                    id: Some(fid.clone()),
                    label: "Connection String".into(),
                    value: None,
                    kind: "connection_string".into(),
                    keep_existing: true,
                }],
                custom_fields: vec![],
            })
            .unwrap();
        assert_eq!(
            engine.reveal_secret_field(&saved.id, &fid).unwrap(),
            "postgres://app_user:UltraSecret99@db:5432/prod"
        );
        assert_eq!(engine.reveal_notes(&saved.id).unwrap(), "rotation ticket #42");

        // Search matches metadata, NOT secret values.
        let meta_hit = engine
            .list_records(SearchQuery {
                text: Some("renamed".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(meta_hit.len(), 1);
        let secret_miss = engine
            .list_records(SearchQuery {
                text: Some("UltraSecret99".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(secret_miss.is_empty());

        // Lock blocks access until unlocked.
        engine.lock().unwrap();
        assert!(!engine.status().unwrap().unlocked);
        assert!(engine.reveal_secret_field(&saved.id, &fid).is_err());

        // Wrong password fails; right password succeeds.
        assert!(engine.unlock("WrongPassword!").is_err());
        engine.unlock("MasterPass!123").unwrap();
        assert!(engine.status().unwrap().unlocked);

        // Password change + unlock with new password.
        engine
            .change_master_password("MasterPass!123", "NewStrongPass!456")
            .unwrap();
        engine.lock().unwrap();
        assert!(engine.unlock("MasterPass!123").is_err());
        engine.unlock("NewStrongPass!456").unwrap();

        // Recovery key resets password and retains data.
        engine.lock().unwrap();
        engine
            .recover_with_recovery_key(&recovery_key, "RecoveredPass!789")
            .unwrap();
        assert_eq!(
            engine.reveal_secret_field(&saved.id, &fid).unwrap(),
            "postgres://app_user:UltraSecret99@db:5432/prod"
        );

        // Plaintext export requires explicit confirmation.
        let exp_path = std::env::temp_dir().join(format!("credora_exp_{}.json", Uuid::new_v4()));
        assert!(engine
            .export_selected_plaintext(&exp_path, "json", std::slice::from_ref(&saved.id), false)
            .is_err());
        let count = engine
            .export_selected_plaintext(&exp_path, "json", &[saved.id], true)
            .unwrap();
        assert_eq!(count, 1);
        let _ = std::fs::remove_file(&exp_path);
    }

    #[test]
    fn unlock_throttling_activates_after_five_failures() {
        let mut engine = VaultEngine::open_in_memory_for_test(ClipboardManager::new()).unwrap();
        engine.create_vault("Throttle Test", "GoodPass!123").unwrap();
        engine.lock().unwrap();

        for _ in 0..4 {
            assert!(matches!(
                engine.unlock("BadPass!"),
                Err(CredoraError::InvalidCredentials)
            ));
        }
        assert!(matches!(
            engine.unlock("BadPass!"),
            Err(CredoraError::LockedOut(_))
        ));
    }

    #[test]
    fn blackbox_rek_merkle_ccie_shamir_and_erasure() {
        let mut engine = VaultEngine::open_in_memory_for_test(ClipboardManager::new()).unwrap();
        engine.create_vault("BLACKBOX Test", "MasterPass!999").unwrap();

        let rec = engine
            .upsert_record(UpsertRecordInput {
                id: None,
                record_type: RecordType::ApiKey,
                name: "Neon Prod Key".into(),
                provider: "Neon".into(),
                username: "dev".into(),
                url: "https://console.neon.tech".into(),
                notes: Some("top secret note".into()),
                keep_existing_notes: false,
                category_id: None,
                project_id: None,
                environment: "production".into(),
                tags: vec!["neon".into()],
                is_favorite: false,
                expires_at: None,
                secret_fields: vec![UpsertSecretFieldInput {
                    id: None,
                    label: "API Key".into(),
                    value: Some("neon_secret_value_abc".into()),
                    kind: "key".into(),
                    keep_existing: false,
                }],
                custom_fields: vec![],
            })
            .unwrap();

        // Independent REK envelope exists with version 1.
        let info1 = engine.get_record_key_info(&rec.id).unwrap();
        assert!(info1.has_independent_rek && info1.key_version == 1);
        let row_before = db::get_record_key_row(&engine.conn, &rec.id).unwrap().unwrap();

        // Rotate REK independently -> new wrapped key, version 2, plaintext intact.
        let info2 = engine.rotate_record_key(&rec.id).unwrap();
        assert_eq!(info2.key_version, 2);
        let row_after = db::get_record_key_row(&engine.conn, &rec.id).unwrap().unwrap();
        assert_ne!(row_before.envelope.ciphertext, row_after.envelope.ciphertext);
        let fid = rec.secret_fields[0].id.clone();
        assert_eq!(
            engine.reveal_secret_field(&rec.id, &fid).unwrap(),
            "neon_secret_value_abc"
        );

        // CCIE passes on healthy vault (only warn may be backup freshness / low test KDF).
        let report_ok = engine.run_ccie_diagnostics().unwrap();
        assert!(!report_ok.checks.iter().any(|c| c.status == "fail"));
        let report_json = serde_json::to_string(&report_ok).unwrap();
        assert!(!report_json.contains("neon_secret_value_abc"));
        assert!(!report_json.contains("MasterPass!999"));

        // Shamir 3-of-5 recovery workflow.
        let bundle = engine.generate_recovery_shares("MasterPass!999", 3, 5).unwrap();
        assert_eq!(bundle.shares.len(), 5);
        assert!(engine.validate_recovery_share(&bundle.shares[0]).valid);

        engine.lock().unwrap();
        // Fewer than 3 shares rejected.
        assert!(engine.recover_with_shares(&bundle.shares[..2], "ShamirNewPass!1").is_err());
        // Valid 3-of-5 resets master password & unlocks.
        engine
            .recover_with_shares(
                &[
                    bundle.shares[0].clone(),
                    bundle.shares[2].clone(),
                    bundle.shares[4].clone(),
                ],
                "ShamirNewPass!1",
            )
            .unwrap();
        assert_eq!(
            engine.reveal_secret_field(&rec.id, &fid).unwrap(),
            "neon_secret_value_abc"
        );

        // Tamper encrypted payload in SQLite -> CCIE MUST fail both record_auth & merkle_root.
        let mut stored = db::list_record_rows(&engine.conn).unwrap().pop().unwrap();
        stored.envelope.ciphertext[0] ^= 0xFF;
        db::upsert_record_row(&engine.conn, &stored).unwrap();
        let report_tampered = engine.run_ccie_diagnostics().unwrap();
        assert_eq!(report_tampered.overall_status, "fail");
        assert!(report_tampered
            .checks
            .iter()
            .any(|c| c.id == "merkle_root" && c.status == "fail"));
        assert!(report_tampered
            .checks
            .iter()
            .any(|c| c.id == "record_auth" && c.status == "fail"));

        // Cryptographic erasure removes REK envelope and updates Merkle root cleanly.
        engine.delete_record(&rec.id).unwrap();
        assert!(db::get_record_key_row(&engine.conn, &rec.id).unwrap().is_none());
        let report_after_del = engine.run_ccie_diagnostics().unwrap();
        assert!(!report_after_del.checks.iter().any(|c| c.status == "fail"));

        // Ensure no secret leaked into audit log.
        let audits = engine.list_audit_events(100).unwrap();
        for ev in audits {
            assert!(!ev.summary.contains("neon_secret_value_abc"));
            assert!(!ev.summary.contains("MasterPass!999"));
            assert!(!ev.summary.contains("ShamirNewPass!1"));
        }
    }
}

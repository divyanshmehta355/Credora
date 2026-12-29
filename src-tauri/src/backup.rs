use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{
    aad_for, b64_decode, b64_encode, decrypt, derive_key, encrypt, nonce_from_slice, sha256_hex,
    EncryptedEnvelope, KdfParams,
};
use crate::error::{CredoraError, Result};
use crate::models::{
    BackupSnapshot, BackupVerifyResult, CustomField, PlaintextExportRecord, RecordType,
    SecretField, UpsertRecordInput, UpsertSecretFieldInput,
};

pub const BACKUP_MAGIC: &str = "CREDORA_BACKUP";
pub const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredoraBackupFile {
    pub magic: String,
    pub format_version: u32,
    pub created_at: String,
    pub vault_id: String,
    pub kdf: KdfParams,
    pub envelope_version: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub integrity_sha256: String,
}

fn compute_container_integrity(file: &CredoraBackupFile) -> String {
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        file.magic,
        file.format_version,
        file.created_at,
        file.vault_id,
        serde_json::to_string(&file.kdf).unwrap_or_default(),
        file.envelope_version,
        file.nonce_b64,
        file.ciphertext_b64,
    );
    sha256_hex(material.as_bytes())
}

pub fn create_backup_file(
    path: &Path,
    vault_id: &str,
    snapshot: &BackupSnapshot,
    backup_password: &str,
) -> Result<()> {
    create_backup_file_with_kdf(path, vault_id, snapshot, backup_password, KdfParams::new_default())
}

pub fn create_backup_file_with_kdf(
    path: &Path,
    vault_id: &str,
    snapshot: &BackupSnapshot,
    backup_password: &str,
    kdf: KdfParams,
) -> Result<()> {
    if backup_password.chars().count() < 8 {
        return Err(CredoraError::InvalidInput(
            "Backup password must be at least 8 characters.".to_string(),
        ));
    }

    let key = derive_key(backup_password.as_bytes(), &kdf)?;
    let plaintext = serde_json::to_vec(snapshot)?;
    let aad = aad_for("backup", vault_id, None);
    let envelope = encrypt(&key, &plaintext, &aad)?;

    let mut file = CredoraBackupFile {
        magic: BACKUP_MAGIC.to_string(),
        format_version: BACKUP_FORMAT_VERSION,
        created_at: Utc::now().to_rfc3339(),
        vault_id: vault_id.to_string(),
        kdf,
        envelope_version: envelope.version,
        nonce_b64: b64_encode(&envelope.nonce),
        ciphertext_b64: b64_encode(&envelope.ciphertext),
        integrity_sha256: String::new(),
    };
    file.integrity_sha256 = compute_container_integrity(&file);

    let json = serde_json::to_vec_pretty(&file)?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn load_backup_container(path: &Path) -> Result<CredoraBackupFile> {
    let raw = std::fs::read_to_string(path)?;
    let file: CredoraBackupFile = serde_json::from_str(&raw)
        .map_err(|_| CredoraError::InvalidBackup("Unrecognized file structure.".into()))?;

    if file.magic != BACKUP_MAGIC {
        return Err(CredoraError::InvalidBackup(
            "File is not a Credora backup.".into(),
        ));
    }
    if file.format_version != BACKUP_FORMAT_VERSION {
        return Err(CredoraError::InvalidBackup(format!(
            "Unsupported backup format version: {}",
            file.format_version
        )));
    }
    Ok(file)
}

pub fn decrypt_backup_file(path: &Path, backup_password: &str) -> Result<(CredoraBackupFile, BackupSnapshot)> {
    let file = load_backup_container(path)?;
    let expected = compute_container_integrity(&file);
    if file.integrity_sha256 != expected {
        return Err(CredoraError::InvalidBackup(
            "Integrity checksum mismatch — file may be corrupted or modified.".into(),
        ));
    }

    let nonce_vec = b64_decode(&file.nonce_b64)
        .map_err(|_| CredoraError::InvalidBackup("Invalid nonce encoding.".into()))?;
    let nonce = nonce_from_slice(&nonce_vec)
        .map_err(|_| CredoraError::InvalidBackup("Invalid nonce length.".into()))?;
    let ciphertext = b64_decode(&file.ciphertext_b64)
        .map_err(|_| CredoraError::InvalidBackup("Invalid ciphertext encoding.".into()))?;

    let key = derive_key(backup_password.as_bytes(), &file.kdf)?;
    let aad = aad_for("backup", &file.vault_id, None);
    let envelope = EncryptedEnvelope {
        version: file.envelope_version,
        nonce,
        ciphertext,
    };
    let plaintext = decrypt(&key, &envelope, &aad)
        .map_err(|_| CredoraError::InvalidBackup("Wrong backup password or failed authentication.".into()))?;
    let snapshot: BackupSnapshot = serde_json::from_slice(&plaintext)
        .map_err(|_| CredoraError::InvalidBackup("Decrypted payload is corrupted.".into()))?;
    Ok((file, snapshot))
}

pub fn verify_backup_file(path: &Path, backup_password: Option<&str>) -> Result<BackupVerifyResult> {
    let file = load_backup_container(path)?;
    let expected = compute_container_integrity(&file);
    let integrity_ok = file.integrity_sha256 == expected;
    let kdf_summary = format!(
        "Argon2id ({} MiB, t={}, p={})",
        file.kdf.memory_kib / 1024,
        file.kdf.iterations,
        file.kdf.parallelism
    );

    if !integrity_ok {
        return Ok(BackupVerifyResult {
            valid: false,
            format_version: file.format_version,
            created_at: file.created_at,
            vault_id: file.vault_id,
            kdf_summary,
            integrity_ok: false,
            decrypted: false,
            record_count: None,
            message: "Container checksum mismatch. The backup file appears corrupted or modified.".into(),
        });
    }

    if let Some(pw) = backup_password.filter(|s| !s.is_empty()) {
        match decrypt_backup_file(path, pw) {
            Ok((_, snapshot)) => {
                return Ok(BackupVerifyResult {
                    valid: true,
                    format_version: file.format_version,
                    created_at: file.created_at,
                    vault_id: file.vault_id,
                    kdf_summary,
                    integrity_ok: true,
                    decrypted: true,
                    record_count: Some(snapshot.records.len()),
                    message: format!(
                        "Backup verified and decrypted successfully ({} records).",
                        snapshot.records.len()
                    ),
                });
            }
            Err(e) => {
                return Ok(BackupVerifyResult {
                    valid: false,
                    format_version: file.format_version,
                    created_at: file.created_at,
                    vault_id: file.vault_id,
                    kdf_summary,
                    integrity_ok: true,
                    decrypted: false,
                    record_count: None,
                    message: e.to_string(),
                });
            }
        }
    }

    Ok(BackupVerifyResult {
        valid: true,
        format_version: file.format_version,
        created_at: file.created_at,
        vault_id: file.vault_id,
        kdf_summary,
        integrity_ok: true,
        decrypted: false,
        record_count: None,
        message: "Container format and checksum are valid. Provide the backup password to verify full decryption.".into(),
    })
}

pub fn write_plaintext_export(
    path: &Path,
    format: &str,
    records: &[PlaintextExportRecord],
) -> Result<()> {
    match format.to_lowercase().as_str() {
        "json" => {
            let content = serde_json::to_string_pretty(records)?;
            std::fs::write(path, content)?;
            Ok(())
        }
        "csv" => {
            let mut wtr = csv::Writer::from_path(path)
                .map_err(|e| CredoraError::Io(e.to_string()))?;
            wtr.write_record([
                "name",
                "record_type",
                "provider",
                "username",
                "url",
                "environment",
                "tags",
                "favorite",
                "expires_at",
                "secret_label",
                "secret_value",
                "notes",
            ])
            .map_err(|e| CredoraError::Io(e.to_string()))?;

            for rec in records {
                let first_secret = rec.secret_fields.first();
                let secret_label = first_secret.map(|f| f.label.as_str()).unwrap_or("");
                let secret_value = first_secret.map(|f| f.value.as_str()).unwrap_or("");
                wtr.write_record([
                    rec.name.as_str(),
                    rec.record_type.as_str(),
                    rec.provider.as_str(),
                    rec.username.as_str(),
                    rec.url.as_str(),
                    rec.environment.as_str(),
                    rec.tags.join(";").as_str(),
                    if rec.is_favorite { "true" } else { "false" },
                    rec.expires_at.as_deref().unwrap_or(""),
                    secret_label,
                    secret_value,
                    rec.notes.as_str(),
                ])
                .map_err(|e| CredoraError::Io(e.to_string()))?;
            }
            wtr.flush()?;
            Ok(())
        }
        other => Err(CredoraError::InvalidInput(format!(
            "Unsupported export format: {other}"
        ))),
    }
}

pub fn parse_json_import(raw: &str) -> Result<Vec<UpsertRecordInput>> {
    // Support both Credora's PlaintextExportRecord array and generic object arrays.
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let arr = match value {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(mut obj) => {
            if let Some(serde_json::Value::Array(a)) = obj.remove("records").or_else(|| obj.remove("items")) {
                a
            } else {
                vec![serde_json::Value::Object(obj)]
            }
        }
        _ => return Err(CredoraError::InvalidInput("JSON must be an array of objects.".into())),
    };

    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let get_str = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(v) = obj.get(*k).and_then(|x| x.as_str()) {
                    return v.to_string();
                }
            }
            String::new()
        };

        let name = get_str(&["name", "title", "label"]);
        if name.trim().is_empty() {
            continue;
        }
        let rt_str = get_str(&["record_type", "recordType", "type"]);
        let record_type = if rt_str.is_empty() {
            RecordType::Custom
        } else {
            RecordType::from_db(&rt_str.to_lowercase())
        };

        let mut secret_fields = Vec::new();
        if let Some(serde_json::Value::Array(fields)) = obj.get("secret_fields").or_else(|| obj.get("secretFields")) {
            for f in fields {
                if let Some(fo) = f.as_object() {
                    let label = fo.get("label").and_then(|v| v.as_str()).unwrap_or("Secret").to_string();
                    let val = fo.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let kind = fo.get("kind").and_then(|v| v.as_str()).unwrap_or("password").to_string();
                    secret_fields.push(UpsertSecretFieldInput {
                        id: Some(Uuid::new_v4().to_string()),
                        label,
                        value: Some(val),
                        kind,
                        keep_existing: false,
                    });
                }
            }
        } else {
            let pw = get_str(&["password", "secret", "token", "api_key", "value", "connection_string"]);
            if !pw.is_empty() {
                secret_fields.push(UpsertSecretFieldInput {
                    id: Some(Uuid::new_v4().to_string()),
                    label: "Secret".to_string(),
                    value: Some(pw),
                    kind: "password".to_string(),
                    keep_existing: false,
                });
            }
        }

        let mut custom_fields = Vec::new();
        if let Some(serde_json::Value::Array(fields)) = obj.get("custom_fields").or_else(|| obj.get("customFields")) {
            for f in fields {
                if let Some(fo) = f.as_object() {
                    custom_fields.push(CustomField {
                        id: Uuid::new_v4().to_string(),
                        label: fo.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        value: fo.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    });
                }
            }
        }

        let tags = match obj.get("tags") {
            Some(serde_json::Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            Some(serde_json::Value::String(s)) => s
                .split([';', ','])
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            _ => Vec::new(),
        };

        let expires_raw = get_str(&["expires_at", "expiresAt", "expiry"]);
        let expires_at = if expires_raw.trim().is_empty() {
            None
        } else {
            Some(expires_raw)
        };

        out.push(UpsertRecordInput {
            id: None,
            record_type,
            name,
            provider: get_str(&["provider", "service"]),
            username: get_str(&["username", "email", "login"]),
            url: get_str(&["url", "website", "uri"]),
            notes: Some(get_str(&["notes", "note"])),
            keep_existing_notes: false,
            category_id: None,
            project_id: None,
            environment: get_str(&["environment", "env"]),
            tags,
            is_favorite: obj
                .get("is_favorite")
                .or_else(|| obj.get("isFavorite"))
                .or_else(|| obj.get("favorite"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            expires_at,
            secret_fields,
            custom_fields,
        });
    }

    Ok(out)
}

pub fn parse_csv_import(raw: &str) -> Result<Vec<UpsertRecordInput>> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(raw.as_bytes());

    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| CredoraError::InvalidInput(format!("Invalid CSV headers: {e}")))?
        .iter()
        .map(|h| h.to_lowercase())
        .collect();

    let col_idx = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| names.iter().any(|n| h == n))
    };

    let i_name = col_idx(&["name", "title", "label"]);
    let i_type = col_idx(&["record_type", "type"]);
    let i_provider = col_idx(&["provider", "service"]);
    let i_user = col_idx(&["username", "email", "login"]);
    let i_url = col_idx(&["url", "website", "uri"]);
    let i_env = col_idx(&["environment", "env"]);
    let i_tags = col_idx(&["tags", "tag"]);
    let i_fav = col_idx(&["favorite", "is_favorite"]);
    let i_exp = col_idx(&["expires_at", "expiry"]);
    let i_slabel = col_idx(&["secret_label"]);
    let i_sval = col_idx(&["secret_value", "password", "secret", "token", "value"]);
    let i_notes = col_idx(&["notes", "note"]);

    let mut out = Vec::new();
    for rec_res in rdr.records() {
        let rec = rec_res.map_err(|e| CredoraError::InvalidInput(format!("CSV row error: {e}")))?;
        let get = |idx: Option<usize>| idx.and_then(|i| rec.get(i)).unwrap_or("").trim().to_string();

        let name = get(i_name);
        if name.is_empty() {
            continue;
        }
        let rt_str = get(i_type);
        let record_type = if rt_str.is_empty() {
            RecordType::Custom
        } else {
            RecordType::from_db(&rt_str.to_lowercase())
        };

        let secret_val = get(i_sval);
        let secret_fields = if secret_val.is_empty() {
            Vec::new()
        } else {
            let label = {
                let l = get(i_slabel);
                if l.is_empty() { "Secret".to_string() } else { l }
            };
            vec![UpsertSecretFieldInput {
                id: Some(Uuid::new_v4().to_string()),
                label,
                value: Some(secret_val),
                kind: "password".to_string(),
                keep_existing: false,
            }]
        };

        let tags: Vec<String> = get(i_tags)
            .split([';', ','])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let exp_raw = get(i_exp);
        let fav_raw = get(i_fav).to_lowercase();

        out.push(UpsertRecordInput {
            id: None,
            record_type,
            name,
            provider: get(i_provider),
            username: get(i_user),
            url: get(i_url),
            notes: Some(get(i_notes)),
            keep_existing_notes: false,
            category_id: None,
            project_id: None,
            environment: get(i_env),
            tags,
            is_favorite: matches!(fav_raw.as_str(), "true" | "1" | "yes"),
            expires_at: if exp_raw.is_empty() { None } else { Some(exp_raw) },
            secret_fields,
            custom_fields: Vec::new(),
        });
    }
    Ok(out)
}

#[allow(dead_code)]
fn _keep_secret_field_type(_: &SecretField) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BackupRecordEntry, RecordPayload};

    #[test]
    fn backup_roundtrip_verify_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("credora_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.credora");

        let snapshot = BackupSnapshot {
            vault_name: "Dev Vault".into(),
            exported_at: Utc::now().to_rfc3339(),
            categories: vec![],
            projects: vec![],
            custom_providers: vec![],
            custom_templates: vec![],
            records: vec![BackupRecordEntry {
                id: "r1".into(),
                record_type: RecordType::ApiKey,
                category_id: None,
                project_id: None,
                environment: "prod".into(),
                tags: vec!["stripe".into()],
                is_favorite: true,
                expires_at: None,
                created_at: Utc::now().to_rfc3339(),
                updated_at: Utc::now().to_rfc3339(),
                payload: RecordPayload {
                    name: "Stripe Prod".into(),
                    provider: "Stripe".into(),
                    username: "".into(),
                    url: "https://dashboard.stripe.com".into(),
                    notes: "rotate quarterly".into(),
                    secret_fields: vec![SecretField {
                        id: "f1".into(),
                        label: "Secret Key".into(),
                        value: "sk_live_example".into(),
                        kind: "key".into(),
                    }],
                    custom_fields: vec![],
                },
            }],
            attachments: vec![],
        };

        let kdf = KdfParams::new_with(8_192, 1, 1);
        create_backup_file_with_kdf(&path, "vault-1", &snapshot, "backup-pass-123", kdf).unwrap();

        // Plaintext secret must not appear anywhere on disk inside backup file.
        let disk_text = std::fs::read_to_string(&path).unwrap();
        assert!(!disk_text.contains("sk_live_example"));
        assert!(!disk_text.contains("Stripe Prod"));

        // Verify with correct password.
        let ok = verify_backup_file(&path, Some("backup-pass-123")).unwrap();
        assert!(ok.valid && ok.integrity_ok && ok.decrypted);
        assert_eq!(ok.record_count, Some(1));

        // Verify with wrong password.
        let bad = verify_backup_file(&path, Some("wrong-password")).unwrap();
        assert!(!bad.valid && bad.integrity_ok && !bad.decrypted);

        // Tamper ciphertext -> checksum fails.
        let mut container = load_backup_container(&path).unwrap();
        container.ciphertext_b64.push('A');
        std::fs::write(&path, serde_json::to_string(&container).unwrap()).unwrap();
        let tampered = verify_backup_file(&path, Some("backup-pass-123")).unwrap();
        assert!(!tampered.valid && !tampered.integrity_ok);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_and_csv_import_parsing() {
        let json = r#"[
            {"name":"GitHub PAT","type":"git","provider":"GitHub","username":"dev","token":"ghp_abc","tags":["ci","code"]}
        ]"#;
        let parsed = parse_json_import(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "GitHub PAT");
        assert_eq!(parsed[0].secret_fields[0].value.as_deref(), Some("ghp_abc"));

        let csv_data = "name,type,provider,username,password,tags,favorite\n\"Prod DB\",database,PostgreSQL,admin,\"p@ss,word\",\"db;prod\",true\n";
        let csv_parsed = parse_csv_import(csv_data).unwrap();
        assert_eq!(csv_parsed.len(), 1);
        assert_eq!(csv_parsed[0].secret_fields[0].value.as_deref(), Some("p@ss,word"));
        assert!(csv_parsed[0].is_favorite);
    }
}

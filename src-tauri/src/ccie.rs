use chrono::{DateTime, Utc};
use rusqlite::Connection;

use crate::crypto::{aad_for, decrypt, unwrap_vault_key, EncryptedEnvelope, VaultKey, ENVELOPE_VERSION};
use crate::db::{self, StoredVaultMeta};
use crate::error::Result;
use crate::merkle::{build_merkle_tree, MerkleLeafInput};
use crate::models::{CcieCheck, CcieReport};

const MIN_SECURE_MEMORY_KIB: u32 = 32 * 1024; // 32 MiB warning floor
const MIN_SECURE_ITERATIONS: u32 = 2;

#[derive(serde::Serialize, serde::Deserialize)]
struct TrustedRootEnvelope {
    version: u32,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

pub fn run_diagnostics(
    conn: &Connection,
    meta: &StoredVaultMeta,
    vault_id: &str,
    vek: &VaultKey,
) -> Result<CcieReport> {
    let mut checks = Vec::new();
    let mut has_fail = false;
    let mut has_warn = false;

    let mut push = |id: &str, name: &str, status: &str, detail: String| {
        if status == "fail" {
            has_fail = true;
        } else if status == "warn" {
            has_warn = true;
        }
        checks.push(CcieCheck {
            id: id.to_string(),
            name: name.to_string(),
            status: status.to_string(),
            detail,
        });
    };

    // 1. Schema version compatibility
    let sv = db::schema_version(conn)?;
    if sv == db::CURRENT_SCHEMA_VERSION {
        push(
            "schema_version",
            "Schema & Envelope Version",
            "pass",
            format!("SQLite schema v{sv}, cryptographic envelope v{ENVELOPE_VERSION}."),
        );
    } else {
        push(
            "schema_version",
            "Schema & Envelope Version",
            "warn",
            format!("Schema v{sv} (expected v{}).", db::CURRENT_SCHEMA_VERSION),
        );
    }

    // 2. Argon2id configuration strength
    let kdf_ok = meta.kdf.algorithm == "argon2id"
        && meta.kdf.memory_kib >= MIN_SECURE_MEMORY_KIB
        && meta.kdf.iterations >= MIN_SECURE_ITERATIONS
        && meta.kdf.parallelism >= 1;
    if kdf_ok {
        push(
            "kdf_strength",
            "Argon2id Configuration",
            "pass",
            format!(
                "Argon2id ({} MiB, t={}, p={}).",
                meta.kdf.memory_kib / 1024,
                meta.kdf.iterations,
                meta.kdf.parallelism
            ),
        );
    } else {
        push(
            "kdf_strength",
            "Argon2id Configuration",
            "warn",
            format!(
                "KDF parameters below recommended floor ({} MiB, t={}, p={}).",
                meta.kdf.memory_kib / 1024,
                meta.kdf.iterations,
                meta.kdf.parallelism
            ),
        );
    }

    // 3. VEK wrapping envelope consistency
    let wraps_ok = meta.wrapped_vek.version == ENVELOPE_VERSION
        && meta.wrapped_vek.ciphertext.len() >= 32 + 16
        && meta.recovery_wrapped_vek.version == ENVELOPE_VERSION
        && meta.recovery_wrapped_vek.ciphertext.len() >= 32 + 16;
    if wraps_ok {
        push(
            "vek_wraps",
            "VEK Key-Wrap Consistency",
            "pass",
            "Master-password and offline-recovery VEK envelopes are valid v1 XChaCha20-Poly1305 wraps.".into(),
        );
    } else {
        push(
            "vek_wraps",
            "VEK Key-Wrap Consistency",
            "fail",
            "One or more VEK wrapping envelopes failed structural validation.".into(),
        );
    }

    // 4. Per-record authentication & REK unwrapping check
    let rows = db::list_record_rows(conn)?;
    let key_rows = db::list_record_key_rows(conn)?;
    let key_map: std::collections::HashMap<&str, &db::StoredRecordKeyRow> =
        key_rows.iter().map(|k| (k.record_id.as_str(), k)).collect();

    let mut rek_protected = 0usize;
    let mut legacy_records = 0usize;
    let mut auth_failures = 0usize;

    let mut leaves = Vec::with_capacity(rows.len());
    for row in &rows {
        let rek_row = key_map.get(row.id.as_str()).copied();
        let rec_aad = aad_for("record", vault_id, Some(&row.id));

        if let Some(krow) = rek_row {
            rek_protected += 1;
            match unwrap_vault_key(vek, &krow.envelope, "rek-wrap", &format!("{vault_id}:{}", row.id)) {
                Ok(rek) => {
                    if decrypt(&rek, &row.envelope, &rec_aad).is_err() {
                        auth_failures += 1;
                    }
                }
                Err(_) => auth_failures += 1,
            }
        } else {
            legacy_records += 1;
            if decrypt(vek, &row.envelope, &rec_aad).is_err() {
                auth_failures += 1;
            }
        }

        leaves.push(MerkleLeafInput {
            record_id: &row.id,
            envelope_version: row.envelope.version,
            record_nonce: &row.envelope.nonce,
            record_ciphertext: &row.envelope.ciphertext,
            rek_version: rek_row.map(|k| k.envelope.version),
            rek_nonce: rek_row.map(|k| k.envelope.nonce.as_slice()),
            rek_ciphertext: rek_row.map(|k| k.envelope.ciphertext.as_slice()),
        });
    }

    if auth_failures == 0 {
        push(
            "record_auth",
            "Record AEAD Authentication",
            "pass",
            format!("All {} encrypted record(s) passed XChaCha20-Poly1305 verification.", rows.len()),
        );
    } else {
        push(
            "record_auth",
            "Record AEAD Authentication",
            "fail",
            format!("{auth_failures} record(s) failed key unwrap or AEAD authentication!"),
        );
    }

    // 5. Independent REK coverage
    if legacy_records == 0 {
        push(
            "rek_coverage",
            "Independent Record Keys (REK)",
            "pass",
            format!("{rek_protected}/{} record(s) protected by independent 256-bit REKs.", rows.len()),
        );
    } else {
        push(
            "rek_coverage",
            "Independent Record Keys (REK)",
            "warn",
            format!("{legacy_records} legacy record(s) use VEK directly; click Upgrade Legacy Records to assign independent REKs."),
        );
    }

    // 6. BLAKE3 Merkle tree root verification against VEK-authenticated root
    let computed = build_merkle_tree(leaves);
    let root_status = verify_stored_merkle_root(conn, vault_id, vek, &computed.root_hex);
    match root_status {
        RootCheck::Valid => push(
            "merkle_root",
            "BLAKE3 Merkle Root Integrity",
            "pass",
            format!("Root verified ({}…).", &computed.root_hex[..16]),
        ),
        RootCheck::Missing => push(
            "merkle_root",
            "BLAKE3 Merkle Root Integrity",
            "warn",
            "No authenticated Merkle root stored yet (legacy vault). Save or upgrade records to initialize.".into(),
        ),
        RootCheck::Mismatch => push(
            "merkle_root",
            "BLAKE3 Merkle Root Integrity",
            "fail",
            "Computed Merkle root does NOT match the authenticated root — possible tampering or corruption!".into(),
        ),
    }

    // 7. Backup freshness
    match db::get_latest_backup_metadata(conn)? {
        Some(bm) => {
            let days = DateTime::parse_from_rfc3339(&bm.created_at)
                .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_days())
                .unwrap_or(999);
            if days <= 30 {
                push(
                    "backup_freshness",
                    "Encrypted Backup Status",
                    "pass",
                    format!("Last backup {days} day(s) ago ({} records).", bm.record_count),
                );
            } else {
                push(
                    "backup_freshness",
                    "Encrypted Backup Status",
                    "warn",
                    format!("Last backup was {days} days ago. Consider creating a fresh .credora backup."),
                );
            }
        }
        None => push(
            "backup_freshness",
            "Encrypted Backup Status",
            "warn",
            "No encrypted .credora backup recorded yet.".into(),
        ),
    }

    // 8. Optional Windows DPAPI device binding (verifies unprotect matches VEK when enabled).
    if let Some(json) = db::get_crypto_meta(conn, "dpapi_wrapped_vek")? {
        let dpapi_ok = serde_json::from_str::<String>(&json)
            .ok()
            .and_then(|b64| crate::crypto::b64_decode(&b64).ok())
            .and_then(|raw| crate::dpapi::unprotect_bytes(&raw).ok())
            .map(|plain| plain.as_slice() == vek.as_bytes())
            .unwrap_or(false);
        if dpapi_ok {
            push(
                "dpapi_binding",
                "Optional Windows DPAPI Binding",
                "pass",
                "User-scoped DPAPI wrap verified against active VEK (does not auto-unlock).".into(),
            );
        } else {
            push(
                "dpapi_binding",
                "Optional Windows DPAPI Binding",
                "warn",
                "DPAPI wrap could not be verified on this Windows profile. Master password remains valid.".into(),
            );
        }
    } else {
        push(
            "dpapi_binding",
            "Optional Windows DPAPI Binding",
            "pass",
            "Disabled (optional; vault remains portable across Windows profiles/hardware).".into(),
        );
    }

    let overall_status = if has_fail {
        "fail"
    } else if has_warn {
        "warn"
    } else {
        "pass"
    };

    Ok(CcieReport {
        overall_status: overall_status.to_string(),
        checked_at: Utc::now().to_rfc3339(),
        schema_version: sv,
        envelope_version: ENVELOPE_VERSION,
        merkle_root_hex: Some(computed.root_hex),
        total_records: rows.len(),
        rek_protected_records: rek_protected,
        legacy_records,
        checks,
        limitations: vec![
            "CCIE checks cannot guarantee safety on a host compromised by malware or an administrator while unlocked.".into(),
            "A Merkle tree detects out-of-band tampering/corruption, not full-device rollback by an attacker controlling disk snapshots.".into(),
            "Cryptographic erasure removes accessible REKs from SQLite; SSD wear leveling, VSS snapshots, and OS backups may retain older blocks.".into(),
            "Credora BLACKBOX has not undergone an independent third-party cryptographic audit.".into(),
        ],
    })
}

enum RootCheck {
    Valid,
    Missing,
    Mismatch,
}

fn verify_stored_merkle_root(
    conn: &Connection,
    vault_id: &str,
    vek: &VaultKey,
    computed_root_hex: &str,
) -> RootCheck {
    let Ok(Some(json)) = db::get_crypto_meta(conn, "trusted_merkle_root") else {
        return RootCheck::Missing;
    };
    let Ok(parsed) = serde_json::from_str::<TrustedRootEnvelope>(&json) else {
        return RootCheck::Mismatch;
    };
    let Ok(nonce) = crate::crypto::nonce_from_slice(&parsed.nonce) else {
        return RootCheck::Mismatch;
    };
    let env = EncryptedEnvelope {
        version: parsed.version,
        nonce,
        ciphertext: parsed.ciphertext,
    };
    let aad = aad_for("merkle-root", vault_id, None);
    let Ok(plain) = decrypt(vek, &env, &aad) else {
        return RootCheck::Mismatch;
    };
    if String::from_utf8_lossy(&plain) == computed_root_hex {
        RootCheck::Valid
    } else {
        RootCheck::Mismatch
    }
}

pub fn store_authenticated_merkle_root(
    conn: &Connection,
    vault_id: &str,
    vek: &VaultKey,
    root_hex: &str,
) -> Result<()> {
    let aad = aad_for("merkle-root", vault_id, None);
    let env = crate::crypto::encrypt(vek, root_hex.as_bytes(), &aad)?;
    let stored = TrustedRootEnvelope {
        version: env.version,
        nonce: env.nonce.to_vec(),
        ciphertext: env.ciphertext,
    };
    db::set_crypto_meta(conn, "trusted_merkle_root", &serde_json::to_string(&stored)?)?;
    Ok(())
}

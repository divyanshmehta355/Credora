# Credora Database Schema

Credora uses a local SQLite database (`credora-vault.db` in the per-user AppData directory for `dev.credora.vault`) with versioned migrations tracked in `schema_migrations`.

## SQLite Security Pragmas

Applied on every database open:

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = DELETE;
PRAGMA synchronous = FULL;
PRAGMA temp_store = MEMORY;
PRAGMA secure_delete = ON;
```

- `DELETE` journal mode prevents long-lived `-wal` sidecar files holding superseded pages.
- `temp_store = MEMORY` avoids spilling temporary SQLite artifacts onto disk.
- `secure_delete = ON` zeroes freed pages and deleted rows.

## Schema (Version 1)

| Table | Purpose | Encrypted Columns |
| --- | --- | --- |
| `schema_migrations` | Applied migration versions and timestamps | — |
| `vault_metadata` | Single-row vault header (`id = 1`): `vault_id`, `vault_name`, Argon2id params, wrapped VEK, recovery-wrapped VEK, throttle counters (`failed_attempts`, `lockout_until`), settings JSON | `wrapped_vek_ciphertext`, `recovery_wrapped_vek_ciphertext` |
| `encrypted_records` | Core credential records with structural indexes (`record_type`, `category_id`, `project_id`, `environment`, `expires_at`, `created_at`, `updated_at`) | `payload` (BLOB: XChaCha20-Poly1305 encrypted JSON of `name`, `provider`, `username`, `url`, `notes`, `secret_fields`, `custom_fields`) |
| `categories` | User-managed categories (`id`, `name`, `color`, `icon`, `created_at`) | — |
| `projects` | User-managed projects (`id`, `name`, `description`, `color`, `created_at`) | — |
| `tags` | Normalized tag names (`id`, `name`) | — |
| `record_tags` | Many-to-many join (`record_id`, `tag_id`) with `ON DELETE CASCADE` | — |
| `favorites` | Favorite record IDs (`record_id`, `created_at`) with `ON DELETE CASCADE` | — |
| `custom_providers` | User-added service/provider definitions | — |
| `custom_templates` | User-added record templates (`record_type`, `fields_json`) | — |
| `attachment_metadata` | Encrypted file attachments linked to records | `encrypted_blob` (BLOB: encrypted JSON with filename, MIME type, base64 data) |
| `audit_events` | Local security event log (never stores secret values) | — |

## Schema (Version 2)

| Table | Purpose | Encrypted Columns |
| --- | --- | --- |
| `favicon_cache` | Cached service favicons keyed by salted SHA-256 `domain_hash` | `encrypted_data` (BLOB: XChaCha20-Poly1305 encrypted `data:<mime>;base64,...` URI) |

## Schema (Version 3 — BLACKBOX)

| Table | Purpose | Encrypted Columns |
| --- | --- | --- |
| `record_key_envelopes` | Independent wrapped 256-bit Record Encryption Key (REK) per record (`key_version`, `rotated_at`) | `wrapped_key` (BLOB: VEK-wrapped REK with AAD `credora:v1:rek-wrap:<vault_id>:<record_id>`) |
| `merkle_nodes` | Persisted domain-separated BLAKE3 Merkle tree nodes (`level`, `node_index`, `hash_hex`) | — |
| `cryptographic_metadata` | Vault cryptographic metadata (`blackbox_spec`, `trusted_merkle_root`, `shamir_set_meta`, optional `dpapi_wrapped_vek`) | `trusted_merkle_root` (VEK-encrypted); `dpapi_wrapped_vek` (Windows DPAPI user-scoped) |
| `backup_metadata` | Timestamp, format version, record count, and Merkle root of created `.credora` backups (never passwords) | — |

Legacy v1/v2 records without a `record_key_envelopes` row continue decrypting under the VEK and are upgraded explicitly via CCIE or per-record key rotation (never silently overwritten).

## Associated Data Binding

Every encrypted blob binds its domain and identity via XChaCha20-Poly1305 AAD:

- Password-wrapped VEK: `credora:v1:kek-wrap:<vault_id>`
- Recovery-wrapped VEK: `credora:v1:recovery-wrap:<vault_id>`
- Record payload: `credora:v1:record:<vault_id>:<record_id>`
- Attachment blob: `credora:v1:attachment:<vault_id>:<attachment_id>`
- `.credora` backup container: `credora:v1:backup:<vault_id>`

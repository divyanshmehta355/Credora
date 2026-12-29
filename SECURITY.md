# Credora Security Policy & Threat Model

> **Important:** Credora has **not** been independently audited by a third-party cryptography or security firm. Do not treat it as independently certified for high-risk production environments without your own review.

## Cryptographic Design

| Component | Implementation |
| --- | --- |
| Key Derivation | **Argon2id** (`v0x13`, `64 MiB` memory, `3` iterations, `4` lanes, unique 128-bit random salt per vault/backup/wrap) |
| Vault Encryption Key (VEK) | Random 256-bit key generated via OS CSPRNG (`rand_core::OsRng` / `getrandom`) |
| Envelope Encryption | Master password KEK wraps VEK (`credora:v1:kek-wrap:<vault_id>`); offline recovery key KEK wraps a second copy of VEK (`credora:v1:recovery-wrap:<vault_id>`) |
| Authenticated Encryption | **XChaCha20-Poly1305** with unique 192-bit (24-byte) random nonce per encryption operation |
| Associated Data (AAD) | Domain- and ID-bound strings (`credora:v1:<domain>:<vault_id>[:<item_id>]`) preventing ciphertext swapping across records or vaults |
| Versioned Envelopes | Stored explicitly (`envelope_version = 1`, `nonce BLOB`, `payload BLOB`) |
| Memory Zeroization | `zeroize` (`Zeroizing`, `ZeroizeOnDrop`) applied to keys, derived buffers, and decrypted in-memory `RecordPayload` maps on lock/drop |
| Unlock Throttling | Failed attempt counter and exponential backoff (`lockout_until`) persisted in SQLite `vault_metadata` |

## What Is Encrypted on Disk

All record fields that identify or hold credentials are serialized together and encrypted inside `encrypted_records.payload`:
- Record name, provider/service, username/email, URL, notes, all secret fields, and all custom fields.
- Attachments store encrypted filename, MIME type, and file content inside `attachment_metadata.encrypted_blob`.
- Search runs solely in Rust RAM while unlocked and never creates an unencrypted persistent search index (no SQLite FTS table).

Non-secret structural columns stored unencrypted in SQLite for organization/querying: `id`, `vault_id`, `record_type`, `category_id`, `project_id`, `environment`, `expires_at`, `created_at`, `updated_at`, category/project/tag names, favorites links, custom provider/template names, and secret-free audit events.

## SQLite Storage & Crash Behavior

Credora opens SQLite with:
- `PRAGMA foreign_keys = ON;`
- `PRAGMA journal_mode = DELETE;` (avoids persistent `-wal` sidecar files retaining old encrypted pages)
- `PRAGMA synchronous = FULL;`
- `PRAGMA temp_store = MEMORY;` (avoids spilling temporary query artifacts to disk)
- `PRAGMA secure_delete = ON;` (zeroes freed pages and deleted rows)

**Limitations:** Even with these pragmas, filesystem snapshots, VSS shadow copies, SSD wear leveling, or OS pagefile/hibernation files are outside application-level control.

## Clipboard Security

- Copy operations execute directly in Rust via `arboard`, so plaintext secrets never need to pass through the React WebView on copy.
- Before auto-clearing, Credora compares the SHA-256 hash of the current clipboard text against the copied secret's hash (the plaintext secret is not retained in the clipboard manager).
- **Best-effort limitation:** OS clipboard history (e.g., Windows `Win+V`), cloud clipboard sync, and third-party clipboard managers may capture values before Credora clears them.

## Explicit Non-Guarantees & Known Limitations

- **Compromised host / malware:** A keylogger, memory scraper, or administrator-level attacker running on the unlocked machine can capture secrets in memory or on screen.
- **JavaScript/WebView memory:** When a user explicitly clicks **Reveal**, that secret crosses IPC into React state until hidden/locked; JavaScript engines do not guarantee deterministic zeroization of GC-managed strings.
- **Windows Hello:** Not enabled in this build because safe biometric unlock requires OS-keystore-backed VEK binding (`KeyCredentialManager` / DPAPI).
- **Backup passwords:** `.credora` backups are encrypted with the password provided at backup creation; losing that password makes the backup unrecoverable.
- **Plaintext exports:** Selected-record JSON/CSV exports require explicit user confirmation and write unencrypted data to disk.
- **Dynamic favicon fetching:** When enabled in Settings (default on), Credora makes direct HTTPS requests (via `ureq` with OS native TLS / SChannel, 5s timeout, max 128 KiB, no third-party favicon proxy) to the saved domain to fetch raster favicons (`PNG`/`ICO`/`JPEG`/`GIF`/`WEBP` magic-byte verified; SVG/HTML rejected; IP/private/local hosts and unsafe redirect hops blocked). Cached icons are encrypted in SQLite under a vault-salted SHA-256 domain hash. Disable this toggle in Settings for strictly offline operation.

## Reporting a Vulnerability

Please report security issues privately via the repository's security advisory channel (or maintainer contact listed in the repo) before public disclosure. Do not post real credentials or exploit proof-of-concepts in public issues.

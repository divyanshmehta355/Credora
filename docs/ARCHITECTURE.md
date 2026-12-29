# Credora BLACKBOX Architecture

Credora BLACKBOX follows a modular desktop architecture with all sensitive and cryptographic logic isolated in Rust.

New BLACKBOX modules:
- **`src-tauri/src/merkle.rs`** — Domain-separated BLAKE3 Merkle tree builder & official test vectors.
- **`src-tauri/src/shamir.rs`** — Optional Shamir k-of-n threshold recovery (`sharks`) with BLAKE3-checksummed versioned shares.
- **`src-tauri/src/dpapi.rs`** — Optional user-scoped Windows DPAPI wrapper (`CryptProtectData` / `CryptUnprotectData`).
- **`src-tauri/src/ccie.rs`** — Credora Cryptographic Integrity Engine (envelope, REK, AEAD, Merkle root, KDF, backup freshness, and honest limitation reporting).
- **`src-tauri/src/favicon.rs`** — Native Rust `ureq` + OS SChannel HTTPS favicon fetcher with SSRF guards and encrypted SQLite caching.

```text
+-------------------------------------------------------+
|              React + TypeScript Frontend              |
|  Navigation, dashboard, forms, masked detail panels,  |
|  theme, shortcuts, explicit reveal/copy triggers      |
+---------------------------+---------------------------+
                            | Typed Tauri IPC (invoke)
+---------------------------v---------------------------+
|         Tauri Command Layer (src-tauri/commands.rs)   |
|  Input/output serialization, AppState mutex, events   |
+---------------------------+---------------------------+
                            |
        +-------------------+-------------------+
        |                                       |
+-------v---------------+            +----------v-----------+
|  Vault Engine         |            |  Clipboard Manager   |
|  (vault.rs)           |            |  (clipboard.rs)      |
|  Lifecycle, lock,     |            |  Direct OS copy,     |
|  auto-lock, throttle, |            |  SHA-256 hash match  |
|  in-memory search,    |            |  best-effort clear   |
|  audit logging        |            +----------------------+
+---+---------------+---+
    |               |
    v               v
+---+---+     +-----+-------------+
|crypto |     |db.rs + backup.rs  |
|Argon2 |     |SQLite migrations, |
|XChaCha|     |encrypted blobs,   |
|zeroize|     |.credora backups,  |
+-------+     |JSON/CSV import/exp|
              +-------------------+
```

## Module Responsibilities

1. **`src/` (React + TypeScript + Tailwind v4):**
   - Renders UI, navigation, forms, themes, confirmations, and empty states.
   - Never receives master keys, wrapped VEKs, or secret field values in list/detail responses.
   - Only fetches a plaintext secret value when the user explicitly clicks **Reveal**, and auto-hides it after the configured timeout or immediately on `vault-locked`.
2. **`src-tauri/src/commands.rs`:**
   - Thin, typed Tauri command wrappers around `VaultEngine` and `ClipboardManager`.
3. **`src-tauri/src/vault.rs`:**
   - Manages vault creation, unlock, throttling, lock, inactivity auto-lock, recovery, password changes, record CRUD, organization, attachments, audit log, backups, and import/export.
   - Holds decrypted `RecordPayload` structs strictly in RAM while unlocked and zeroizes them on lock/drop.
4. **`src-tauri/src/crypto.rs`:**
   - Centralizes CSPRNG, Argon2id KDF, XChaCha20-Poly1305 AEAD, envelope wrapping, AAD generation, recovery key generation/normalization, and SHA-256 hashing.
5. **`src-tauri/src/db.rs`:**
   - Owns SQLite connection pragmas, versioned schema migrations, and parameterized persistence helpers.
6. **`src-tauri/src/backup.rs`:**
   - Handles the versioned `.credora` encrypted backup container format, SHA-256 integrity checks, decryption/verification, RFC 4180 CSV import/export, and JSON import/export.
7. **`src-tauri/src/lib.rs`:**
   - Wires Tauri plugins (`dialog`), system tray (`Show`, `Lock Vault`, `Quit`), background inactivity watchdog, and shutdown cleanup.

# Credora BLACKBOX

**Credora BLACKBOX** is an open-source, local-first Windows desktop credential vault built around hierarchical envelope encryption, independent per-record encryption keys, BLAKE3 Merkle-tree integrity verification, Shamir threshold recovery, and the **Credora Cryptographic Integrity Engine (CCIE)**.

> **No account. No cloud backend. No telemetry.** Clone, build, install, create a local vault, and use it completely offline.

> **Security notice:** Credora has **not** undergone an independent third-party security audit. Review [SECURITY.md](SECURITY.md) for the threat model, cryptographic design, and known limitations before relying on it for high-stakes production secrets.

## Key Features

- **Hierarchical envelope encryption (BLACKBOX):** Random 256-bit VEK wrapped by Argon2id (`64 MiB`, `t=3`, `p=4`, user-tunable within safe bounds) and XChaCha20-Poly1305; each record is encrypted under its own independent 256-bit Record Encryption Key (REK) wrapped by the VEK, supporting per-record key rotation and cryptographic erasure on delete.
- **Integrity & recovery:** Domain-separated BLAKE3 Merkle tree with VEK-authenticated root, **CCIE** diagnostics engine, single offline recovery key, optional Shamir k-of-n threshold recovery (`sharks`), optional user-scoped Windows DPAPI binding (never auto-unlocks), unlock throttling, and `zeroize`/`secrecy` memory cleanup.
- **Whole-record encryption:** Names, providers, usernames, URLs, notes, secret fields, custom fields, and attachments are encrypted inside binary blobs in SQLite. No plaintext secret search index is written to disk.
- **Offline recovery & throttling:** 256-bit offline recovery key generated at vault creation, master password change (re-wraps VEK), exponential unlock throttling persisted across restarts, and zeroization of sensitive memory on lock/drop.
- **Developer credential types:** Database connection strings, API keys & secrets, service accounts, cloud credentials, SSH credentials, Git credentials, certificates, environment variables, secure notes, and custom credentials — plus custom providers and custom record templates.
- **Organization & UI:** Dashboard statistics, categories, projects, services/providers, tags, favorites, recent records, filtering, sorting, dark/light themes, keyboard shortcuts (`Ctrl+K`, `Ctrl+N`, `Ctrl+L`), masked secrets, explicit reveal with auto-hide, and direct Rust-to-clipboard copy with configurable best-effort auto-clear.
- **Backups & import/export:** Versioned encrypted `.credora` backup format with integrity verification and restore workflow, JSON/CSV import, encrypted attachments, and selected-record export gated behind explicit plaintext warnings.
- **Windows desktop integration:** System tray (Show, Lock Vault, Quit), inactivity auto-lock, safe shutdown cleanup, NSIS & MSI installers, and portable release executable (`src-tauri/target/release/credora.exe`). No automatic startup or background unlock.

## Prerequisites (Windows)

- Node.js 22+ and `pnpm` 10+
- Rust stable toolchain (`x86_64-pc-windows-msvc`)
- Visual Studio C++ Build Tools (Desktop development with C++)
- Microsoft Edge WebView2 Runtime (preinstalled on Windows 11)

## Setup & Development

```powershell
pnpm install
pnpm tauri:dev
```

## Testing & Verification

```powershell
pnpm typecheck
pnpm test
pnpm build
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets
```

## Building Windows Installers & Portable Binary

```powershell
pnpm tauri:build
```

- **Installers (NSIS / MSI):** `src-tauri/target/release/bundle/`
- **Portable executable:** `src-tauri/target/release/credora.exe` (runs with no installer; vault database is stored in the per-user AppData directory for `dev.credora.vault`).

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Database Schema & SQLite Safety](docs/DATABASE.md)
- [Security Model & Limitations](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

[MIT](LICENSE)

# Contributing to Credora

Thank you for helping improve **Credora**!

## Development Workflow

1. Fork and clone the repository.
2. Install dependencies: `pnpm install`.
3. Run checks before opening a pull request:
   - `pnpm typecheck`
   - `pnpm test`
   - `pnpm build`
   - `cargo test --manifest-path src-tauri/Cargo.toml`
   - `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets`

## Scope Guardrails

Credora is strictly a **local-first, encrypted credential storage application**. Please do not submit PRs that introduce:
- Mandatory accounts, hosted backends, cloud sync services, or telemetry.
- Database management studios, cloud resource dashboards, or external API integrations required to save credentials.
- Unencrypted storage or logging of secret values.
- Custom cryptographic primitives.

## Security Changes

Any change touching `src-tauri/src/crypto.rs`, `src-tauri/src/vault.rs`, `src-tauri/src/db.rs`, or `src-tauri/src/backup.rs` must:
- Keep existing unit tests passing and add targeted regression tests.
- Avoid exposing master passwords, vault keys, or plaintext secrets to logs, disk, or unnecessary IPC responses.
- Clearly document any assumption or limitation in `SECURITY.md`.

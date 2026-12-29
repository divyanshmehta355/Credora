use std::path::PathBuf;
use std::sync::Mutex;

use tauri::State;

use crate::clipboard::ClipboardManager;
use crate::error::{CredoraError, Result};
use crate::models::{
    AttachmentSummary, AuditEvent, BackupVerifyResult, Category, CcieReport, ClipboardStatus,
    CreateVaultResult, CustomProvider, CustomTemplate, DashboardStats, ImportReport, Project,
    RecordDetail, RecordKeyInfo, RecordSummary, RecordType, SearchQuery, SecurityOverview,
    ShamirShareBundle, ShareValidationResult, Tag, TemplateField, UpsertRecordInput,
    VaultSettings, VaultStatus,
};
use crate::vault::VaultEngine;

pub struct AppState {
    pub engine: Mutex<VaultEngine>,
    pub clipboard: ClipboardManager,
}

fn lock_engine<'a>(state: &'a State<'_, AppState>) -> Result<std::sync::MutexGuard<'a, VaultEngine>> {
    state
        .engine
        .lock()
        .map_err(|_| CredoraError::Database("State lock poisoned.".into()))
}

#[tauri::command]
pub fn vault_status(state: State<'_, AppState>) -> Result<VaultStatus> {
    let engine = lock_engine(&state)?;
    engine.status()
}

#[tauri::command]
pub fn create_vault(
    state: State<'_, AppState>,
    vault_name: String,
    master_password: String,
) -> Result<CreateVaultResult> {
    let mut engine = lock_engine(&state)?;
    engine.create_vault(&vault_name, &master_password)
}

#[tauri::command]
pub fn unlock_vault(state: State<'_, AppState>, master_password: String) -> Result<VaultStatus> {
    let mut engine = lock_engine(&state)?;
    engine.unlock(&master_password)
}

#[tauri::command]
pub fn lock_vault(state: State<'_, AppState>) -> Result<VaultStatus> {
    let mut engine = lock_engine(&state)?;
    engine.lock()
}

#[tauri::command]
pub fn record_activity(state: State<'_, AppState>) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.touch();
    Ok(())
}

#[tauri::command]
pub fn change_master_password(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.change_master_password(&current_password, &new_password)
}

#[tauri::command]
pub fn recover_vault(
    state: State<'_, AppState>,
    recovery_key: String,
    new_password: String,
) -> Result<VaultStatus> {
    let mut engine = lock_engine(&state)?;
    engine.recover_with_recovery_key(&recovery_key, &new_password)
}

#[tauri::command]
pub fn regenerate_recovery_key(
    state: State<'_, AppState>,
    current_password: String,
) -> Result<String> {
    let mut engine = lock_engine(&state)?;
    engine.regenerate_recovery_key(&current_password)
}

#[tauri::command]
pub fn update_settings(
    state: State<'_, AppState>,
    settings: VaultSettings,
) -> Result<VaultSettings> {
    let mut engine = lock_engine(&state)?;
    engine.update_settings(settings)
}

#[tauri::command]
pub fn dashboard_stats(state: State<'_, AppState>) -> Result<DashboardStats> {
    let mut engine = lock_engine(&state)?;
    engine.dashboard_stats()
}

#[tauri::command]
pub fn list_records(state: State<'_, AppState>, query: SearchQuery) -> Result<Vec<RecordSummary>> {
    let mut engine = lock_engine(&state)?;
    engine.list_records(query)
}

#[tauri::command]
pub fn get_record_detail(state: State<'_, AppState>, record_id: String) -> Result<RecordDetail> {
    let mut engine = lock_engine(&state)?;
    engine.get_record_detail(&record_id)
}

#[tauri::command]
pub fn upsert_record(state: State<'_, AppState>, input: UpsertRecordInput) -> Result<RecordDetail> {
    let mut engine = lock_engine(&state)?;
    engine.upsert_record(input)
}

#[tauri::command]
pub fn delete_record(state: State<'_, AppState>, record_id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_record(&record_id)
}

#[tauri::command]
pub fn toggle_favorite(
    state: State<'_, AppState>,
    record_id: String,
    is_favorite: bool,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.toggle_favorite(&record_id, is_favorite)
}

#[tauri::command]
pub fn reveal_secret_field(
    state: State<'_, AppState>,
    record_id: String,
    field_id: String,
) -> Result<String> {
    let mut engine = lock_engine(&state)?;
    engine.reveal_secret_field(&record_id, &field_id)
}

#[tauri::command]
pub fn reveal_notes(state: State<'_, AppState>, record_id: String) -> Result<String> {
    let mut engine = lock_engine(&state)?;
    engine.reveal_notes(&record_id)
}

#[tauri::command]
pub fn copy_secret_field(
    state: State<'_, AppState>,
    record_id: String,
    field_id: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.copy_secret_field(&record_id, &field_id)
}

#[tauri::command]
pub fn copy_plain_field(
    state: State<'_, AppState>,
    record_id: String,
    field_kind: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.copy_plain_field(&record_id, &field_kind)
}

#[tauri::command]
pub fn clear_clipboard_now(state: State<'_, AppState>) -> Result<()> {
    state.clipboard.clear_now();
    Ok(())
}

#[tauri::command]
pub fn clipboard_status(state: State<'_, AppState>) -> Result<ClipboardStatus> {
    Ok(state.clipboard.status())
}

#[tauri::command]
pub fn list_categories(state: State<'_, AppState>) -> Result<Vec<Category>> {
    let mut engine = lock_engine(&state)?;
    engine.list_categories()
}

#[tauri::command]
pub fn upsert_category(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    color: String,
    icon: String,
) -> Result<Category> {
    let mut engine = lock_engine(&state)?;
    engine.upsert_category(id, &name, &color, &icon)
}

#[tauri::command]
pub fn delete_category(state: State<'_, AppState>, id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_category(&id)
}

#[tauri::command]
pub fn list_projects(state: State<'_, AppState>) -> Result<Vec<Project>> {
    let mut engine = lock_engine(&state)?;
    engine.list_projects()
}

#[tauri::command]
pub fn upsert_project(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    description: String,
    color: String,
) -> Result<Project> {
    let mut engine = lock_engine(&state)?;
    engine.upsert_project(id, &name, &description, &color)
}

#[tauri::command]
pub fn delete_project(state: State<'_, AppState>, id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_project(&id)
}

#[tauri::command]
pub fn list_tags(state: State<'_, AppState>) -> Result<Vec<Tag>> {
    let mut engine = lock_engine(&state)?;
    engine.list_tags()
}

#[tauri::command]
pub fn list_providers(state: State<'_, AppState>) -> Result<Vec<String>> {
    let mut engine = lock_engine(&state)?;
    engine.list_providers()
}

#[tauri::command]
pub fn list_custom_providers(state: State<'_, AppState>) -> Result<Vec<CustomProvider>> {
    let mut engine = lock_engine(&state)?;
    engine.list_custom_providers()
}

#[tauri::command]
pub fn upsert_custom_provider(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    url: String,
) -> Result<CustomProvider> {
    let mut engine = lock_engine(&state)?;
    engine.upsert_custom_provider(id, &name, &url)
}

#[tauri::command]
pub fn delete_custom_provider(state: State<'_, AppState>, id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_custom_provider(&id)
}

#[tauri::command]
pub fn list_custom_templates(state: State<'_, AppState>) -> Result<Vec<CustomTemplate>> {
    let mut engine = lock_engine(&state)?;
    engine.list_custom_templates()
}

#[tauri::command]
pub fn upsert_custom_template(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    record_type: RecordType,
    fields: Vec<TemplateField>,
) -> Result<CustomTemplate> {
    let mut engine = lock_engine(&state)?;
    engine.upsert_custom_template(id, &name, record_type, fields)
}

#[tauri::command]
pub fn delete_custom_template(state: State<'_, AppState>, id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_custom_template(&id)
}

#[tauri::command]
pub fn add_attachment(
    state: State<'_, AppState>,
    record_id: String,
    file_path: String,
) -> Result<AttachmentSummary> {
    let mut engine = lock_engine(&state)?;
    engine.add_attachment(&record_id, &PathBuf::from(file_path))
}

#[tauri::command]
pub fn export_attachment(
    state: State<'_, AppState>,
    attachment_id: String,
    dest_path: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.export_attachment(&attachment_id, &PathBuf::from(dest_path))
}

#[tauri::command]
pub fn delete_attachment(state: State<'_, AppState>, attachment_id: String) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.delete_attachment(&attachment_id)
}

#[tauri::command]
pub fn list_audit_events(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<AuditEvent>> {
    let mut engine = lock_engine(&state)?;
    engine.list_audit_events(limit.unwrap_or(100))
}

#[tauri::command]
pub fn create_backup(
    state: State<'_, AppState>,
    dest_path: String,
    backup_password: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.create_encrypted_backup(&PathBuf::from(dest_path), &backup_password)
}

#[tauri::command]
pub fn verify_backup(
    state: State<'_, AppState>,
    backup_path: String,
    backup_password: Option<String>,
) -> Result<BackupVerifyResult> {
    let engine = lock_engine(&state)?;
    engine.verify_backup(&PathBuf::from(backup_path), backup_password.as_deref())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub report: ImportReport,
    pub recovery_key: Option<String>,
}

#[tauri::command]
pub fn restore_backup(
    state: State<'_, AppState>,
    backup_path: String,
    backup_password: String,
    new_master_password: Option<String>,
) -> Result<RestoreResult> {
    let mut engine = lock_engine(&state)?;
    let (report, recovery_key) = engine.restore_backup(
        &PathBuf::from(backup_path),
        &backup_password,
        new_master_password.as_deref(),
    )?;
    Ok(RestoreResult {
        report,
        recovery_key,
    })
}

#[tauri::command]
pub fn import_records(
    state: State<'_, AppState>,
    file_path: String,
    format: String,
) -> Result<ImportReport> {
    let mut engine = lock_engine(&state)?;
    engine.import_from_file(&PathBuf::from(file_path), &format)
}

#[tauri::command]
pub fn export_selected_plaintext(
    state: State<'_, AppState>,
    dest_path: String,
    format: String,
    record_ids: Vec<String>,
    confirmed_plaintext: bool,
) -> Result<usize> {
    let mut engine = lock_engine(&state)?;
    engine.export_selected_plaintext(
        &PathBuf::from(dest_path),
        &format,
        &record_ids,
        confirmed_plaintext,
    )
}

#[tauri::command]
pub async fn fetch_favicon(
    state: State<'_, AppState>,
    provider: String,
    url: String,
    name: String,
) -> Result<Option<String>> {
    let Some(domain) = crate::favicon::resolve_target_domain(&provider, &url, &name) else {
        return Ok(None);
    };

    // Fast path: return encrypted cached favicon without touching the network.
    {
        let engine = lock_engine(&state)?;
        if !engine.favicon_enabled() {
            return Ok(None);
        }
        if let Ok(Some(cached)) = engine.lookup_cached_favicon(&domain) {
            return Ok(Some(cached));
        }
    }

    // Fetch off the engine mutex & UI thread so saving/scrolling never blocks.
    let domain_for_fetch = domain.clone();
    let fetched = tauri::async_runtime::spawn_blocking(move || {
        crate::favicon::fetch_favicon_data_uri(&domain_for_fetch)
    })
    .await
    .map_err(|e| CredoraError::Io(e.to_string()))?;

    if let Some(ref data_uri) = fetched {
        if let Ok(engine) = lock_engine(&state) {
            if engine.favicon_enabled() {
                let _ = engine.store_cached_favicon(&domain, data_uri);
            }
        }
    }

    Ok(fetched)
}

#[tauri::command]
pub fn get_security_overview(state: State<'_, AppState>) -> Result<SecurityOverview> {
    let mut engine = lock_engine(&state)?;
    engine.security_overview()
}

#[tauri::command]
pub fn run_ccie_diagnostics(state: State<'_, AppState>) -> Result<CcieReport> {
    let mut engine = lock_engine(&state)?;
    engine.run_ccie_diagnostics()
}

#[tauri::command]
pub fn get_record_key_info(state: State<'_, AppState>, record_id: String) -> Result<RecordKeyInfo> {
    let engine = lock_engine(&state)?;
    engine.get_record_key_info(&record_id)
}

#[tauri::command]
pub fn rotate_record_key(state: State<'_, AppState>, record_id: String) -> Result<RecordKeyInfo> {
    let mut engine = lock_engine(&state)?;
    engine.rotate_record_key(&record_id)
}

#[tauri::command]
pub fn upgrade_legacy_records(state: State<'_, AppState>) -> Result<usize> {
    let mut engine = lock_engine(&state)?;
    engine.upgrade_legacy_records()
}

#[tauri::command]
pub fn update_argon2_params(
    state: State<'_, AppState>,
    current_password: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.update_argon2_params(&current_password, memory_kib, iterations, parallelism)
}

#[tauri::command]
pub fn generate_recovery_shares(
    state: State<'_, AppState>,
    current_password: String,
    threshold: u8,
    total: u8,
) -> Result<ShamirShareBundle> {
    let mut engine = lock_engine(&state)?;
    engine.generate_recovery_shares(&current_password, threshold, total)
}

#[tauri::command]
pub fn validate_recovery_share(
    state: State<'_, AppState>,
    share: String,
) -> Result<ShareValidationResult> {
    let engine = lock_engine(&state)?;
    Ok(engine.validate_recovery_share(&share))
}

#[tauri::command]
pub fn recover_with_shares(
    state: State<'_, AppState>,
    shares: Vec<String>,
    new_password: String,
) -> Result<VaultStatus> {
    let mut engine = lock_engine(&state)?;
    engine.recover_with_shares(&shares, &new_password)
}

#[tauri::command]
pub fn enable_dpapi_binding(
    state: State<'_, AppState>,
    current_password: String,
) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.enable_dpapi_binding(&current_password)
}

#[tauri::command]
pub fn disable_dpapi_binding(state: State<'_, AppState>) -> Result<()> {
    let mut engine = lock_engine(&state)?;
    engine.disable_dpapi_binding()
}

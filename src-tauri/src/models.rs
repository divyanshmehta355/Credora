use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordType {
    Database,
    ApiKey,
    ServiceAccount,
    Cloud,
    Ssh,
    Git,
    Certificate,
    Env,
    SecureNote,
    Custom,
}

impl RecordType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::ApiKey => "api_key",
            Self::ServiceAccount => "service_account",
            Self::Cloud => "cloud",
            Self::Ssh => "ssh",
            Self::Git => "git",
            Self::Certificate => "certificate",
            Self::Env => "env",
            Self::SecureNote => "secure_note",
            Self::Custom => "custom",
        }
    }

    pub fn from_db(value: &str) -> Self {
        match value {
            "database" => Self::Database,
            "api_key" => Self::ApiKey,
            "service_account" => Self::ServiceAccount,
            "cloud" => Self::Cloud,
            "ssh" => Self::Ssh,
            "git" => Self::Git,
            "certificate" => Self::Certificate,
            "env" => Self::Env,
            "secure_note" => Self::SecureNote,
            _ => Self::Custom,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct SecretField {
    pub id: String,
    pub label: String,
    pub value: String,
    #[serde(default = "default_secret_kind")]
    pub kind: String, // password | token | key | connection_string | multiline | text
}

fn default_secret_kind() -> String {
    "password".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct CustomField {
    pub id: String,
    pub label: String,
    pub value: String,
}

/// Complete record body encrypted as a single XChaCha20-Poly1305 envelope in SQLite.
/// No field in this struct is ever stored in plaintext on disk.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub struct RecordPayload {
    pub name: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub secret_fields: Vec<SecretField>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
}

/// Summary returned for list views and dashboard. Never carries secret values or note contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordSummary {
    pub id: String,
    pub record_type: RecordType,
    pub name: String,
    pub provider: String,
    pub username: String,
    pub url: String,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    pub environment: String,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub secret_count: usize,
    pub attachment_count: usize,
    pub has_notes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretFieldDescriptor {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub has_value: bool,
}

/// Detail returned when a record is selected. Secret values and notes stay withheld
/// until the user explicitly calls reveal or copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordDetail {
    pub id: String,
    pub record_type: RecordType,
    pub name: String,
    pub provider: String,
    pub username: String,
    pub url: String,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    pub environment: String,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub secret_fields: Vec<SecretFieldDescriptor>,
    pub custom_fields: Vec<CustomField>,
    pub has_notes: bool,
    pub attachments: Vec<AttachmentSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertSecretFieldInput {
    pub id: Option<String>,
    pub label: String,
    pub value: Option<String>, // None keeps existing value on edit when `keep_existing` is true
    pub kind: String,
    #[serde(default)]
    pub keep_existing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertRecordInput {
    pub id: Option<String>,
    pub record_type: RecordType,
    pub name: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub url: String,
    pub notes: Option<String>,
    #[serde(default)]
    pub keep_existing_notes: bool,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_favorite: bool,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub secret_fields: Vec<UpsertSecretFieldInput>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Category {
    pub id: String,
    pub name: String,
    pub color: String,
    pub icon: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub color: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tag {
    pub id: String,
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomProvider {
    pub id: String,
    pub name: String,
    pub url: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateField {
    pub label: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomTemplate {
    pub id: String,
    pub name: String,
    pub record_type: RecordType,
    pub fields: Vec<TemplateField>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentSummary {
    pub id: String,
    pub record_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub event_type: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSettings {
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u32,
    pub reveal_timeout_seconds: u32,
    #[serde(default = "default_true")]
    pub fetch_favicons: bool,
}

fn default_true() -> bool {
    true
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            clipboard_clear_seconds: 30,
            reveal_timeout_seconds: 15,
            fetch_favicons: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub vault_id: Option<String>,
    pub vault_name: Option<String>,
    pub vault_path: String,
    pub locked_out_seconds: i64,
    pub failed_attempts: u32,
    pub settings: VaultSettings,
    pub kdf_summary: Option<String>,
    pub windows_hello_available: bool,
    pub dpapi_available: bool,
    pub dpapi_enabled: bool,
    pub merkle_root_short: Option<String>,
    pub last_backup_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultResult {
    pub status: VaultStatus,
    pub recovery_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardStats {
    pub total_records: usize,
    pub favorites_count: usize,
    pub expiring_soon_count: usize,
    pub expired_count: usize,
    pub categories_count: usize,
    pub projects_count: usize,
    pub tags_count: usize,
    pub by_type: Vec<TypeCount>,
    pub recent_records: Vec<RecordSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeCount {
    pub record_type: RecordType,
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    pub text: Option<String>,
    pub record_type: Option<RecordType>,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    pub provider: Option<String>,
    pub environment: Option<String>,
    pub tag: Option<String>,
    pub favorites_only: Option<bool>,
    pub recent_only: Option<bool>,
    pub expiry_filter: Option<String>, // "soon" | "expired"
    pub sort_by: Option<String>,       // "updated" | "created" | "name" | "provider" | "expiry"
    pub sort_dir: Option<String>,      // "asc" | "desc"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardStatus {
    pub active: bool,
    pub remaining_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerifyResult {
    pub valid: bool,
    pub format_version: u32,
    pub created_at: String,
    pub vault_id: String,
    pub kdf_summary: String,
    pub integrity_ok: bool,
    pub decrypted: bool,
    pub record_count: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

/// Complete decrypted vault state serialized inside `.credora` encrypted backups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSnapshot {
    pub vault_name: String,
    pub exported_at: String,
    pub categories: Vec<Category>,
    pub projects: Vec<Project>,
    pub custom_providers: Vec<CustomProvider>,
    pub custom_templates: Vec<CustomTemplate>,
    pub records: Vec<BackupRecordEntry>,
    pub attachments: Vec<BackupAttachmentEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecordEntry {
    pub id: String,
    pub record_type: RecordType,
    pub category_id: Option<String>,
    pub project_id: Option<String>,
    pub environment: String,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub payload: RecordPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupAttachmentEntry {
    pub id: String,
    pub record_id: String,
    pub filename: String,
    pub mime_type: String,
    pub data_b64: String,
    pub created_at: String,
}

/// Export schema for explicit user-confirmed plaintext export/import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaintextExportRecord {
    pub name: String,
    pub record_type: String,
    pub provider: String,
    pub username: String,
    pub url: String,
    pub environment: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub expires_at: Option<String>,
    pub secret_fields: Vec<SecretField>,
    pub custom_fields: Vec<CustomField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CcieCheck {
    pub id: String,
    pub name: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CcieReport {
    pub overall_status: String, // "pass" | "warn" | "fail"
    pub checked_at: String,
    pub schema_version: i64,
    pub envelope_version: u32,
    pub merkle_root_hex: Option<String>,
    pub total_records: usize,
    pub rek_protected_records: usize,
    pub legacy_records: usize,
    pub checks: Vec<CcieCheck>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityOverview {
    pub blackbox_version: String,
    pub cipher: String,
    pub integrity_scheme: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub merkle_root_hex: Option<String>,
    pub total_records: usize,
    pub rek_protected_records: usize,
    pub legacy_records: usize,
    pub dpapi_available: bool,
    pub dpapi_enabled: bool,
    pub shamir_active_set: Option<ShamirSetMeta>,
    pub last_backup: Option<BackupMetaInfo>,
    pub pqc_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShamirSetMeta {
    pub set_id: String,
    pub threshold: u8,
    pub total: u8,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShamirShareBundle {
    pub set_id: String,
    pub threshold: u8,
    pub total: u8,
    pub shares: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareValidationResult {
    pub valid: bool,
    pub set_id: Option<String>,
    pub threshold: Option<u8>,
    pub total: Option<u8>,
    pub index: Option<u8>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupMetaInfo {
    pub format_version: u32,
    pub record_count: usize,
    pub merkle_root_short: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordKeyInfo {
    pub has_independent_rek: bool,
    pub key_version: u32,
    pub rotated_at: Option<String>,
}

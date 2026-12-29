import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AttachmentSummary,
  AuditEvent,
  BackupVerifyResult,
  Category,
  ClipboardStatus,
  CreateVaultResult,
  CustomProvider,
  CustomTemplate,
  DashboardStats,
  ImportReport,
  Project,
  RecordDetail,
  RecordKeyInfo,
  RecordSummary,
  RecordType,
  RestoreResult,
  SearchQuery,
  SecurityOverview,
  ShamirShareBundle,
  ShareValidationResult,
  Tag,
  TemplateField,
  UpsertRecordInput,
  VaultSettings,
  VaultStatus,
  CcieReport,
} from "./types";

export const api = {
  vaultStatus: () => invoke<VaultStatus>("vault_status"),
  createVault: (vaultName: string, masterPassword: string) =>
    invoke<CreateVaultResult>("create_vault", { vaultName, masterPassword }),
  unlockVault: (masterPassword: string) => invoke<VaultStatus>("unlock_vault", { masterPassword }),
  lockVault: () => invoke<VaultStatus>("lock_vault"),
  recordActivity: () => invoke<void>("record_activity"),
  changeMasterPassword: (currentPassword: string, newPassword: string) =>
    invoke<void>("change_master_password", { currentPassword, newPassword }),
  recoverVault: (recoveryKey: string, newPassword: string) =>
    invoke<VaultStatus>("recover_vault", { recoveryKey, newPassword }),
  regenerateRecoveryKey: (currentPassword: string) =>
    invoke<string>("regenerate_recovery_key", { currentPassword }),
  updateSettings: (settings: VaultSettings) =>
    invoke<VaultSettings>("update_settings", { settings }),

  dashboardStats: () => invoke<DashboardStats>("dashboard_stats"),
  listRecords: (query: SearchQuery) => invoke<RecordSummary[]>("list_records", { query }),
  getRecordDetail: (recordId: string) => invoke<RecordDetail>("get_record_detail", { recordId }),
  upsertRecord: (input: UpsertRecordInput) => invoke<RecordDetail>("upsert_record", { input }),
  deleteRecord: (recordId: string) => invoke<void>("delete_record", { recordId }),
  toggleFavorite: (recordId: string, isFavorite: boolean) =>
    invoke<void>("toggle_favorite", { recordId, isFavorite }),

  revealSecretField: (recordId: string, fieldId: string) =>
    invoke<string>("reveal_secret_field", { recordId, fieldId }),
  revealNotes: (recordId: string) => invoke<string>("reveal_notes", { recordId }),
  copySecretField: (recordId: string, fieldId: string) =>
    invoke<void>("copy_secret_field", { recordId, fieldId }),
  copyPlainField: (recordId: string, fieldKind: "username" | "url" | "notes") =>
    invoke<void>("copy_plain_field", { recordId, fieldKind }),
  clearClipboardNow: () => invoke<void>("clear_clipboard_now"),
  clipboardStatus: () => invoke<ClipboardStatus>("clipboard_status"),

  listCategories: () => invoke<Category[]>("list_categories"),
  upsertCategory: (id: string | null, name: string, color: string, icon: string) =>
    invoke<Category>("upsert_category", { id, name, color, icon }),
  deleteCategory: (id: string) => invoke<void>("delete_category", { id }),

  listProjects: () => invoke<Project[]>("list_projects"),
  upsertProject: (id: string | null, name: string, description: string, color: string) =>
    invoke<Project>("upsert_project", { id, name, description, color }),
  deleteProject: (id: string) => invoke<void>("delete_project", { id }),

  listTags: () => invoke<Tag[]>("list_tags"),
  listProviders: () => invoke<string[]>("list_providers"),

  listCustomProviders: () => invoke<CustomProvider[]>("list_custom_providers"),
  upsertCustomProvider: (id: string | null, name: string, url: string) =>
    invoke<CustomProvider>("upsert_custom_provider", { id, name, url }),
  deleteCustomProvider: (id: string) => invoke<void>("delete_custom_provider", { id }),

  listCustomTemplates: () => invoke<CustomTemplate[]>("list_custom_templates"),
  upsertCustomTemplate: (
    id: string | null,
    name: string,
    recordType: RecordType,
    fields: TemplateField[],
  ) => invoke<CustomTemplate>("upsert_custom_template", { id, name, recordType, fields }),
  deleteCustomTemplate: (id: string) => invoke<void>("delete_custom_template", { id }),

  addAttachment: (recordId: string, filePath: string) =>
    invoke<AttachmentSummary>("add_attachment", { recordId, filePath }),
  exportAttachment: (attachmentId: string, destPath: string) =>
    invoke<void>("export_attachment", { attachmentId, destPath }),
  deleteAttachment: (attachmentId: string) =>
    invoke<void>("delete_attachment", { attachmentId }),

  listAuditEvents: (limit = 100) => invoke<AuditEvent[]>("list_audit_events", { limit }),

  createBackup: (destPath: string, backupPassword: string) =>
    invoke<void>("create_backup", { destPath, backupPassword }),
  verifyBackup: (backupPath: string, backupPassword: string | null) =>
    invoke<BackupVerifyResult>("verify_backup", { backupPath, backupPassword }),
  restoreBackup: (backupPath: string, backupPassword: string, newMasterPassword: string | null) =>
    invoke<RestoreResult>("restore_backup", { backupPath, backupPassword, newMasterPassword }),

  importRecords: (filePath: string, format: "json" | "csv") =>
    invoke<ImportReport>("import_records", { filePath, format }),
  exportSelectedPlaintext: (
    destPath: string,
    format: "json" | "csv",
    recordIds: string[],
    confirmedPlaintext: boolean,
  ) => invoke<number>("export_selected_plaintext", { destPath, format, recordIds, confirmedPlaintext }),

  fetchFavicon: (provider: string, url: string, name: string) =>
    invoke<string | null>("fetch_favicon", { provider, url, name }),

  getSecurityOverview: () => invoke<SecurityOverview>("get_security_overview"),
  runCcieDiagnostics: () => invoke<CcieReport>("run_ccie_diagnostics"),
  getRecordKeyInfo: (recordId: string) => invoke<RecordKeyInfo>("get_record_key_info", { recordId }),
  rotateRecordKey: (recordId: string) => invoke<RecordKeyInfo>("rotate_record_key", { recordId }),
  upgradeLegacyRecords: () => invoke<number>("upgrade_legacy_records"),
  updateArgon2Params: (
    currentPassword: string,
    memoryKib: number,
    iterations: number,
    parallelism: number,
  ) => invoke<void>("update_argon2_params", { currentPassword, memoryKib, iterations, parallelism }),
  generateRecoveryShares: (currentPassword: string, threshold: number, total: number) =>
    invoke<ShamirShareBundle>("generate_recovery_shares", { currentPassword, threshold, total }),
  validateRecoveryShare: (share: string) =>
    invoke<ShareValidationResult>("validate_recovery_share", { share }),
  recoverWithShares: (shares: string[], newPassword: string) =>
    invoke<VaultStatus>("recover_with_shares", { shares, newPassword }),
  enableDpapiBinding: (currentPassword: string) =>
    invoke<void>("enable_dpapi_binding", { currentPassword }),
  disableDpapiBinding: () => invoke<void>("disable_dpapi_binding"),
};

export async function pickOpenFile(filters: { name: string; extensions: string[] }[]): Promise<string | null> {
  const result = await open({ multiple: false, filters });
  return typeof result === "string" ? result : null;
}

export async function pickSaveFile(
  defaultPath: string,
  filters: { name: string; extensions: string[] }[],
): Promise<string | null> {
  const result = await save({ defaultPath, filters });
  return typeof result === "string" ? result : null;
}

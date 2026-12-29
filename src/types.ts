export type RecordType =
  | "database"
  | "api_key"
  | "service_account"
  | "cloud"
  | "ssh"
  | "git"
  | "certificate"
  | "env"
  | "secure_note"
  | "custom";

export interface VaultSettings {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  revealTimeoutSeconds: number;
  fetchFavicons: boolean;
}

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  vaultId: string | null;
  vaultName: string | null;
  vaultPath: string;
  lockedOutSeconds: number;
  failedAttempts: number;
  settings: VaultSettings;
  kdfSummary: string | null;
  windowsHelloAvailable: boolean;
  dpapiAvailable: boolean;
  dpapiEnabled: boolean;
  merkleRootShort: string | null;
  lastBackupAt: string | null;
}

export interface CreateVaultResult {
  status: VaultStatus;
  recoveryKey: string;
}

export interface CustomField {
  id: string;
  label: string;
  value: string;
}

export interface SecretFieldDescriptor {
  id: string;
  label: string;
  kind: string;
  hasValue: boolean;
}

export interface AttachmentSummary {
  id: string;
  recordId: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  createdAt: string;
}

export interface RecordSummary {
  id: string;
  recordType: RecordType;
  name: string;
  provider: string;
  username: string;
  url: string;
  categoryId: string | null;
  projectId: string | null;
  environment: string;
  tags: string[];
  isFavorite: boolean;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  secretCount: number;
  attachmentCount: number;
  hasNotes: boolean;
}

export interface RecordDetail {
  id: string;
  recordType: RecordType;
  name: string;
  provider: string;
  username: string;
  url: string;
  categoryId: string | null;
  projectId: string | null;
  environment: string;
  tags: string[];
  isFavorite: boolean;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  secretFields: SecretFieldDescriptor[];
  customFields: CustomField[];
  hasNotes: boolean;
  attachments: AttachmentSummary[];
}

export interface UpsertSecretFieldInput {
  id: string | null;
  label: string;
  value: string | null;
  kind: string;
  keepExisting: boolean;
}

export interface UpsertRecordInput {
  id: string | null;
  recordType: RecordType;
  name: string;
  provider: string;
  username: string;
  url: string;
  notes: string | null;
  keepExistingNotes: boolean;
  categoryId: string | null;
  projectId: string | null;
  environment: string;
  tags: string[];
  isFavorite: boolean;
  expiresAt: string | null;
  secretFields: UpsertSecretFieldInput[];
  customFields: CustomField[];
}

export interface Category {
  id: string;
  name: string;
  color: string;
  icon: string;
  createdAt: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  color: string;
  createdAt: string;
}

export interface Tag {
  id: string;
  name: string;
  count: number;
}

export interface CustomProvider {
  id: string;
  name: string;
  url: string;
  createdAt: string;
}

export interface TemplateField {
  label: string;
  kind: string;
}

export interface CustomTemplate {
  id: string;
  name: string;
  recordType: RecordType;
  fields: TemplateField[];
  createdAt: string;
}

export interface AuditEvent {
  id: string;
  eventType: string;
  summary: string;
  createdAt: string;
}

export interface DashboardStats {
  totalRecords: number;
  favoritesCount: number;
  expiringSoonCount: number;
  expiredCount: number;
  categoriesCount: number;
  projectsCount: number;
  tagsCount: number;
  byType: { recordType: RecordType; count: number }[];
  recentRecords: RecordSummary[];
}

export interface SearchQuery {
  text?: string | null;
  recordType?: RecordType | null;
  categoryId?: string | null;
  projectId?: string | null;
  provider?: string | null;
  environment?: string | null;
  tag?: string | null;
  favoritesOnly?: boolean;
  recentOnly?: boolean;
  expiryFilter?: "soon" | "expired" | null;
  sortBy?: "updated" | "created" | "name" | "provider" | "expiry";
  sortDir?: "asc" | "desc";
}

export interface ClipboardStatus {
  active: boolean;
  remainingSeconds: number;
}

export interface BackupVerifyResult {
  valid: boolean;
  formatVersion: number;
  createdAt: string;
  vaultId: string;
  kdfSummary: string;
  integrityOk: boolean;
  decrypted: boolean;
  recordCount: number | null;
  message: string;
}

export interface ImportReport {
  imported: number;
  skipped: number;
  errors: string[];
}

export interface RestoreResult {
  report: ImportReport;
  recoveryKey: string | null;
}

export interface CcieCheck {
  id: string;
  name: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface CcieReport {
  overallStatus: "pass" | "warn" | "fail";
  checkedAt: string;
  schemaVersion: number;
  envelopeVersion: number;
  merkleRootHex: string | null;
  totalRecords: number;
  rekProtectedRecords: number;
  legacyRecords: number;
  checks: CcieCheck[];
  limitations: string[];
}

export interface ShamirSetMeta {
  setId: string;
  threshold: number;
  total: number;
  createdAt: string;
}

export interface BackupMetaInfo {
  formatVersion: number;
  recordCount: number;
  merkleRootShort: string;
  createdAt: string;
}

export interface SecurityOverview {
  blackboxVersion: string;
  cipher: string;
  integrityScheme: string;
  memoryKib: number;
  iterations: number;
  parallelism: number;
  merkleRootHex: string | null;
  totalRecords: number;
  rekProtectedRecords: number;
  legacyRecords: number;
  dpapiAvailable: boolean;
  dpapiEnabled: boolean;
  shamirActiveSet: ShamirSetMeta | null;
  lastBackup: BackupMetaInfo | null;
  pqcStatus: string;
}

export interface ShamirShareBundle {
  setId: string;
  threshold: number;
  total: number;
  shares: string[];
}

export interface ShareValidationResult {
  valid: boolean;
  setId: string | null;
  threshold: number | null;
  total: number | null;
  index: number | null;
  message: string;
}

export interface RecordKeyInfo {
  hasIndependentRek: boolean;
  keyVersion: number;
  rotatedAt: string | null;
}

export interface RecordTypeMeta {
  type: RecordType;
  label: string;
  shortLabel: string;
  color: string;
  defaultFields: { label: string; kind: string }[];
}

export const RECORD_TYPES: RecordTypeMeta[] = [
  {
    type: "database",
    label: "Database Connection",
    shortLabel: "Database",
    color: "#0ea5e9",
    defaultFields: [
      { label: "Connection String", kind: "connection_string" },
      { label: "Password", kind: "password" },
    ],
  },
  {
    type: "api_key",
    label: "API Key & Secret",
    shortLabel: "API Key",
    color: "#f59e0b",
    defaultFields: [
      { label: "API Key", kind: "key" },
      { label: "API Secret", kind: "key" },
    ],
  },
  {
    type: "service_account",
    label: "Service Account",
    shortLabel: "Service Acct",
    color: "#6366f1",
    defaultFields: [
      { label: "Client Secret", kind: "password" },
      { label: "Private Key JSON", kind: "multiline" },
    ],
  },
  {
    type: "cloud",
    label: "Cloud Credential",
    shortLabel: "Cloud",
    color: "#8b5cf6",
    defaultFields: [
      { label: "Access Key ID", kind: "key" },
      { label: "Secret Access Key", kind: "key" },
      { label: "Session Token", kind: "token" },
    ],
  },
  {
    type: "ssh",
    label: "SSH Credential",
    shortLabel: "SSH",
    color: "#10b981",
    defaultFields: [
      { label: "Private Key", kind: "multiline" },
      { label: "Passphrase", kind: "password" },
    ],
  },
  {
    type: "git",
    label: "Git Credential",
    shortLabel: "Git",
    color: "#14b8a6",
    defaultFields: [
      { label: "Personal Access Token", kind: "token" },
      { label: "Deploy Key", kind: "multiline" },
    ],
  },
  {
    type: "certificate",
    label: "Certificate",
    shortLabel: "Certificate",
    color: "#ec4899",
    defaultFields: [
      { label: "Certificate (PEM)", kind: "multiline" },
      { label: "Private Key", kind: "multiline" },
      { label: "Key Passphrase", kind: "password" },
    ],
  },
  {
    type: "env",
    label: "Environment Variables",
    shortLabel: "Env Vars",
    color: "#f97316",
    defaultFields: [{ label: ".env Content", kind: "multiline" }],
  },
  {
    type: "secure_note",
    label: "Secure Note",
    shortLabel: "Note",
    color: "#64748b",
    defaultFields: [],
  },
  {
    type: "custom",
    label: "Custom Credential",
    shortLabel: "Custom",
    color: "#94a3b8",
    defaultFields: [{ label: "Secret", kind: "password" }],
  },
];

export const RECORD_TYPE_MAP = Object.fromEntries(
  RECORD_TYPES.map((m) => [m.type, m]),
) as Record<RecordType, RecordTypeMeta>;

export const BUILTIN_PROVIDERS = [
  "AWS",
  "Azure",
  "Cloudflare",
  "DigitalOcean",
  "Docker Hub",
  "GitHub",
  "GitLab",
  "Google Cloud",
  "MongoDB",
  "MySQL",
  "Neon",
  "OpenAI",
  "PostgreSQL",
  "Redis",
  "SQLite",
  "Stripe",
  "Supabase",
  "Vercel",
];

export const ENVIRONMENTS = ["production", "staging", "development", "testing", "local"];

export function getExpiryState(expiresAt: string | null): "ok" | "soon" | "expired" | "none" {
  if (!expiresAt) return "none";
  const d = new Date(expiresAt.slice(0, 10) + "T00:00:00");
  if (Number.isNaN(d.getTime())) return "none";
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const diffDays = Math.floor((d.getTime() - today.getTime()) / (1000 * 60 * 60 * 24));
  if (diffDays < 0) return "expired";
  if (diffDays <= 30) return "soon";
  return "ok";
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatRelativeDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diffSec < 60) return "Just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 86400 * 7) return `${Math.floor(diffSec / 86400)}d ago`;
  return d.toLocaleDateString();
}

export function generateSecret(length = 28): string {
  const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
  const values = new Uint32Array(length);
  crypto.getRandomValues(values);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += charset[values[i] % charset.length];
  }
  return out;
}

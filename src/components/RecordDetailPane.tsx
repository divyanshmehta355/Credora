import { useEffect, useState } from "react";
import {
  CalendarClock,
  Copy,
  Download,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Paperclip,
  RefreshCw,
  Star,
  Trash2,
  Upload,
} from "lucide-react";
import { api, pickOpenFile, pickSaveFile } from "../api";
import {
  RECORD_TYPE_MAP,
  formatBytes,
  formatRelativeDate,
  getExpiryState,
  type Category,
  type Project,
  type RecordDetail,
  type RecordKeyInfo,
} from "../types";
import { ConfirmDialog } from "./ConfirmDialog";
import { ServiceLogo } from "./ServiceLogo";

interface RecordDetailPaneProps {
  record: RecordDetail;
  categories: Category[];
  projects: Project[];
  revealTimeoutSeconds: number;
  clipboardClearSeconds: number;
  fetchFavicons: boolean;
  onEdit: () => void;
  onDeleted: () => void;
  onToggleFavorite: (next: boolean) => void;
  onRefresh: () => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
  onCopied: () => void;
}

export function RecordDetailPane({
  record,
  categories,
  projects,
  revealTimeoutSeconds,
  clipboardClearSeconds,
  fetchFavicons,
  onEdit,
  onDeleted,
  onToggleFavorite,
  onRefresh,
  onNotify,
  onCopied,
}: RecordDetailPaneProps) {
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [notesRevealed, setNotesRevealed] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteAttId, setDeleteAttId] = useState<string | null>(null);
  const [keyInfo, setKeyInfo] = useState<RecordKeyInfo | null>(null);
  const [rotating, setRotating] = useState(false);

  // Clear revealed secrets & reload REK info whenever switching records.
  useEffect(() => {
    setRevealed({});
    setNotesRevealed(null);
    api.getRecordKeyInfo(record.id).then(setKeyInfo).catch(() => setKeyInfo(null));
  }, [record.id]);

  // Auto-hide revealed secrets after timeout.
  useEffect(() => {
    const keys = Object.keys(revealed);
    if (keys.length === 0 && notesRevealed === null) return;
    const t = window.setTimeout(() => {
      setRevealed({});
      setNotesRevealed(null);
    }, revealTimeoutSeconds * 1000);
    return () => window.clearTimeout(t);
  }, [revealed, notesRevealed, revealTimeoutSeconds]);

  const typeMeta = RECORD_TYPE_MAP[record.recordType];
  const category = categories.find((c) => c.id === record.categoryId);
  const project = projects.find((p) => p.id === record.projectId);
  const expiryState = getExpiryState(record.expiresAt);

  async function toggleRevealField(fieldId: string) {
    if (fieldId in revealed) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[fieldId];
        return next;
      });
      return;
    }
    try {
      const val = await api.revealSecretField(record.id, fieldId);
      setRevealed((prev) => ({ ...prev, [fieldId]: val }));
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function copySecret(fieldId: string) {
    try {
      await api.copySecretField(record.id, fieldId);
      onCopied();
      onNotify(
        clipboardClearSeconds > 0
          ? `Copied to clipboard (best-effort auto-clear in ${clipboardClearSeconds}s).`
          : "Copied to clipboard.",
        "success",
      );
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function copyPlain(kind: "username" | "url" | "notes") {
    try {
      await api.copyPlainField(record.id, kind);
      if (kind === "notes") onCopied();
      onNotify(`Copied ${kind} to clipboard.`, "success");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function toggleNotesReveal() {
    if (notesRevealed !== null) {
      setNotesRevealed(null);
      return;
    }
    try {
      const val = await api.revealNotes(record.id);
      setNotesRevealed(val);
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleAddAttachment() {
    const filePath = await pickOpenFile([{ name: "All files", extensions: ["*"] }]);
    if (!filePath) return;
    try {
      await api.addAttachment(record.id, filePath);
      onNotify("Encrypted attachment stored inside vault.", "success");
      onRefresh();
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleExportAttachment(attId: string, filename: string) {
    const dest = await pickSaveFile(filename, [{ name: "All files", extensions: ["*"] }]);
    if (!dest) return;
    try {
      await api.exportAttachment(attId, dest);
      onNotify("Decrypted attachment saved to disk.", "info");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto p-6">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3.5">
          <ServiceLogo
            provider={record.provider}
            url={record.url}
            name={record.name}
            fallbackColor={typeMeta.color}
            size="lg"
            autoFetch={fetchFavicons}
          />
          <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium"
              style={{
                borderColor: "var(--border)",
                background: "var(--bg-surface-2)",
                color: "var(--text-secondary)",
              }}
            >
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: typeMeta.color }} />
              {typeMeta.label}
            </span>
            {record.environment && (
              <span
                className="rounded-md border px-2 py-0.5 text-[11px] uppercase tracking-wide"
                style={{ borderColor: "var(--border)", color: "var(--text-secondary)" }}
              >
                {record.environment}
              </span>
            )}
            {expiryState === "expired" && (
              <span
                className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium"
                style={{ background: "var(--danger-soft)", color: "var(--danger)" }}
              >
                <CalendarClock className="h-3 w-3" /> Expired
              </span>
            )}
            {expiryState === "soon" && (
              <span
                className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium"
                style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
              >
                <CalendarClock className="h-3 w-3" /> Expiring soon
              </span>
            )}
          </div>
          <h2 className="mt-2 truncate text-xl font-semibold">{record.name}</h2>
          {record.provider && (
            <p className="mt-0.5 text-sm" style={{ color: "var(--text-secondary)" }}>
              {record.provider}
            </p>
          )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <button
            className="btn btn-ghost p-2"
            onClick={() => onToggleFavorite(!record.isFavorite)}
            aria-label={record.isFavorite ? "Remove from favorites" : "Add to favorites"}
            title={record.isFavorite ? "Unfavorite" : "Favorite"}
          >
            <Star
              className="h-4 w-4"
              fill={record.isFavorite ? "#f59e0b" : "none"}
              color={record.isFavorite ? "#f59e0b" : "currentColor"}
            />
          </button>
          <button className="btn btn-secondary" onClick={onEdit}>
            <Edit3 className="h-3.5 w-3.5" />
            Edit
          </button>
          <button
            className="btn btn-ghost p-2"
            onClick={() => setConfirmDelete(true)}
            aria-label="Delete credential"
            title="Delete"
          >
            <Trash2 className="h-4 w-4 text-rose-400" />
          </button>
        </div>
      </div>

      {/* Metadata pills */}
      <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2">
        {record.username && (
          <div className="card flex items-center justify-between gap-2 p-3">
            <div className="min-w-0">
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                Username / Email
              </div>
              <div className="truncate font-mono text-xs">{record.username}</div>
            </div>
            <button
              className="btn btn-ghost p-1.5"
              onClick={() => copyPlain("username")}
              aria-label="Copy username"
            >
              <Copy className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
        {record.url && (
          <div className="card flex items-center justify-between gap-2 p-3">
            <div className="min-w-0">
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                URL
              </div>
              <div className="truncate text-xs" style={{ color: "var(--accent)" }}>
                {record.url}
              </div>
            </div>
            <div className="flex items-center gap-0.5">
              <button
                className="btn btn-ghost p-1.5"
                onClick={() => copyPlain("url")}
                aria-label="Copy URL"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
              <a
                href={record.url}
                target="_blank"
                rel="noreferrer"
                className="btn btn-ghost p-1.5"
                aria-label="Open URL"
              >
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>
        )}
      </div>

      {/* Secret Fields */}
      {record.secretFields.length > 0 && (
        <div className="mt-6 space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Secrets (auto-hide after {revealTimeoutSeconds}s)
            </h3>
          </div>
          {record.secretFields.map((field) => {
            const isShown = field.id in revealed;
            return (
              <div key={field.id} className="card p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                    {field.label}
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      className="btn btn-ghost px-2 py-1 text-xs"
                      onClick={() => toggleRevealField(field.id)}
                      aria-label={isShown ? `Hide ${field.label}` : `Reveal ${field.label}`}
                    >
                      {isShown ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      {isShown ? "Hide" : "Reveal"}
                    </button>
                    <button
                      className="btn btn-secondary px-2 py-1 text-xs"
                      onClick={() => copySecret(field.id)}
                      aria-label={`Copy ${field.label}`}
                      disabled={!field.hasValue}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      Copy
                    </button>
                  </div>
                </div>
                <div
                  className="mt-2 rounded-md px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap"
                  style={{ background: "var(--bg-surface-2)" }}
                >
                  {isShown
                    ? revealed[field.id] || "(empty)"
                    : field.hasValue
                      ? "••••••••••••••••••••••••••••"
                      : "(empty)"}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Custom Fields */}
      {record.customFields.length > 0 && (
        <div className="mt-6 space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
            Custom Fields
          </h3>
          <div className="card divide-y" style={{ borderColor: "var(--border)" }}>
            {record.customFields.map((cf) => (
              <div
                key={cf.id}
                className="flex items-center justify-between gap-4 px-3.5 py-2.5 text-xs"
                style={{ borderColor: "var(--border)" }}
              >
                <span style={{ color: "var(--text-muted)" }}>{cf.label}</span>
                <span className="truncate font-mono">{cf.value}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Encrypted Notes */}
      {record.hasNotes && (
        <div className="mt-6 space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              <FileText className="h-3.5 w-3.5" /> Encrypted Notes
            </h3>
            <div className="flex items-center gap-1">
              <button className="btn btn-ghost px-2 py-1 text-xs" onClick={toggleNotesReveal}>
                {notesRevealed !== null ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                {notesRevealed !== null ? "Hide" : "Reveal"}
              </button>
              <button className="btn btn-secondary px-2 py-1 text-xs" onClick={() => copyPlain("notes")}>
                <Copy className="h-3.5 w-3.5" /> Copy
              </button>
            </div>
          </div>
          <div className="card p-3.5 font-mono text-xs whitespace-pre-wrap break-words">
            {notesRevealed !== null ? notesRevealed : "Notes are encrypted and hidden. Click Reveal to inspect."}
          </div>
        </div>
      )}

      {/* Encrypted Attachments */}
      <div className="mt-6 space-y-2.5">
        <div className="flex items-center justify-between">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
            <Paperclip className="h-3.5 w-3.5" /> Encrypted Attachments ({record.attachments.length})
          </h3>
          <button className="btn btn-secondary py-1 text-xs" onClick={handleAddAttachment}>
            <Upload className="h-3.5 w-3.5" /> Attach File
          </button>
        </div>
        {record.attachments.length === 0 ? (
          <div
            className="rounded-lg border border-dashed px-4 py-3 text-xs"
            style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
          >
            Attach PEM keys, certificates, or config files encrypted inside your local vault.
          </div>
        ) : (
          <div className="space-y-1.5">
            {record.attachments.map((att) => (
              <div key={att.id} className="card flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="truncate text-xs font-medium">{att.filename}</div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {formatBytes(att.sizeBytes)} · {att.mimeType}
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    className="btn btn-secondary px-2 py-1 text-xs"
                    onClick={() => handleExportAttachment(att.id, att.filename)}
                  >
                    <Download className="h-3.5 w-3.5" /> Save
                  </button>
                  <button
                    className="btn btn-ghost p-1.5"
                    aria-label={`Delete ${att.filename}`}
                    onClick={() => setDeleteAttId(att.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Organization & Timestamps */}
      <div
        className="mt-6 border-t pt-4 text-xs space-y-2"
        style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
      >
        <div className="flex flex-wrap items-center gap-2">
          {category && (
            <span className="rounded-md px-2 py-0.5" style={{ background: `${category.color}22`, color: category.color }}>
              {category.name}
            </span>
          )}
          {project && (
            <span className="rounded-md px-2 py-0.5" style={{ background: `${project.color}22`, color: project.color }}>
              Project: {project.name}
            </span>
          )}
          {record.tags.map((t) => (
            <span
              key={t}
              className="rounded-md border px-2 py-0.5"
              style={{ borderColor: "var(--border)", color: "var(--text-secondary)" }}
            >
              #{t}
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex flex-wrap gap-x-5 gap-y-1">
            <span>Created: {formatRelativeDate(record.createdAt)}</span>
            <span>Updated: {formatRelativeDate(record.updatedAt)}</span>
            {record.expiresAt && <span>Expires: {record.expiresAt.slice(0, 10)}</span>}
            {keyInfo && (
              <span className="font-mono">
                {keyInfo.hasIndependentRek ? `REK v${keyInfo.keyVersion}` : "Legacy VEK"}
              </span>
            )}
          </div>
          <button
            className="btn btn-ghost px-2 py-0.5 text-[11px]"
            disabled={rotating}
            onClick={async () => {
              setRotating(true);
              try {
                const updated = await api.rotateRecordKey(record.id);
                setKeyInfo(updated);
                onNotify(`Rotated record encryption key (v${updated.keyVersion}).`, "success");
              } catch (err) {
                onNotify(String(err), "error");
              } finally {
                setRotating(false);
              }
            }}
          >
            <RefreshCw className={`h-3 w-3 ${rotating ? "animate-spin" : ""}`} />
            {keyInfo?.hasIndependentRek ? "Rotate Key" : "Upgrade to REK"}
          </button>
        </div>
      </div>

      <ConfirmDialog
        open={confirmDelete}
        title="Delete Credential"
        message={`Permanently delete "${record.name}" and any encrypted attachments? This cannot be undone unless you have a backup.`}
        confirmLabel="Delete"
        onCancel={() => setConfirmDelete(false)}
        onConfirm={async () => {
          setConfirmDelete(false);
          try {
            await api.deleteRecord(record.id);
            onNotify("Credential deleted.", "info");
            onDeleted();
          } catch (err) {
            onNotify(String(err), "error");
          }
        }}
      />

      <ConfirmDialog
        open={deleteAttId !== null}
        title="Delete Attachment"
        message="Remove this encrypted attachment permanently from the vault?"
        confirmLabel="Delete"
        onCancel={() => setDeleteAttId(null)}
        onConfirm={async () => {
          const id = deleteAttId;
          setDeleteAttId(null);
          if (!id) return;
          try {
            await api.deleteAttachment(id);
            onNotify("Attachment deleted.", "info");
            onRefresh();
          } catch (err) {
            onNotify(String(err), "error");
          }
        }}
      />
    </div>
  );
}

import { useState } from "react";
import {
  AlertTriangle,
  Archive,
  ArchiveRestore,
  CheckCircle2,
  Download,
  FileCheck2,
  Upload,
} from "lucide-react";
import { api, pickOpenFile, pickSaveFile } from "../api";
import type { BackupVerifyResult, ImportReport } from "../types";
import { ConfirmDialog } from "./ConfirmDialog";

interface BackupViewProps {
  selectedRecordIds: string[];
  totalRecords: number;
  onVaultDataChanged: () => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
}

export function BackupView({
  selectedRecordIds,
  totalRecords,
  onVaultDataChanged,
  onNotify,
}: BackupViewProps) {
  const [backupPassword, setBackupPassword] = useState("");
  const [backupConfirm, setBackupConfirm] = useState("");
  const [verifyPath, setVerifyPath] = useState("");
  const [verifyPassword, setVerifyPassword] = useState("");
  const [verifyResult, setVerifyResult] = useState<BackupVerifyResult | null>(null);
  const [restorePath, setRestorePath] = useState("");
  const [restorePassword, setRestorePassword] = useState("");
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [importReport, setImportReport] = useState<ImportReport | null>(null);
  const [exportFormat, setExportFormat] = useState<"json" | "csv">("json");
  const [exportScope, setExportScope] = useState<"selected" | "all">(
    selectedRecordIds.length > 0 ? "selected" : "all",
  );
  const [confirmPlainExport, setConfirmPlainExport] = useState(false);
  const [busy, setBusy] = useState(false);

  async function handleCreateBackup(e: React.FormEvent) {
    e.preventDefault();
    if (backupPassword.length < 8) {
      onNotify("Backup password must be at least 8 characters.", "error");
      return;
    }
    if (backupPassword !== backupConfirm) {
      onNotify("Backup passwords do not match.", "error");
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    const dest = await pickSaveFile(`credora-backup-${stamp}.credora`, [
      { name: "Credora Encrypted Backup", extensions: ["credora"] },
    ]);
    if (!dest) return;
    setBusy(true);
    try {
      await api.createBackup(dest, backupPassword);
      setBackupPassword("");
      setBackupConfirm("");
      onNotify("Encrypted .credora backup created successfully.", "success");
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    if (!verifyPath) {
      onNotify("Select a .credora backup file to verify.", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await api.verifyBackup(verifyPath, verifyPassword || null);
      setVerifyResult(res);
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function performRestore() {
    setConfirmRestore(false);
    setBusy(true);
    try {
      const res = await api.restoreBackup(restorePath, restorePassword, null);
      setRestorePassword("");
      onNotify(`Backup restored (${res.report.imported} records).`, "success");
      onVaultDataChanged();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleImport(format: "json" | "csv") {
    const file = await pickOpenFile([
      { name: format.toUpperCase(), extensions: [format] },
    ]);
    if (!file) return;
    setBusy(true);
    try {
      const report = await api.importRecords(file, format);
      setImportReport(report);
      onNotify(
        `Imported ${report.imported} record(s)${report.skipped ? `, ${report.skipped} skipped` : ""}.`,
        "success",
      );
      onVaultDataChanged();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  async function performPlaintextExport() {
    setConfirmPlainExport(false);
    const ids = exportScope === "selected" ? selectedRecordIds : [];
    const stamp = new Date().toISOString().slice(0, 10);
    const dest = await pickSaveFile(`credora-export-${stamp}.${exportFormat}`, [
      { name: exportFormat.toUpperCase(), extensions: [exportFormat] },
    ]);
    if (!dest) return;
    setBusy(true);
    try {
      const count = await api.exportSelectedPlaintext(dest, exportFormat, ids, true);
      onNotify(`Exported ${count} record(s) as PLAINTEXT ${exportFormat.toUpperCase()}.`, "info");
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h2 className="text-xl font-semibold">Backup, Restore & Import/Export</h2>
        <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
          Backups use the versioned encrypted `.credora` format (Argon2id + XChaCha20-Poly1305 + SHA-256 container integrity check). No automatic plaintext backups are ever created.
        </p>
      </div>

      {/* Create Encrypted Backup */}
      <form onSubmit={handleCreateBackup} className="card p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <Archive className="h-5 w-5" style={{ color: "var(--accent)" }} />
          <div>
            <h3 className="text-sm font-semibold">Create Encrypted Backup (.credora)</h3>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Includes all encrypted records, categories, projects, tags, templates, providers, and attachments.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <input
            type="password"
            className="input-base"
            placeholder="Backup password (min. 8 chars)"
            value={backupPassword}
            onChange={(e) => setBackupPassword(e.target.value)}
            required
          />
          <input
            type="password"
            className="input-base"
            placeholder="Confirm backup password"
            value={backupConfirm}
            onChange={(e) => setBackupConfirm(e.target.value)}
            required
          />
        </div>
        <button className="btn btn-primary" disabled={busy}>
          <Download className="h-4 w-4" /> Create Encrypted Backup
        </button>
      </form>

      {/* Verify Backup Integrity */}
      <div className="card p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <FileCheck2 className="h-5 w-5" style={{ color: "var(--success)" }} />
          <div>
            <h3 className="text-sm font-semibold">Verify Backup Integrity</h3>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Validates file format, checksum, and (if password provided) full AEAD decryption without modifying your live vault.
            </p>
          </div>
        </div>
        <div className="flex gap-2">
          <input className="input-base flex-1" readOnly value={verifyPath} placeholder="Choose .credora file..." />
          <button
            type="button"
            className="btn btn-secondary"
            onClick={async () => {
              const p = await pickOpenFile([{ name: "Credora Backup", extensions: ["credora"] }]);
              if (p) setVerifyPath(p);
            }}
          >
            Browse
          </button>
        </div>
        <div className="flex gap-2">
          <input
            type="password"
            className="input-base flex-1"
            placeholder="Backup password (optional for checksum-only check)"
            value={verifyPassword}
            onChange={(e) => setVerifyPassword(e.target.value)}
          />
          <button type="button" className="btn btn-secondary" onClick={handleVerify} disabled={busy}>
            Verify
          </button>
        </div>
        {verifyResult && (
          <div
            className="rounded-lg border p-3.5 text-xs space-y-1"
            style={{
              background: verifyResult.valid ? "var(--success-soft)" : "var(--danger-soft)",
              borderColor: verifyResult.valid ? "var(--success)" : "var(--danger)",
            }}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              {verifyResult.valid ? (
                <CheckCircle2 className="h-4 w-4" style={{ color: "var(--success)" }} />
              ) : (
                <AlertTriangle className="h-4 w-4" style={{ color: "var(--danger)" }} />
              )}
              <span>{verifyResult.message}</span>
            </div>
            <div style={{ color: "var(--text-secondary)" }}>
              Format v{verifyResult.formatVersion} · {verifyResult.kdfSummary} · Created{" "}
              {new Date(verifyResult.createdAt).toLocaleString()}
            </div>
          </div>
        )}
      </div>

      {/* Restore Backup */}
      <div className="card p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <ArchiveRestore className="h-5 w-5" style={{ color: "var(--warning)" }} />
          <div>
            <h3 className="text-sm font-semibold">Restore from Backup</h3>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Replaces current vault contents with the decrypted contents of a verified `.credora` backup.
            </p>
          </div>
        </div>
        <div className="flex gap-2">
          <input className="input-base flex-1" readOnly value={restorePath} placeholder="Choose .credora file..." />
          <button
            type="button"
            className="btn btn-secondary"
            onClick={async () => {
              const p = await pickOpenFile([{ name: "Credora Backup", extensions: ["credora"] }]);
              if (p) setRestorePath(p);
            }}
          >
            Browse
          </button>
        </div>
        <div className="flex gap-2">
          <input
            type="password"
            className="input-base flex-1"
            placeholder="Backup password"
            value={restorePassword}
            onChange={(e) => setRestorePassword(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-danger"
            disabled={busy || !restorePath || !restorePassword}
            onClick={() => setConfirmRestore(true)}
          >
            Restore Vault
          </button>
        </div>
      </div>

      {/* Import */}
      <div className="card p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <Upload className="h-5 w-5" style={{ color: "var(--accent)" }} />
          <div>
            <h3 className="text-sm font-semibold">Import Credentials (JSON / CSV)</h3>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Imported records are encrypted immediately inside your local vault. Delete plaintext source files afterward.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-secondary" onClick={() => handleImport("json")} disabled={busy}>
            <Upload className="h-4 w-4" /> Import JSON
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => handleImport("csv")} disabled={busy}>
            <Upload className="h-4 w-4" /> Import CSV
          </button>
        </div>
        {importReport && (
          <div
            className="rounded-lg border p-3 text-xs"
            style={{ background: "var(--bg-surface-2)", borderColor: "var(--border)" }}
          >
            Imported <strong>{importReport.imported}</strong>, skipped{" "}
            <strong>{importReport.skipped}</strong>.
            {importReport.errors.length > 0 && (
              <ul className="mt-1 list-disc pl-4" style={{ color: "var(--danger)" }}>
                {importReport.errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {/* Explicit Plaintext Export */}
      <div
        className="card p-5 space-y-4"
        style={{ borderColor: "var(--danger)" }}
      >
        <div className="flex items-center gap-2.5">
          <AlertTriangle className="h-5 w-5" style={{ color: "var(--danger)" }} />
          <div>
            <h3 className="text-sm font-semibold">Plaintext Export (Unencrypted)</h3>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Exports secrets in readable plaintext. Prefer encrypted `.credora` backups whenever possible.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <select
            className="input-base w-44"
            value={exportScope}
            onChange={(e) => setExportScope(e.target.value as "selected" | "all")}
          >
            <option value="selected" disabled={selectedRecordIds.length === 0}>
              Selected ({selectedRecordIds.length})
            </option>
            <option value="all">All records ({totalRecords})</option>
          </select>
          <select
            className="input-base w-32"
            value={exportFormat}
            onChange={(e) => setExportFormat(e.target.value as "json" | "csv")}
          >
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
          <button
            type="button"
            className="btn btn-danger"
            disabled={busy || (exportScope === "selected" && selectedRecordIds.length === 0) || totalRecords === 0}
            onClick={() => setConfirmPlainExport(true)}
          >
            <Download className="h-4 w-4" /> Export Plaintext...
          </button>
        </div>
      </div>

      <ConfirmDialog
        open={confirmRestore}
        title="Replace Vault With Backup?"
        message="Restoring this .credora backup will overwrite all current records, categories, projects, templates, and attachments in your live vault. Make sure you have backed up any new data first."
        confirmLabel="Yes, Restore Backup"
        onCancel={() => setConfirmRestore(false)}
        onConfirm={performRestore}
      />

      <ConfirmDialog
        open={confirmPlainExport}
        title="Warning: Unencrypted Plaintext Export"
        message={`You are about to write ${exportScope === "selected" ? selectedRecordIds.length : totalRecords} credential record(s) — including secret values — to an UNENCRYPTED ${exportFormat.toUpperCase()} file on disk. Anyone with access to that file can read your secrets. Continue?`}
        confirmLabel="I Understand, Export Plaintext"
        onCancel={() => setConfirmPlainExport(false)}
        onConfirm={performPlaintextExport}
      />
    </div>
  );
}

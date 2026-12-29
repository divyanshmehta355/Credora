import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Plus,
  Shield,
  Trash2,
  Fingerprint,
  ClipboardList,
} from "lucide-react";
import { api } from "../api";
import {
  RECORD_TYPES,
  formatRelativeDate,
  type AuditEvent,
  type CustomProvider,
  type CustomTemplate,
  type RecordType,
  type VaultSettings,
  type VaultStatus,
} from "../types";

interface SettingsViewProps {
  status: VaultStatus;
  customProviders: CustomProvider[];
  customTemplates: CustomTemplate[];
  onStatusUpdated: (status: VaultStatus) => void;
  onMetaChanged: () => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
}

export function SettingsView({
  status,
  customProviders,
  customTemplates,
  onStatusUpdated,
  onMetaChanged,
  onNotify,
}: SettingsViewProps) {
  const [settings, setSettings] = useState<VaultSettings>(status.settings);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [rkPw, setRkPw] = useState("");
  const [rotatedRk, setRotatedRk] = useState<string | null>(null);
  const [copiedRk, setCopiedRk] = useState(false);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);

  // Custom provider form
  const [provName, setProvName] = useState("");
  const [provUrl, setProvUrl] = useState("");

  // Custom template form
  const [tmplName, setTmplName] = useState("");
  const [tmplType, setTmplType] = useState<RecordType>("custom");
  const [tmplFields, setTmplFields] = useState("API Token, Secret Key");

  useEffect(() => {
    setSettings(status.settings);
  }, [status.settings]);

  useEffect(() => {
    api.listAuditEvents(50).then(setAuditEvents).catch(() => {});
  }, []);

  async function saveSettings() {
    try {
      const updated = await api.updateSettings(settings);
      onStatusUpdated({ ...status, settings: updated });
      onNotify("Security settings saved.", "success");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (newPw.length < 8) {
      onNotify("New master password must be at least 8 characters.", "error");
      return;
    }
    if (newPw !== confirmPw) {
      onNotify("New passwords do not match.", "error");
      return;
    }
    try {
      await api.changeMasterPassword(currentPw, newPw);
      setCurrentPw("");
      setNewPw("");
      setConfirmPw("");
      onNotify("Master password changed and vault key re-wrapped.", "success");
      api.listAuditEvents(50).then(setAuditEvents).catch(() => {});
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleRotateRecoveryKey(e: React.FormEvent) {
    e.preventDefault();
    try {
      const rk = await api.regenerateRecoveryKey(rkPw);
      setRkPw("");
      setRotatedRk(rk);
      onNotify("New offline recovery key generated. Save it safely.", "success");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleAddProvider(e: React.FormEvent) {
    e.preventDefault();
    if (!provName.trim()) return;
    try {
      await api.upsertCustomProvider(null, provName, provUrl);
      setProvName("");
      setProvUrl("");
      onMetaChanged();
      onNotify("Custom provider added.", "success");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleAddTemplate(e: React.FormEvent) {
    e.preventDefault();
    if (!tmplName.trim()) return;
    const fields = tmplFields
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((label) => ({ label, kind: "password" }));
    try {
      await api.upsertCustomTemplate(null, tmplName, tmplType, fields);
      setTmplName("");
      setTmplFields("API Token, Secret Key");
      onMetaChanged();
      onNotify("Custom template created.", "success");
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h2 className="text-xl font-semibold">Settings & Security</h2>
        <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
          Local vault path: <span className="font-mono">{status.vaultPath}</span>
        </p>
      </div>

      {/* Auto-lock & Clipboard Security */}
      <div className="card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Shield className="h-5 w-5" style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold">Vault Security & Clipboard</h3>
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <label className="mb-1 block text-xs" style={{ color: "var(--text-secondary)" }}>
              Auto-lock inactivity
            </label>
            <select
              className="input-base"
              value={settings.auto_lock_minutes}
              onChange={(e) =>
                setSettings((s) => ({ ...s, auto_lock_minutes: Number(e.target.value) }))
              }
            >
              <option value={1}>1 minute</option>
              <option value={5}>5 minutes</option>
              <option value={15}>15 minutes</option>
              <option value={30}>30 minutes</option>
              <option value={60}>60 minutes</option>
              <option value={0}>Disabled</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs" style={{ color: "var(--text-secondary)" }}>
              Clipboard clear timer
            </label>
            <select
              className="input-base"
              value={settings.clipboard_clear_seconds}
              onChange={(e) =>
                setSettings((s) => ({ ...s, clipboard_clear_seconds: Number(e.target.value) }))
              }
            >
              <option value={10}>10 seconds</option>
              <option value={20}>20 seconds</option>
              <option value={30}>30 seconds</option>
              <option value={60}>60 seconds</option>
              <option value={120}>120 seconds</option>
              <option value={0}>Disabled</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs" style={{ color: "var(--text-secondary)" }}>
              Secret reveal timeout
            </label>
            <select
              className="input-base"
              value={settings.reveal_timeout_seconds}
              onChange={(e) =>
                setSettings((s) => ({ ...s, reveal_timeout_seconds: Number(e.target.value) }))
              }
            >
              <option value={10}>10 seconds</option>
              <option value={15}>15 seconds</option>
              <option value={30}>30 seconds</option>
              <option value={60}>60 seconds</option>
            </select>
          </div>
        </div>
        <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
          Clipboard clearing is best-effort: Credora compares a SHA-256 hash before clearing so unrelated clipboard contents are preserved, but OS clipboard history or third-party managers may retain copied values.
        </p>
        <div className="flex justify-end">
          <button className="btn btn-primary" onClick={saveSettings}>
            Save Security Settings
          </button>
        </div>
      </div>

      {/* Windows Hello honesty note */}
      <div className="card flex items-start gap-3 p-5">
        <Fingerprint className="mt-0.5 h-5 w-5 shrink-0" style={{ color: "var(--text-muted)" }} />
        <div>
          <h3 className="text-sm font-semibold">Windows Hello Unlock</h3>
          <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--text-muted)" }}>
            Not enabled in this build. Safe biometric unlock requires binding the Vault Encryption Key to the OS keystore (Windows KeyCredentialManager / DPAPI) rather than bypassing password verification in UI code. Your vault uses Argon2id + XChaCha20-Poly1305 exclusively.
          </p>
        </div>
      </div>

      {/* Master Password */}
      <form onSubmit={handleChangePassword} className="card p-5 space-y-3">
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5" style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold">Change Master Password</h3>
        </div>
        <p className="text-xs" style={{ color: "var(--text-muted)" }}>
          Re-wraps the existing 256-bit Vault Encryption Key with a fresh Argon2id salt and XChaCha20-Poly1305 nonce. {status.kdfSummary}
        </p>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <input
            type="password"
            className="input-base"
            placeholder="Current password"
            value={currentPw}
            onChange={(e) => setCurrentPw(e.target.value)}
            required
          />
          <input
            type="password"
            className="input-base"
            placeholder="New password (min. 8)"
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            required
          />
          <input
            type="password"
            className="input-base"
            placeholder="Confirm new password"
            value={confirmPw}
            onChange={(e) => setConfirmPw(e.target.value)}
            required
          />
        </div>
        <button className="btn btn-secondary">Update Master Password</button>
      </form>

      {/* Regenerate Recovery Key */}
      <form onSubmit={handleRotateRecoveryKey} className="card p-5 space-y-3">
        <h3 className="text-sm font-semibold">Regenerate Offline Recovery Key</h3>
        <p className="text-xs" style={{ color: "var(--text-muted)" }}>
          Invalidates your previous recovery key and creates a new 256-bit offline recovery key.
        </p>
        <div className="flex gap-2">
          <input
            type="password"
            className="input-base max-w-xs"
            placeholder="Confirm current master password"
            value={rkPw}
            onChange={(e) => setRkPw(e.target.value)}
            required
          />
          <button className="btn btn-secondary">Regenerate Key</button>
        </div>
        {rotatedRk && (
          <div
            className="rounded-lg border p-3 font-mono text-xs break-all"
            style={{ background: "var(--warning-soft)", borderColor: "var(--warning)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="select-all">{rotatedRk}</span>
              <button
                type="button"
                className="btn btn-secondary shrink-0 py-1 text-xs"
                onClick={async () => {
                  await navigator.clipboard.writeText(rotatedRk);
                  setCopiedRk(true);
                  window.setTimeout(() => setCopiedRk(false), 2000);
                }}
              >
                {copiedRk ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedRk ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Custom Providers */}
      <div className="card p-5 space-y-3">
        <h3 className="text-sm font-semibold">Custom Providers / Services</h3>
        <form onSubmit={handleAddProvider} className="flex flex-wrap gap-2">
          <input
            className="input-base flex-1 min-w-[160px]"
            placeholder="Provider name (e.g. Internal Vault)"
            value={provName}
            onChange={(e) => setProvName(e.target.value)}
          />
          <input
            className="input-base flex-1 min-w-[160px]"
            placeholder="Optional URL"
            value={provUrl}
            onChange={(e) => setProvUrl(e.target.value)}
          />
          <button className="btn btn-secondary">
            <Plus className="h-4 w-4" /> Add
          </button>
        </form>
        {customProviders.length > 0 && (
          <div className="divide-y rounded-lg border" style={{ borderColor: "var(--border)" }}>
            {customProviders.map((p) => (
              <div key={p.id} className="flex items-center justify-between px-3 py-2 text-xs">
                <div>
                  <span className="font-medium">{p.name}</span>
                  {p.url && (
                    <span className="ml-2" style={{ color: "var(--text-muted)" }}>
                      {p.url}
                    </span>
                  )}
                </div>
                <button
                  className="btn btn-ghost p-1"
                  onClick={async () => {
                    await api.deleteCustomProvider(p.id);
                    onMetaChanged();
                  }}
                >
                  <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Custom Templates */}
      <div className="card p-5 space-y-3">
        <h3 className="text-sm font-semibold">Custom Record Templates</h3>
        <form onSubmit={handleAddTemplate} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <input
            className="input-base"
            placeholder="Template name (e.g. OAuth App)"
            value={tmplName}
            onChange={(e) => setTmplName(e.target.value)}
          />
          <select
            className="input-base"
            value={tmplType}
            onChange={(e) => setTmplType(e.target.value as RecordType)}
          >
            {RECORD_TYPES.map((rt) => (
              <option key={rt.type} value={rt.type}>
                {rt.label}
              </option>
            ))}
          </select>
          <div className="flex gap-2">
            <input
              className="input-base flex-1"
              placeholder="Comma-separated fields"
              value={tmplFields}
              onChange={(e) => setTmplFields(e.target.value)}
            />
            <button className="btn btn-secondary">
              <Plus className="h-4 w-4" />
            </button>
          </div>
        </form>
        {customTemplates.length > 0 && (
          <div className="divide-y rounded-lg border" style={{ borderColor: "var(--border)" }}>
            {customTemplates.map((t) => (
              <div key={t.id} className="flex items-center justify-between px-3 py-2 text-xs">
                <div>
                  <span className="font-medium">{t.name}</span>
                  <span className="ml-2" style={{ color: "var(--text-muted)" }}>
                    {t.fields.map((f) => f.label).join(", ")}
                  </span>
                </div>
                <button
                  className="btn btn-ghost p-1"
                  onClick={async () => {
                    await api.deleteCustomTemplate(t.id);
                    onMetaChanged();
                  }}
                >
                  <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Audit Log */}
      <div className="card p-5 space-y-3">
        <div className="flex items-center gap-2">
          <ClipboardList className="h-5 w-5" style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold">Recent Security Audit Events</h3>
        </div>
        <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
          Local-only log of vault events. Secret values are never recorded.
        </p>
        <div className="max-h-60 divide-y overflow-y-auto rounded-lg border" style={{ borderColor: "var(--border)" }}>
          {auditEvents.map((ev) => (
            <div key={ev.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
              <span>{ev.summary}</span>
              <span className="shrink-0 font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {formatRelativeDate(ev.createdAt)}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

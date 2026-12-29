import { useEffect, useState } from "react";
import {
  ArchiveRestore,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldAlert,
} from "lucide-react";
import { api, pickOpenFile } from "../api";
import type { VaultStatus } from "../types";
import { CredoraLogo } from "./CredoraLogo";

interface VaultGateProps {
  status: VaultStatus;
  onUnlocked: (status: VaultStatus) => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
}

export function VaultGate({ status, onUnlocked, onNotify }: VaultGateProps) {
  const [mode, setMode] = useState<"main" | "recover" | "shares" | "restore">(
    status.initialized ? "main" : "main",
  );
  const [vaultName, setVaultName] = useState("My Credora Vault");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [recoveryInput, setRecoveryInput] = useState("");
  const [sharesInput, setSharesInput] = useState("");
  const [restorePath, setRestorePath] = useState("");
  const [restorePassword, setRestorePassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lockout, setLockout] = useState(status.lockedOutSeconds);

  // Shown once immediately after creating a vault or restoring into a brand-new vault.
  const [newRecoveryKey, setNewRecoveryKey] = useState<string | null>(null);
  const [pendingStatus, setPendingStatus] = useState<VaultStatus | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [copiedRk, setCopiedRk] = useState(false);

  useEffect(() => {
    setLockout(status.lockedOutSeconds);
  }, [status.lockedOutSeconds]);

  useEffect(() => {
    if (lockout <= 0) return;
    const t = window.setInterval(() => setLockout((v) => Math.max(0, v - 1)), 1000);
    return () => window.clearInterval(t);
  }, [lockout]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError("Master password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setLoading(true);
    try {
      const result = await api.createVault(vaultName, password);
      setPassword("");
      setConfirmPassword("");
      setNewRecoveryKey(result.recoveryKey);
      setPendingStatus(result.status);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!password) return;
    setLoading(true);
    try {
      const updated = await api.unlockVault(password);
      setPassword("");
      onUnlocked(updated);
    } catch (err) {
      const msg = String(err);
      setError(msg);
      const st = await api.vaultStatus().catch(() => null);
      if (st) setLockout(st.lockedOutSeconds);
    } finally {
      setLoading(false);
    }
  }

  async function handleRecover(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError("New master password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setLoading(true);
    try {
      const updated = await api.recoverVault(recoveryInput, password);
      setRecoveryInput("");
      setPassword("");
      setConfirmPassword("");
      onNotify("Master password reset using offline recovery key.", "success");
      onUnlocked(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleRecoverShares(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError("New master password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    const list = sharesInput
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    setLoading(true);
    try {
      const updated = await api.recoverWithShares(list, password);
      setSharesInput("");
      setPassword("");
      setConfirmPassword("");
      onNotify("Master password reset using Shamir recovery shares.", "success");
      onUnlocked(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleRestoreNew(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!restorePath) {
      setError("Choose a .credora backup file.");
      return;
    }
    if (password.length < 8) {
      setError("New master password must be at least 8 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setLoading(true);
    try {
      const result = await api.restoreBackup(restorePath, restorePassword, password);
      const updated = await api.vaultStatus();
      setPassword("");
      setConfirmPassword("");
      setRestorePassword("");
      if (result.recoveryKey) {
        setNewRecoveryKey(result.recoveryKey);
        setPendingStatus(updated);
        onNotify(`Restored ${result.report.imported} records.`, "success");
      } else {
        onUnlocked(updated);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }

  async function copyRecoveryKey() {
    if (!newRecoveryKey) return;
    await navigator.clipboard.writeText(newRecoveryKey);
    setCopiedRk(true);
    onNotify("Recovery key copied. Store it offline and clear your clipboard afterward.", "info");
    window.setTimeout(() => setCopiedRk(false), 2500);
  }

  if (newRecoveryKey && pendingStatus) {
    return (
      <div className="flex h-full items-center justify-center p-6">
        <div className="card w-full max-w-lg p-7">
          <div className="flex items-center gap-3">
            <div
              className="flex h-11 w-11 items-center justify-center rounded-xl"
              style={{ background: "var(--warning-soft)", color: "var(--warning)" }}
            >
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-semibold">Save Your Offline Recovery Key</h1>
              <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                Shown only once — required if you forget your master password
              </p>
            </div>
          </div>

          <p className="mt-4 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            Credora has no cloud account, backend, or password reset service. If you lose both your
            master password and this recovery key, your encrypted vault cannot be recovered.
          </p>

          <div
            className="mt-4 rounded-lg border p-4 font-mono text-sm leading-relaxed tracking-wide break-all select-all"
            style={{
              background: "var(--bg-surface-2)",
              borderColor: "var(--border-strong)",
            }}
          >
            {newRecoveryKey}
          </div>

          <div className="mt-3 flex justify-end">
            <button type="button" className="btn btn-secondary" onClick={copyRecoveryKey}>
              {copiedRk ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copiedRk ? "Copied" : "Copy Recovery Key"}
            </button>
          </div>

          <label className="mt-5 flex cursor-pointer items-center gap-2.5 text-sm">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="h-4 w-4 accent-neutral-400"
            />
            <span style={{ color: "var(--text-secondary)" }}>
              I have stored this recovery key safely offline.
            </span>
          </label>

          <button
            type="button"
            className="btn btn-primary mt-5 w-full py-2.5"
            disabled={!acknowledged}
            onClick={() => {
              const st = pendingStatus;
              setNewRecoveryKey(null);
              setPendingStatus(null);
              onUnlocked(st);
            }}
          >
            Open My Vault
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-full items-center justify-center p-6">
      <div className="card w-full max-w-sm p-7">
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border"
            style={{
              background: "var(--bg-app)",
              borderColor: "var(--border-strong)",
              color: "var(--text-primary)",
            }}
          >
            <CredoraLogo size={24} />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">
              Credora <span className="font-mono text-[10px] font-medium uppercase tracking-widest" style={{ color: "var(--text-muted)" }}>BLACKBOX</span>
            </h1>
            <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              Local encrypted vault
            </p>
          </div>
        </div>

        {error && (
          <div
            className="mt-4 rounded-lg border px-3 py-2.5 text-xs"
            style={{
              background: "var(--danger-soft)",
              borderColor: "var(--danger)",
              color: "var(--danger)",
            }}
            role="alert"
          >
            {error}
          </div>
        )}

        {!status.initialized && mode === "main" && (
          <form onSubmit={handleCreate} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Vault Name
              </label>
              <input
                className="input-base"
                value={vaultName}
                onChange={(e) => setVaultName(e.target.value)}
                placeholder="My Credora Vault"
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Master Password (min. 8 characters)
              </label>
              <div className="relative">
                <input
                  type={showPw ? "text" : "password"}
                  className="input-base pr-10"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Create a strong master password"
                  autoFocus
                  required
                />
                <button
                  type="button"
                  className="btn btn-ghost absolute right-1 top-1/2 -translate-y-1/2 p-1.5"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide password" : "Show password"}
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Confirm Master Password
              </label>
              <input
                type={showPw ? "text" : "password"}
                className="input-base"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Repeat master password"
                required
              />
            </div>

            <button className="btn btn-primary mt-2 w-full py-2.5" disabled={loading}>
              <Lock className="h-4 w-4" />
              {loading ? "Deriving encryption keys..." : "Create Local Vault"}
            </button>

            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("restore");
              }}
            >
              <ArchiveRestore className="h-3.5 w-3.5" />
              Restore from an existing .credora backup
            </button>
          </form>
        )}

        {!status.initialized && mode === "restore" && (
          <form onSubmit={handleRestoreNew} className="mt-5 space-y-3">
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Backup File (.credora)
              </label>
              <div className="flex gap-2">
                <input
                  className="input-base flex-1 truncate"
                  value={restorePath}
                  readOnly
                  placeholder="Select backup file..."
                />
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
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Backup Password
              </label>
              <input
                type="password"
                className="input-base"
                value={restorePassword}
                onChange={(e) => setRestorePassword(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                New Vault Master Password
              </label>
              <input
                type="password"
                className="input-base"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Confirm New Master Password
              </label>
              <input
                type="password"
                className="input-base"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>
            <button className="btn btn-primary w-full py-2.5" disabled={loading}>
              {loading ? "Restoring backup..." : "Restore & Create Vault"}
            </button>
            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("main");
              }}
            >
              Back to Create Vault
            </button>
          </form>
        )}

        {status.initialized && mode === "main" && (
          <form onSubmit={handleUnlock} className="mt-5 space-y-3.5">
            <div className="text-center text-xs" style={{ color: "var(--text-secondary)" }}>
              {status.vaultName}
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Master Password
              </label>
              <div className="relative">
                <input
                  type={showPw ? "text" : "password"}
                  className="input-base pr-10"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter master password"
                  disabled={lockout > 0}
                  autoFocus
                  required
                />
                <button
                  type="button"
                  className="btn btn-ghost absolute right-1 top-1/2 -translate-y-1/2 p-1.5"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide password" : "Show password"}
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {lockout > 0 && (
              <div className="text-center text-xs font-medium" style={{ color: "var(--warning)" }}>
                Unlock throttled. Wait {lockout}s before trying again.
              </div>
            )}

            <button className="btn btn-primary w-full py-2.5" disabled={loading || lockout > 0}>
              <Lock className="h-4 w-4" />
              {loading ? "Unlocking..." : "Unlock Vault"}
            </button>

            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("recover");
              }}
            >
              <KeyRound className="h-3.5 w-3.5" />
              Forgot password? Use offline recovery key
            </button>
            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("shares");
              }}
            >
              Recover with Shamir shares
            </button>
          </form>
        )}

        {status.initialized && mode === "shares" && (
          <form onSubmit={handleRecoverShares} className="mt-5 space-y-3">
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Recovery Shares (one per line)
              </label>
              <textarea
                className="input-base min-h-[110px] font-mono text-[11px]"
                value={sharesInput}
                onChange={(e) => setSharesInput(e.target.value)}
                placeholder={"CREDORA-SHARE-v1...\nCREDORA-SHARE-v1...\nCREDORA-SHARE-v1..."}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                New Master Password
              </label>
              <input
                type="password"
                className="input-base"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Confirm New Password
              </label>
              <input
                type="password"
                className="input-base"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>
            <button className="btn btn-primary w-full py-2.5" disabled={loading || lockout > 0}>
              {loading ? "Reconstructing key..." : "Reconstruct & Reset Password"}
            </button>
            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("main");
              }}
            >
              Back to Unlock
            </button>
          </form>
        )}

        {status.initialized && mode === "recover" && (
          <form onSubmit={handleRecover} className="mt-5 space-y-3">
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Offline Recovery Key
              </label>
              <textarea
                className="input-base min-h-[70px] font-mono text-xs"
                value={recoveryInput}
                onChange={(e) => setRecoveryInput(e.target.value)}
                placeholder="XXXX-XXXX-XXXX-..."
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                New Master Password
              </label>
              <input
                type="password"
                className="input-base"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Confirm New Password
              </label>
              <input
                type="password"
                className="input-base"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>
            <button className="btn btn-primary w-full py-2.5" disabled={loading || lockout > 0}>
              {loading ? "Recovering..." : "Reset Password & Unlock"}
            </button>
            <button
              type="button"
              className="btn btn-ghost w-full text-xs"
              onClick={() => {
                setError(null);
                setMode("main");
              }}
            >
              Back to Unlock
            </button>
          </form>
        )}

        <div
          className="mt-6 border-t pt-3 text-center text-[11px]"
          style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
        >
          Local-only · No account required
        </div>
      </div>
    </div>
  );
}

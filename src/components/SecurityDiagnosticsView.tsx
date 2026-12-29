import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import {
  formatRelativeDate,
  type CcieReport,
  type SecurityOverview,
  type ShamirShareBundle,
  type ShareValidationResult,
} from "../types";

interface SecurityDiagnosticsViewProps {
  onStatusChanged: () => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
}

export function SecurityDiagnosticsView({
  onStatusChanged,
  onNotify,
}: SecurityDiagnosticsViewProps) {
  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [report, setReport] = useState<CcieReport | null>(null);
  const [running, setRunning] = useState(false);

  // Argon2id form
  const [memMiB, setMemMiB] = useState(64);
  const [iters, setIters] = useState(3);
  const [lanes, setLanes] = useState(4);
  const [kdfPw, setKdfPw] = useState("");

  // Shamir shares
  const [threshold, setThreshold] = useState(3);
  const [total, setTotal] = useState(5);
  const [sharePw, setSharePw] = useState("");
  const [generatedBundle, setGeneratedBundle] = useState<ShamirShareBundle | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [validateInput, setValidateInput] = useState("");
  const [validateResult, setValidateResult] = useState<ShareValidationResult | null>(null);

  // DPAPI
  const [dpapiPw, setDpapiPw] = useState("");

  const loadOverview = async () => {
    try {
      const ov = await api.getSecurityOverview();
      setOverview(ov);
      setMemMiB(Math.round(ov.memoryKib / 1024));
      setIters(ov.iterations);
      setLanes(ov.parallelism);
    } catch (err) {
      onNotify(String(err), "error");
    }
  };

  useEffect(() => {
    void loadOverview();
  }, []);

  async function handleRunCcie() {
    setRunning(true);
    try {
      const r = await api.runCcieDiagnostics();
      setReport(r);
      await loadOverview();
      onStatusChanged();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setRunning(false);
    }
  }

  async function handleUpgradeLegacy() {
    setRunning(true);
    try {
      const count = await api.upgradeLegacyRecords();
      onNotify(
        count > 0
          ? `Upgraded ${count} legacy record(s) to independent REKs.`
          : "All records already use independent REKs.",
        "success",
      );
      await handleRunCcie();
    } catch (err) {
      onNotify(String(err), "error");
    } finally {
      setRunning(false);
    }
  }

  async function handleUpdateKdf(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.updateArgon2Params(kdfPw, memMiB * 1024, iters, lanes);
      setKdfPw("");
      onNotify("Argon2id parameters updated and VEK re-wrapped.", "success");
      await loadOverview();
      onStatusChanged();
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleGenerateShares(e: React.FormEvent) {
    e.preventDefault();
    try {
      const bundle = await api.generateRecoveryShares(sharePw, threshold, total);
      setSharePw("");
      setGeneratedBundle(bundle);
      onNotify(`Generated ${bundle.threshold}-of-${bundle.total} recovery shares.`, "success");
      await loadOverview();
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleValidateShare() {
    if (!validateInput.trim()) return;
    try {
      const res = await api.validateRecoveryShare(validateInput);
      setValidateResult(res);
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  async function handleToggleDpapi(enable: boolean) {
    try {
      if (enable) {
        await api.enableDpapiBinding(dpapiPw);
        setDpapiPw("");
        onNotify("Optional Windows DPAPI binding enabled.", "success");
      } else {
        await api.disableDpapiBinding();
        onNotify("Windows DPAPI binding removed.", "info");
      }
      await loadOverview();
      onStatusChanged();
    } catch (err) {
      onNotify(String(err), "error");
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Security & CCIE Diagnostics</h2>
          <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
            Credora BLACKBOX Cryptographic Integrity Engine · zero secrets exposed
          </p>
        </div>
        <button className="btn btn-primary" onClick={handleRunCcie} disabled={running}>
          <RefreshCw className={`h-3.5 w-3.5 ${running ? "animate-spin" : ""}`} />
          {running ? "Verifying..." : "Run Integrity Check"}
        </button>
      </div>

      {/* Posture summary */}
      {overview && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="card p-3.5">
            <div className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              REK Coverage
            </div>
            <div className="tabular-nums mt-1 text-lg font-semibold">
              {overview.rekProtectedRecords}/{overview.totalRecords}
            </div>
          </div>
          <div className="card p-3.5">
            <div className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Merkle Root
            </div>
            <div className="mt-1 truncate font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
              {overview.merkleRootHex ? `${overview.merkleRootHex.slice(0, 14)}…` : "—"}
            </div>
          </div>
          <div className="card p-3.5">
            <div className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Argon2id
            </div>
            <div className="tabular-nums mt-1 font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
              {Math.round(overview.memoryKib / 1024)} MiB · t={overview.iterations} · p={overview.parallelism}
            </div>
          </div>
          <div className="card p-3.5">
            <div className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Last Backup
            </div>
            <div className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
              {overview.lastBackup ? formatRelativeDate(overview.lastBackup.createdAt) : "Never"}
            </div>
          </div>
        </div>
      )}

      {/* CCIE Report */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4" style={{ color: "var(--text-secondary)" }} />
            <h3 className="text-sm font-semibold">Integrity Verification (CCIE)</h3>
          </div>
          {overview && overview.legacyRecords > 0 && (
            <button className="btn btn-secondary py-1 text-xs" onClick={handleUpgradeLegacy} disabled={running}>
              <KeyRound className="h-3.5 w-3.5" />
              Upgrade {overview.legacyRecords} Legacy Record(s) to REK
            </button>
          )}
        </div>

        {!report ? (
          <div
            className="rounded-md border border-dashed px-4 py-5 text-center text-xs"
            style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
          >
            Click <strong>Run Integrity Check</strong> to verify envelopes, REK unwrapping, record AEAD tags, and the BLAKE3 Merkle root.
          </div>
        ) : (
          <div className="space-y-3">
            <div
              className="flex items-center justify-between rounded-md border px-3.5 py-2.5 text-xs"
              style={{
                borderColor:
                  report.overallStatus === "fail"
                    ? "var(--danger)"
                    : report.overallStatus === "warn"
                      ? "var(--warning)"
                      : "var(--success)",
                background:
                  report.overallStatus === "fail"
                    ? "var(--danger-soft)"
                    : report.overallStatus === "warn"
                      ? "var(--warning-soft)"
                      : "var(--success-soft)",
              }}
            >
              <span className="font-semibold uppercase tracking-wide">
                Status: {report.overallStatus}
              </span>
              <span className="font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Schema v{report.schemaVersion} · Envelope v{report.envelopeVersion}
              </span>
            </div>

            <div className="divide-y rounded-md border" style={{ borderColor: "var(--border)" }}>
              {report.checks.map((c) => (
                <div
                  key={c.id}
                  className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div className="flex items-start gap-2.5">
                    {c.status === "pass" ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--success)" }} />
                    ) : c.status === "warn" ? (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--warning)" }} />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 shrink-0" style={{ color: "var(--danger)" }} />
                    )}
                    <div>
                      <div className="font-medium">{c.name}</div>
                      <div className="mt-0.5" style={{ color: "var(--text-muted)" }}>
                        {c.detail}
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[10px] uppercase" style={{ color: "var(--text-muted)" }}>
                    {c.status}
                  </span>
                </div>
              ))}
            </div>

            <div className="space-y-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
              <div className="font-medium uppercase tracking-wider">Assumptions & Limitations</div>
              <ul className="list-disc space-y-0.5 pl-4">
                {report.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </div>

      {/* Shamir Threshold Recovery */}
      <div className="card p-5 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4" style={{ color: "var(--text-secondary)" }} />
            <h3 className="text-sm font-semibold">Shamir Threshold Recovery (Optional)</h3>
          </div>
          {overview?.shamirActiveSet && (
            <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
              Active: {overview.shamirActiveSet.threshold}-of-{overview.shamirActiveSet.total}
            </span>
          )}
        </div>

        <form onSubmit={handleGenerateShares} className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
          <select
            className="input-base"
            value={threshold}
            onChange={(e) => {
              const t = Number(e.target.value);
              setThreshold(t);
              if (total < t) setTotal(t);
            }}
            aria-label="Recovery threshold"
          >
            {[2, 3, 4, 5].map((k) => (
              <option key={k} value={k}>
                Threshold: {k}
              </option>
            ))}
          </select>
          <select
            className="input-base"
            value={total}
            onChange={(e) => setTotal(Number(e.target.value))}
            aria-label="Total shares"
          >
            {[3, 4, 5, 6, 7]
              .filter((n) => n >= threshold)
              .map((n) => (
                <option key={n} value={n}>
                  Total: {n} shares
                </option>
              ))}
          </select>
          <input
            type="password"
            className="input-base"
            placeholder="Master password"
            value={sharePw}
            onChange={(e) => setSharePw(e.target.value)}
            required
          />
          <button className="btn btn-secondary">Generate Shares</button>
        </form>

        {generatedBundle && (
          <div
            className="space-y-2 rounded-md border p-3.5"
            style={{ background: "var(--bg-surface-2)", borderColor: "var(--warning)" }}
          >
            <div className="text-xs font-medium" style={{ color: "var(--warning)" }}>
              Shown once — store each share separately offline. Any {generatedBundle.threshold} of {generatedBundle.total} can reset your master password.
            </div>
            {generatedBundle.shares.map((s, idx) => (
              <div key={idx} className="flex items-center gap-2">
                <span className="w-6 shrink-0 font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  #{idx + 1}
                </span>
                <input className="input-base flex-1 font-mono text-[11px]" readOnly value={s} />
                <button
                  type="button"
                  className="btn btn-secondary px-2 py-1 text-xs"
                  onClick={async () => {
                    await navigator.clipboard.writeText(s);
                    setCopiedIdx(idx);
                    window.setTimeout(() => setCopiedIdx(null), 1500);
                  }}
                >
                  {copiedIdx === idx ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="flex gap-2">
          <input
            className="input-base flex-1 font-mono text-xs"
            placeholder="Paste a CREDORA-SHARE-v1... string to validate checksum"
            value={validateInput}
            onChange={(e) => setValidateInput(e.target.value)}
          />
          <button type="button" className="btn btn-secondary" onClick={handleValidateShare}>
            Validate Share
          </button>
        </div>
        {validateResult && (
          <div
            className="text-xs"
            style={{ color: validateResult.valid ? "var(--success)" : "var(--danger)" }}
          >
            {validateResult.message}
          </div>
        )}
      </div>

      {/* Argon2id Configuration */}
      <form onSubmit={handleUpdateKdf} className="card p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4" style={{ color: "var(--text-secondary)" }} />
          <h3 className="text-sm font-semibold">Argon2id Parameters</h3>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
          <select
            className="input-base"
            value={memMiB}
            onChange={(e) => setMemMiB(Number(e.target.value))}
            aria-label="Argon2id memory"
          >
            {[32, 64, 128, 256].map((m) => (
              <option key={m} value={m}>
                Memory: {m} MiB
              </option>
            ))}
          </select>
          <select
            className="input-base"
            value={iters}
            onChange={(e) => setIters(Number(e.target.value))}
            aria-label="Argon2id iterations"
          >
            {[2, 3, 4, 5, 6].map((t) => (
              <option key={t} value={t}>
                Iterations: {t}
              </option>
            ))}
          </select>
          <select
            className="input-base"
            value={lanes}
            onChange={(e) => setLanes(Number(e.target.value))}
            aria-label="Argon2id parallelism"
          >
            {[1, 2, 4, 8].map((p) => (
              <option key={p} value={p}>
                Parallelism: {p}
              </option>
            ))}
          </select>
          <input
            type="password"
            className="input-base"
            placeholder="Master password"
            value={kdfPw}
            onChange={(e) => setKdfPw(e.target.value)}
            required
          />
        </div>
        <button className="btn btn-secondary">Re-wrap VEK With Parameters</button>
      </form>

      {/* Optional Windows DPAPI + PQC Readiness */}
      <div className="card space-y-3 p-5">
        <h3 className="text-sm font-semibold">Hardware Binding & Post-Quantum Readiness</h3>
        {overview?.dpapiAvailable && (
          <div className="flex flex-wrap items-center gap-2.5">
            {!overview.dpapiEnabled ? (
              <>
                <input
                  type="password"
                  className="input-base max-w-xs"
                  placeholder="Master password to enable DPAPI"
                  value={dpapiPw}
                  onChange={(e) => setDpapiPw(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={!dpapiPw}
                  onClick={() => void handleToggleDpapi(true)}
                >
                  Enable Optional DPAPI Binding
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleToggleDpapi(false)}
              >
                Disable DPAPI Binding
              </button>
            )}
          </div>
        )}
        <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
          {overview?.pqcStatus}
        </p>
      </div>
    </div>
  );
}

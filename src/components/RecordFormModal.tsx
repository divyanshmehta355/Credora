import { useEffect, useState } from "react";
import { Plus, Sparkles, Star, Trash2, X } from "lucide-react";
import {
  BUILTIN_PROVIDERS,
  ENVIRONMENTS,
  RECORD_TYPES,
  RECORD_TYPE_MAP,
  generateSecret,
  type Category,
  type CustomField,
  type CustomTemplate,
  type Project,
  type RecordDetail,
  type RecordType,
  type UpsertRecordInput,
} from "../types";
import { ServiceLogo } from "./ServiceLogo";

interface SecretRowState {
  id: string | null;
  label: string;
  kind: string;
  value: string;
  hasExisting: boolean;
  replaceExisting: boolean;
}

interface RecordFormModalProps {
  open: boolean;
  editing: RecordDetail | null;
  categories: Category[];
  projects: Project[];
  providers: string[];
  templates: CustomTemplate[];
  fetchFavicons: boolean;
  onClose: () => void;
  onSave: (input: UpsertRecordInput) => Promise<void>;
}

export function RecordFormModal({
  open,
  editing,
  categories,
  projects,
  providers,
  templates,
  fetchFavicons,
  onClose,
  onSave,
}: RecordFormModalProps) {
  const [recordType, setRecordType] = useState<RecordType>("api_key");
  const [name, setName] = useState("");
  const [provider, setProvider] = useState("");
  const [username, setUsername] = useState("");
  const [url, setUrl] = useState("");
  const [categoryId, setCategoryId] = useState("");
  const [projectId, setProjectId] = useState("");
  const [environment, setEnvironment] = useState("production");
  const [tagsText, setTagsText] = useState("");
  const [isFavorite, setIsFavorite] = useState(false);
  const [expiresAt, setExpiresAt] = useState("");
  const [secretRows, setSecretRows] = useState<SecretRowState[]>([]);
  const [customFields, setCustomFields] = useState<CustomField[]>([]);
  const [notes, setNotes] = useState("");
  const [replaceNotes, setReplaceNotes] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (editing) {
      setRecordType(editing.recordType);
      setName(editing.name);
      setProvider(editing.provider);
      setUsername(editing.username);
      setUrl(editing.url);
      setCategoryId(editing.categoryId ?? "");
      setProjectId(editing.projectId ?? "");
      setEnvironment(editing.environment);
      setTagsText(editing.tags.join(", "));
      setIsFavorite(editing.isFavorite);
      setExpiresAt(editing.expiresAt ? editing.expiresAt.slice(0, 10) : "");
      setSecretRows(
        editing.secretFields.map((f) => ({
          id: f.id,
          label: f.label,
          kind: f.kind,
          value: "",
          hasExisting: f.hasValue,
          replaceExisting: false,
        })),
      );
      setCustomFields(editing.customFields.map((c) => ({ ...c })));
      setNotes("");
      setReplaceNotes(!editing.hasNotes);
    } else {
      const defType: RecordType = "api_key";
      setRecordType(defType);
      setName("");
      setProvider("");
      setUsername("");
      setUrl("");
      setCategoryId("");
      setProjectId("");
      setEnvironment("production");
      setTagsText("");
      setIsFavorite(false);
      setExpiresAt("");
      setSecretRows(
        RECORD_TYPE_MAP[defType].defaultFields.map((f) => ({
          id: null,
          label: f.label,
          kind: f.kind,
          value: "",
          hasExisting: false,
          replaceExisting: true,
        })),
      );
      setCustomFields([]);
      setNotes("");
      setReplaceNotes(true);
    }
  }, [open, editing]);

  if (!open) return null;

  function applyRecordTypeDefaults(nextType: RecordType) {
    setRecordType(nextType);
    if (!editing) {
      setSecretRows(
        RECORD_TYPE_MAP[nextType].defaultFields.map((f) => ({
          id: null,
          label: f.label,
          kind: f.kind,
          value: "",
          hasExisting: false,
          replaceExisting: true,
        })),
      );
    }
  }

  function applyTemplate(templateId: string) {
    const tmpl = templates.find((t) => t.id === templateId);
    if (!tmpl) return;
    setRecordType(tmpl.recordType);
    setSecretRows(
      tmpl.fields.map((f) => ({
        id: null,
        label: f.label,
        kind: f.kind,
        value: "",
        hasExisting: false,
        replaceExisting: true,
      })),
    );
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!name.trim()) {
      setError("Name is required.");
      return;
    }
    const tags = tagsText
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    const input: UpsertRecordInput = {
      id: editing?.id ?? null,
      recordType,
      name: name.trim(),
      provider: provider.trim(),
      username: username.trim(),
      url: url.trim(),
      notes: replaceNotes ? notes : null,
      keepExistingNotes: Boolean(editing?.hasNotes && !replaceNotes),
      categoryId: categoryId || null,
      projectId: projectId || null,
      environment: environment.trim(),
      tags,
      isFavorite,
      expiresAt: expiresAt || null,
      secretFields: secretRows
        .filter((r) => r.label.trim().length > 0)
        .map((r) => ({
          id: r.id,
          label: r.label.trim(),
          value: r.replaceExisting || !r.hasExisting ? r.value : null,
          kind: r.kind,
          keepExisting: Boolean(editing && r.hasExisting && !r.replaceExisting),
        })),
      customFields: customFields.filter((c) => c.label.trim().length > 0),
    };

    setSaving(true);
    try {
      await onSave(input);
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  const allProviders = Array.from(new Set([...providers, ...BUILTIN_PROVIDERS])).sort((a, b) =>
    a.localeCompare(b),
  );

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="record-form-title"
    >
      <div className="card flex max-h-[90vh] w-full max-w-2xl flex-col shadow-xl">
        <div
          className="flex items-center justify-between border-b px-6 py-4"
          style={{ borderColor: "var(--border)" }}
        >
          <h2 id="record-form-title" className="text-lg font-semibold">
            {editing ? "Edit Credential" : "New Credential"}
          </h2>
          <button className="btn btn-ghost p-1.5" onClick={onClose} aria-label="Close modal">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 space-y-5 overflow-y-auto px-6 py-5">
          {error && (
            <div
              className="rounded-lg border px-3 py-2 text-xs"
              style={{
                background: "var(--danger-soft)",
                borderColor: "var(--danger)",
                color: "var(--danger)",
              }}
            >
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Record Type
              </label>
              <select
                className="input-base"
                value={recordType}
                onChange={(e) => applyRecordTypeDefaults(e.target.value as RecordType)}
              >
                {RECORD_TYPES.map((rt) => (
                  <option key={rt.type} value={rt.type}>
                    {rt.label}
                  </option>
                ))}
              </select>
            </div>

            {!editing && templates.length > 0 && (
              <div>
                <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                  Apply Custom Template
                </label>
                <select
                  className="input-base"
                  defaultValue=""
                  onChange={(e) => applyTemplate(e.target.value)}
                >
                  <option value="">— None —</option>
                  {templates.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Name *
              </label>
              <input
                className="input-base"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Production PostgreSQL, Stripe Live API Key"
                required
                autoFocus
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Provider / Service
              </label>
              <div className="flex items-center gap-2">
                <ServiceLogo
                  provider={provider}
                  url={url}
                  name={name}
                  fallbackColor={RECORD_TYPE_MAP[recordType].color}
                  size="md"
                  autoFetch={fetchFavicons}
                  debounceMs={500}
                />
                <input
                  className="input-base flex-1"
                  list="credora-providers"
                  value={provider}
                  onChange={(e) => setProvider(e.target.value)}
                  placeholder="Neon, AWS, GitHub..."
                />
              </div>
              <datalist id="credora-providers">
                {allProviders.map((p) => (
                  <option key={p} value={p} />
                ))}
              </datalist>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Username / Email
              </label>
              <input
                className="input-base"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin / dev@example.com"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Dashboard / Website URL
              </label>
              <input
                className="input-base"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://console.aws.amazon.com"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Environment
              </label>
              <input
                className="input-base"
                list="credora-envs"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                placeholder="production"
              />
              <datalist id="credora-envs">
                {ENVIRONMENTS.map((env) => (
                  <option key={env} value={env} />
                ))}
              </datalist>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Category
              </label>
              <select
                className="input-base"
                value={categoryId}
                onChange={(e) => setCategoryId(e.target.value)}
              >
                <option value="">Uncategorized</option>
                {categories.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Project
              </label>
              <select
                className="input-base"
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
              >
                <option value="">No Project</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Tags (comma-separated)
              </label>
              <input
                className="input-base"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="prod, backend, payments"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Optional Expiry Date
              </label>
              <input
                type="date"
                className="input-base"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
            </div>
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={isFavorite}
              onChange={(e) => setIsFavorite(e.target.checked)}
              className="h-4 w-4 accent-neutral-400"
            />
            <Star className="h-3.5 w-3.5 text-amber-400" />
            <span>Mark as favorite</span>
          </label>

          {/* Secret Fields */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Secret Fields (Encrypted)
              </h3>
              <button
                type="button"
                className="btn btn-secondary py-1 text-xs"
                onClick={() =>
                  setSecretRows((prev) => [
                    ...prev,
                    {
                      id: null,
                      label: "",
                      kind: "password",
                      value: "",
                      hasExisting: false,
                      replaceExisting: true,
                    },
                  ])
                }
              >
                <Plus className="h-3.5 w-3.5" />
                Add Secret Field
              </button>
            </div>

            {secretRows.map((row, idx) => (
              <div
                key={row.id ?? `new-${idx}`}
                className="rounded-lg border p-3 space-y-2"
                style={{ background: "var(--bg-surface-2)", borderColor: "var(--border)" }}
              >
                <div className="flex gap-2">
                  <input
                    className="input-base flex-1"
                    placeholder="Field label (e.g. API Key)"
                    value={row.label}
                    onChange={(e) =>
                      setSecretRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, label: e.target.value } : r)),
                      )
                    }
                  />
                  <select
                    className="input-base w-40"
                    value={row.kind}
                    onChange={(e) =>
                      setSecretRows((prev) =>
                        prev.map((r, i) => (i === idx ? { ...r, kind: e.target.value } : r)),
                      )
                    }
                  >
                    <option value="password">Password</option>
                    <option value="token">Token</option>
                    <option value="key">API Key</option>
                    <option value="connection_string">Connection URI</option>
                    <option value="multiline">Multiline / Key</option>
                    <option value="text">Text</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-ghost p-2"
                    aria-label="Remove secret field"
                    onClick={() => setSecretRows((prev) => prev.filter((_, i) => i !== idx))}
                  >
                    <Trash2 className="h-4 w-4 text-rose-400" />
                  </button>
                </div>

                {editing && row.hasExisting && !row.replaceExisting ? (
                  <div className="flex items-center justify-between text-xs" style={{ color: "var(--text-muted)" }}>
                    <span>•••••••••••• (existing secret preserved in vault)</span>
                    <button
                      type="button"
                      className="btn btn-secondary py-1 text-xs"
                      onClick={() =>
                        setSecretRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, replaceExisting: true } : r)),
                        )
                      }
                    >
                      Replace value
                    </button>
                  </div>
                ) : (
                  <div className="flex gap-2">
                    {row.kind === "multiline" ? (
                      <textarea
                        className="input-base min-h-[84px] flex-1 font-mono text-xs"
                        placeholder="Paste key, certificate, JSON, or .env content..."
                        value={row.value}
                        onChange={(e) =>
                          setSecretRows((prev) =>
                            prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                          )
                        }
                      />
                    ) : (
                      <input
                        type="password"
                        autoComplete="new-password"
                        className="input-base flex-1 font-mono text-xs"
                        placeholder="Enter secret value"
                        value={row.value}
                        onChange={(e) =>
                          setSecretRows((prev) =>
                            prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                          )
                        }
                      />
                    )}
                    {row.kind !== "multiline" && (
                      <button
                        type="button"
                        className="btn btn-secondary px-2.5 text-xs"
                        title="Generate random secret"
                        onClick={() =>
                          setSecretRows((prev) =>
                            prev.map((r, i) =>
                              i === idx ? { ...r, value: generateSecret(28) } : r,
                            ),
                          )
                        }
                      >
                        <Sparkles className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Custom Fields */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Custom Fields
              </h3>
              <button
                type="button"
                className="btn btn-secondary py-1 text-xs"
                onClick={() =>
                  setCustomFields((prev) => [
                    ...prev,
                    { id: crypto.randomUUID(), label: "", value: "" },
                  ])
                }
              >
                <Plus className="h-3.5 w-3.5" />
                Add Custom Field
              </button>
            </div>
            {customFields.map((cf, idx) => (
              <div key={cf.id} className="flex gap-2">
                <input
                  className="input-base flex-1"
                  placeholder="Label (e.g. Region, Host, Port)"
                  value={cf.label}
                  onChange={(e) =>
                    setCustomFields((prev) =>
                      prev.map((f, i) => (i === idx ? { ...f, label: e.target.value } : f)),
                    )
                  }
                />
                <input
                  className="input-base flex-1"
                  placeholder="Value"
                  value={cf.value}
                  onChange={(e) =>
                    setCustomFields((prev) =>
                      prev.map((f, i) => (i === idx ? { ...f, value: e.target.value } : f)),
                    )
                  }
                />
                <button
                  type="button"
                  className="btn btn-ghost p-2"
                  aria-label="Remove custom field"
                  onClick={() => setCustomFields((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 className="h-4 w-4 text-rose-400" />
                </button>
              </div>
            ))}
          </div>

          {/* Notes */}
          <div>
            <div className="mb-1 flex items-center justify-between">
              <label className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                Notes (Encrypted)
              </label>
              {editing?.hasNotes && !replaceNotes && (
                <button
                  type="button"
                  className="text-xs font-medium underline"
                  style={{ color: "var(--accent)" }}
                  onClick={() => setReplaceNotes(true)}
                >
                  Replace existing notes
                </button>
              )}
            </div>
            {editing?.hasNotes && !replaceNotes ? (
              <div
                className="rounded-lg border px-3 py-2 text-xs"
                style={{
                  background: "var(--bg-surface-2)",
                  borderColor: "var(--border)",
                  color: "var(--text-muted)",
                }}
              >
                Existing encrypted notes will be preserved unchanged.
              </div>
            ) : (
              <textarea
                className="input-base min-h-[90px] font-mono text-xs"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Additional context, rotation instructions, or secure note text..."
              />
            )}
          </div>
        </form>

        <div
          className="flex items-center justify-end gap-2 border-t px-6 py-4"
          style={{ borderColor: "var(--border)" }}
        >
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving}
            onClick={(e) => void handleSubmit(e as unknown as React.FormEvent)}
          >
            {saving ? "Encrypting & Saving..." : editing ? "Save Changes" : "Create Credential"}
          </button>
        </div>
      </div>
    </div>
  );
}

import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Archive,
  CalendarClock,
  Clock,
  Folder,
  FolderPlus,
  Globe,
  Hash,
  KeyRound,
  LayoutDashboard,
  Lock,
  Moon,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Star,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import { api } from "./api";
import {
  ENVIRONMENTS,
  RECORD_TYPES,
  RECORD_TYPE_MAP,
  formatRelativeDate,
  getExpiryState,
  type Category,
  type ClipboardStatus,
  type CustomProvider,
  type CustomTemplate,
  type DashboardStats,
  type Project,
  type RecordDetail,
  type RecordSummary,
  type RecordType,
  type SearchQuery,
  type Tag,
  type VaultStatus,
} from "./types";
import { VaultGate } from "./components/VaultGate";
import { RecordDetailPane } from "./components/RecordDetailPane";
import { RecordFormModal } from "./components/RecordFormModal";
import { ServiceLogo } from "./components/ServiceLogo";
import { BackupView } from "./components/BackupView";
import { SettingsView } from "./components/SettingsView";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { CredoraLogo } from "./components/CredoraLogo";
import { SecurityDiagnosticsView } from "./components/SecurityDiagnosticsView";

type NavView =
  | { kind: "dashboard" }
  | { kind: "records"; title: string; filter: SearchQuery }
  | { kind: "backup" }
  | { kind: "security" }
  | { kind: "settings" };

interface Toast {
  id: number;
  message: string;
  tone: "success" | "error" | "info";
}

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const saved = localStorage.getItem("credora-theme");
    return saved === "light" ? "light" : "dark";
  });
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [nav, setNav] = useState<NavView>({ kind: "dashboard" });
  const [searchText, setSearchText] = useState("");
  const [filterType, setFilterType] = useState<RecordType | "">("");
  const [filterEnv, setFilterEnv] = useState("");
  const [sortBy, setSortBy] = useState<"updated" | "created" | "name" | "provider" | "expiry">("updated");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [records, setRecords] = useState<RecordSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<RecordDetail | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);

  const [categories, setCategories] = useState<Category[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [tags, setTags] = useState<Tag[]>([]);
  const [providers, setProviders] = useState<string[]>([]);
  const [customProviders, setCustomProviders] = useState<CustomProvider[]>([]);
  const [customTemplates, setCustomTemplates] = useState<CustomTemplate[]>([]);

  const [formOpen, setFormOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<RecordDetail | null>(null);
  const [newCategoryName, setNewCategoryName] = useState("");
  const [showNewCat, setShowNewCat] = useState(false);
  const [newProjectName, setNewProjectName] = useState("");
  const [showNewProj, setShowNewProj] = useState(false);
  const [confirmMetaDelete, setConfirmMetaDelete] = useState<{
    kind: "category" | "project";
    id: string;
    name: string;
  } | null>(null);

  const [clipStatus, setClipStatus] = useState<ClipboardStatus>({ active: false, remainingSeconds: 0 });
  const [toasts, setToasts] = useState<Toast[]>([]);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const toastCounter = useRef(0);

  const notify = useCallback((message: string, tone: "success" | "error" | "info" = "info") => {
    const id = ++toastCounter.current;
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("credora-theme", theme);
  }, [theme]);

  const refreshStatus = useCallback(async () => {
    try {
      const st = await api.vaultStatus();
      setStatus(st);
    } catch (err) {
      notify(String(err), "error");
    }
  }, [notify]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  // Listen for backend auto-lock or tray Lock events.
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("vault-locked", () => {
      setSelectedId(null);
      setSelectedDetail(null);
      setRecords([]);
      setStats(null);
      setFormOpen(false);
      setEditingRecord(null);
      void refreshStatus();
      notify("Vault locked.", "info");
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, [refreshStatus, notify]);

  const loadMetadata = useCallback(async () => {
    if (!status?.unlocked) return;
    try {
      const [cats, projs, tgs, provs, cProvs, cTmpls, dash] = await Promise.all([
        api.listCategories(),
        api.listProjects(),
        api.listTags(),
        api.listProviders(),
        api.listCustomProviders(),
        api.listCustomTemplates(),
        api.dashboardStats(),
      ]);
      setCategories(cats);
      setProjects(projs);
      setTags(tgs);
      setProviders(provs);
      setCustomProviders(cProvs);
      setCustomTemplates(cTmpls);
      setStats(dash);
    } catch (err) {
      notify(String(err), "error");
    }
  }, [status?.unlocked, notify]);

  const loadRecords = useCallback(async () => {
    if (!status?.unlocked) return;
    const baseFilter: SearchQuery = nav.kind === "records" ? nav.filter : {};
    const query: SearchQuery = {
      ...baseFilter,
      text: searchText.trim() || baseFilter.text || null,
      recordType: (filterType || baseFilter.recordType || null) as RecordType | null,
      environment: filterEnv || baseFilter.environment || null,
      sortBy,
      sortDir,
    };
    try {
      const list = await api.listRecords(query);
      setRecords(list);
      setCheckedIds((prev) => prev.filter((id) => list.some((r) => r.id === id)));
    } catch (err) {
      notify(String(err), "error");
    }
  }, [status?.unlocked, nav, searchText, filterType, filterEnv, sortBy, sortDir, notify]);

  useEffect(() => {
    if (status?.unlocked) {
      void loadMetadata();
      void loadRecords();
    }
  }, [status?.unlocked, loadMetadata, loadRecords]);

  useEffect(() => {
    if (!status?.unlocked || !selectedId) {
      setSelectedDetail(null);
      return;
    }
    api
      .getRecordDetail(selectedId)
      .then(setSelectedDetail)
      .catch(() => {
        setSelectedId(null);
        setSelectedDetail(null);
      });
  }, [status?.unlocked, selectedId]);

  const refreshClipboard = useCallback(async () => {
    try {
      const cs = await api.clipboardStatus();
      setClipStatus(cs);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (!clipStatus.active) return;
    const t = window.setInterval(() => void refreshClipboard(), 1000);
    return () => window.clearInterval(t);
  }, [clipStatus.active, refreshClipboard]);

  // Activity ping for inactivity auto-lock (throttled to max once per 20s).
  useEffect(() => {
    if (!status?.unlocked) return;
    let last = Date.now();
    const ping = () => {
      if (Date.now() - last > 20_000) {
        last = Date.now();
        void api.recordActivity().catch(() => {});
      }
    };
    window.addEventListener("pointerdown", ping);
    window.addEventListener("keydown", ping);
    return () => {
      window.removeEventListener("pointerdown", ping);
      window.removeEventListener("keydown", ping);
    };
  }, [status?.unlocked]);

  const handleLock = useCallback(async () => {
    try {
      const st = await api.lockVault();
      setStatus(st);
      setSelectedId(null);
      setSelectedDetail(null);
      setRecords([]);
      setStats(null);
      setFormOpen(false);
      setEditingRecord(null);
      setCheckedIds([]);
    } catch (err) {
      notify(String(err), "error");
    }
  }, [notify]);

  // Keyboard shortcuts
  useEffect(() => {
    if (!status?.unlocked) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setEditingRecord(null);
        setFormOpen(true);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        void handleLock();
      } else if (e.key === "Escape" && formOpen) {
        setFormOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [status?.unlocked, formOpen, handleLock]);

  const openRecordsView = (title: string, filter: SearchQuery) => {
    setNav({ kind: "records", title, filter });
    setFilterType("");
    setFilterEnv("");
  };

  async function refreshAll() {
    await Promise.all([loadMetadata(), loadRecords()]);
    if (selectedId) {
      api.getRecordDetail(selectedId).then(setSelectedDetail).catch(() => setSelectedId(null));
    }
  }

  async function handleAddCategory(e: React.FormEvent) {
    e.preventDefault();
    if (!newCategoryName.trim()) return;
    try {
      await api.upsertCategory(null, newCategoryName.trim(), "#6366f1", "folder");
      setNewCategoryName("");
      setShowNewCat(false);
      void loadMetadata();
    } catch (err) {
      notify(String(err), "error");
    }
  }

  async function handleAddProject(e: React.FormEvent) {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    try {
      await api.upsertProject(null, newProjectName.trim(), "", "#0ea5e9");
      setNewProjectName("");
      setShowNewProj(false);
      void loadMetadata();
    } catch (err) {
      notify(String(err), "error");
    }
  }

  if (!status) {
    return (
      <div className="flex h-full items-center justify-center text-sm" style={{ color: "var(--text-muted)" }}>
        Initializing Credora...
      </div>
    );
  }

  if (!status.unlocked) {
    return (
      <>
        <VaultGate
          status={status}
          onUnlocked={(st) => {
            setStatus(st);
            setNav({ kind: "dashboard" });
          }}
          onNotify={notify}
        />
        <ToastStack toasts={toasts} />
      </>
    );
  }

  const navItemClass = (active: boolean) =>
    `flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-[13px] transition-colors cursor-pointer ${
      active ? "font-medium" : ""
    }`;

  return (
    <div className="flex h-full overflow-hidden">
      {/* Sidebar */}
      <aside
        className="flex w-60 shrink-0 flex-col border-r"
        style={{ background: "var(--bg-sidebar)", borderColor: "var(--border)" }}
      >
        <div className="flex items-center gap-2.5 border-b px-4 py-3.5" style={{ borderColor: "var(--border)" }}>
          <div
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border"
            style={{
              background: "var(--bg-app)",
              borderColor: "var(--border-strong)",
              color: "var(--text-primary)",
            }}
          >
            <CredoraLogo size={18} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-[13px] font-semibold tracking-tight">
              Credora <span className="font-mono text-[9px] font-medium uppercase tracking-widest" style={{ color: "var(--text-muted)" }}>BLACKBOX</span>
            </div>
            <div className="truncate text-[11px]" style={{ color: "var(--text-muted)" }}>
              {status.vaultName}
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-3 pb-4">
          {/* Core */}
          <div className="space-y-0.5">
            <button
              className={navItemClass(nav.kind === "dashboard")}
              style={{
                background: nav.kind === "dashboard" ? "var(--accent-soft)" : "transparent",
                color: nav.kind === "dashboard" ? "var(--accent)" : "var(--text-secondary)",
              }}
              onClick={() => setNav({ kind: "dashboard" })}
            >
              <span className="flex items-center gap-2">
                <LayoutDashboard className="h-4 w-4" /> Dashboard
              </span>
            </button>
            <button
              className={navItemClass(nav.kind === "records" && nav.title === "All Credentials")}
              style={{
                background:
                  nav.kind === "records" && nav.title === "All Credentials"
                    ? "var(--accent-soft)"
                    : "transparent",
                color:
                  nav.kind === "records" && nav.title === "All Credentials"
                    ? "var(--accent)"
                    : "var(--text-secondary)",
              }}
              onClick={() => openRecordsView("All Credentials", {})}
            >
              <span className="flex items-center gap-2">
                <KeyRound className="h-4 w-4" /> All Credentials
              </span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {stats?.totalRecords ?? 0}
              </span>
            </button>
            <button
              className={navItemClass(nav.kind === "records" && nav.title === "Favorites")}
              style={{
                background:
                  nav.kind === "records" && nav.title === "Favorites"
                    ? "var(--accent-soft)"
                    : "transparent",
                color:
                  nav.kind === "records" && nav.title === "Favorites"
                    ? "var(--accent)"
                    : "var(--text-secondary)",
              }}
              onClick={() => openRecordsView("Favorites", { favoritesOnly: true })}
            >
              <span className="flex items-center gap-2">
                <Star className="h-4 w-4" /> Favorites
              </span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {stats?.favoritesCount ?? 0}
              </span>
            </button>
            <button
              className={navItemClass(nav.kind === "records" && nav.title === "Recent")}
              style={{
                background:
                  nav.kind === "records" && nav.title === "Recent"
                    ? "var(--accent-soft)"
                    : "transparent",
                color:
                  nav.kind === "records" && nav.title === "Recent"
                    ? "var(--accent)"
                    : "var(--text-secondary)",
              }}
              onClick={() => openRecordsView("Recent", { recentOnly: true })}
            >
              <span className="flex items-center gap-2">
                <Clock className="h-4 w-4" /> Recent
              </span>
            </button>
            {((stats?.expiringSoonCount ?? 0) > 0 || (stats?.expiredCount ?? 0) > 0) && (
              <button
                className={navItemClass(nav.kind === "records" && nav.title === "Expiring Soon")}
                style={{ color: "var(--warning)" }}
                onClick={() => openRecordsView("Expiring Soon", { expiryFilter: "soon" })}
              >
                <span className="flex items-center gap-2">
                  <CalendarClock className="h-4 w-4" /> Expiring / Expired
                </span>
                <span className="text-[11px]">
                  {(stats?.expiringSoonCount ?? 0) + (stats?.expiredCount ?? 0)}
                </span>
              </button>
            )}
          </div>

          {/* Categories */}
          <div className="space-y-0.5">
            <div className="flex items-center justify-between px-2.5 pb-1">
              <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Categories
              </span>
              <button
                className="btn btn-ghost p-0.5"
                title="Add category"
                onClick={() => setShowNewCat((v) => !v)}
              >
                <Plus className="h-3.5 w-3.5" />
              </button>
            </div>
            {showNewCat && (
              <form onSubmit={handleAddCategory} className="mb-1 flex gap-1 px-1">
                <input
                  className="input-base py-1 text-xs"
                  placeholder="Category name"
                  value={newCategoryName}
                  onChange={(e) => setNewCategoryName(e.target.value)}
                  autoFocus
                />
                <button className="btn btn-primary px-2 py-1 text-xs">Add</button>
              </form>
            )}
            {categories.map((c) => {
              const active = nav.kind === "records" && nav.filter.categoryId === c.id;
              return (
                <div key={c.id} className="group flex items-center">
                  <button
                    className={navItemClass(active)}
                    style={{
                      background: active ? "var(--accent-soft)" : "transparent",
                      color: active ? "var(--accent)" : "var(--text-secondary)",
                    }}
                    onClick={() => openRecordsView(c.name, { categoryId: c.id })}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: c.color }} />
                      <span className="truncate">{c.name}</span>
                    </span>
                  </button>
                  <button
                    className="btn btn-ghost hidden p-1 group-hover:inline-flex"
                    aria-label={`Delete category ${c.name}`}
                    onClick={() => setConfirmMetaDelete({ kind: "category", id: c.id, name: c.name })}
                  >
                    <Trash2 className="h-3 w-3 text-rose-400" />
                  </button>
                </div>
              );
            })}
          </div>

          {/* Projects */}
          <div className="space-y-0.5">
            <div className="flex items-center justify-between px-2.5 pb-1">
              <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Projects
              </span>
              <button
                className="btn btn-ghost p-0.5"
                title="Add project"
                onClick={() => setShowNewProj((v) => !v)}
              >
                <FolderPlus className="h-3.5 w-3.5" />
              </button>
            </div>
            {showNewProj && (
              <form onSubmit={handleAddProject} className="mb-1 flex gap-1 px-1">
                <input
                  className="input-base py-1 text-xs"
                  placeholder="Project name"
                  value={newProjectName}
                  onChange={(e) => setNewProjectName(e.target.value)}
                  autoFocus
                />
                <button className="btn btn-primary px-2 py-1 text-xs">Add</button>
              </form>
            )}
            {projects.length === 0 ? (
              <div className="px-2.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                No projects yet
              </div>
            ) : (
              projects.map((p) => {
                const active = nav.kind === "records" && nav.filter.projectId === p.id;
                return (
                  <div key={p.id} className="group flex items-center">
                    <button
                      className={navItemClass(active)}
                      style={{
                        background: active ? "var(--accent-soft)" : "transparent",
                        color: active ? "var(--accent)" : "var(--text-secondary)",
                      }}
                      onClick={() => openRecordsView(p.name, { projectId: p.id })}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Folder className="h-3.5 w-3.5 shrink-0" style={{ color: p.color }} />
                        <span className="truncate">{p.name}</span>
                      </span>
                    </button>
                    <button
                      className="btn btn-ghost hidden p-1 group-hover:inline-flex"
                      aria-label={`Delete project ${p.name}`}
                      onClick={() => setConfirmMetaDelete({ kind: "project", id: p.id, name: p.name })}
                    >
                      <Trash2 className="h-3 w-3 text-rose-400" />
                    </button>
                  </div>
                );
              })
            )}
          </div>

          {/* Services / Providers */}
          {providers.length > 0 && (
            <div className="space-y-0.5">
              <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Services
              </div>
              {providers.slice(0, 10).map((prov) => {
                const active = nav.kind === "records" && nav.filter.provider === prov;
                return (
                  <button
                    key={prov}
                    className={navItemClass(active)}
                    style={{
                      background: active ? "var(--accent-soft)" : "transparent",
                      color: active ? "var(--accent)" : "var(--text-secondary)",
                    }}
                    onClick={() => openRecordsView(prov, { provider: prov })}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <Globe className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">{prov}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {/* Tags */}
          {tags.length > 0 && (
            <div className="space-y-1">
              <div className="px-2.5 text-[10px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                Tags
              </div>
              <div className="flex flex-wrap gap-1 px-2">
                {tags.slice(0, 14).map((t) => (
                  <button
                    key={t.id}
                    className="inline-flex cursor-pointer items-center gap-0.5 rounded-md border px-1.5 py-0.5 text-[11px]"
                    style={{
                      borderColor:
                        nav.kind === "records" && nav.filter.tag === t.name
                          ? "var(--accent)"
                          : "var(--border)",
                      color:
                        nav.kind === "records" && nav.filter.tag === t.name
                          ? "var(--accent)"
                          : "var(--text-secondary)",
                    }}
                    onClick={() => openRecordsView(`#${t.name}`, { tag: t.name })}
                  >
                    <Hash className="h-2.5 w-2.5" />
                    {t.name}
                  </button>
                ))}
              </div>
            </div>
          )}
        </nav>

        {/* Bottom nav */}
        <div className="space-y-0.5 border-t p-3" style={{ borderColor: "var(--border)" }}>
          <button
            className={navItemClass(nav.kind === "security")}
            style={{
              background: nav.kind === "security" ? "var(--accent-soft)" : "transparent",
              color: nav.kind === "security" ? "var(--accent)" : "var(--text-secondary)",
            }}
            onClick={() => setNav({ kind: "security" })}
          >
            <span className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4" /> Security & CCIE
            </span>
          </button>
          <button
            className={navItemClass(nav.kind === "backup")}
            style={{
              background: nav.kind === "backup" ? "var(--accent-soft)" : "transparent",
              color: nav.kind === "backup" ? "var(--accent)" : "var(--text-secondary)",
            }}
            onClick={() => setNav({ kind: "backup" })}
          >
            <span className="flex items-center gap-2">
              <Archive className="h-4 w-4" /> Backup & Export
            </span>
          </button>
          <button
            className={navItemClass(nav.kind === "settings")}
            style={{
              background: nav.kind === "settings" ? "var(--accent-soft)" : "transparent",
              color: nav.kind === "settings" ? "var(--accent)" : "var(--text-secondary)",
            }}
            onClick={() => setNav({ kind: "settings" })}
          >
            <span className="flex items-center gap-2">
              <Settings className="h-4 w-4" /> Settings
            </span>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar */}
        <header
          className="flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4"
          style={{ background: "var(--bg-surface)", borderColor: "var(--border)" }}
        >
          <div className="relative max-w-md flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              ref={searchInputRef}
              className="input-base py-1.5 pl-9 pr-14 text-xs"
              placeholder="Search credentials..."
              value={searchText}
              onChange={(e) => {
                setSearchText(e.target.value);
                if (nav.kind !== "records") {
                  openRecordsView("All Credentials", {});
                }
              }}
            />
            {searchText ? (
              <button
                className="btn btn-ghost absolute right-1 top-1/2 -translate-y-1/2 p-1"
                aria-label="Clear search"
                onClick={() => setSearchText("")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            ) : (
              <span className="kbd pointer-events-none absolute right-2 top-1/2 -translate-y-1/2">
                Ctrl K
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {clipStatus.active && (
              <button
                className="btn btn-secondary py-1 text-xs"
                style={{ borderColor: "var(--warning)", color: "var(--warning)" }}
                onClick={async () => {
                  await api.clearClipboardNow();
                  setClipStatus({ active: false, remainingSeconds: 0 });
                  notify("Clipboard cleared (best-effort).", "info");
                }}
              >
                Clipboard clears in {clipStatus.remainingSeconds}s · Clear now
              </button>
            )}
            <button
              className="btn btn-primary"
              onClick={() => {
                setEditingRecord(null);
                setFormOpen(true);
              }}
            >
              <Plus className="h-4 w-4" /> New Credential
            </button>
            <button
              className="btn btn-ghost p-2"
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              aria-label="Toggle theme"
              title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button
              className="btn btn-secondary"
              onClick={handleLock}
              title="Lock Vault (Ctrl+L)"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>Lock</span>
              <span className="kbd ml-0.5">Ctrl L</span>
            </button>
          </div>
        </header>

        {/* View body */}
        <main className="min-h-0 flex-1 overflow-hidden">
          {nav.kind === "dashboard" && (
            <div className="h-full overflow-y-auto p-6">
              <div className="mx-auto max-w-5xl space-y-6">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h1 className="text-2xl font-bold tracking-tight">Vault Dashboard</h1>
                  <div className="flex gap-2">
                    <button
                      className="btn btn-secondary"
                      onClick={() => setNav({ kind: "backup" })}
                    >
                      <Archive className="h-4 w-4" /> Create Backup
                    </button>
                    <button
                      className="btn btn-primary"
                      onClick={() => {
                        setEditingRecord(null);
                        setFormOpen(true);
                      }}
                    >
                      <Plus className="h-4 w-4" /> Add Credential
                    </button>
                  </div>
                </div>

                {/* Stats cards */}
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                  <StatCard
                    label="Credentials"
                    value={stats?.totalRecords ?? 0}
                    onClick={() => openRecordsView("All Credentials", {})}
                  />
                  <StatCard
                    label="Favorites"
                    value={stats?.favoritesCount ?? 0}
                    onClick={() => openRecordsView("Favorites", { favoritesOnly: true })}
                  />
                  <StatCard
                    label="Projects / Categories"
                    value={`${stats?.projectsCount ?? 0} / ${stats?.categoriesCount ?? 0}`}
                    onClick={() => openRecordsView("All Credentials", {})}
                  />
                  <StatCard
                    label="Last Backup"
                    value={status.lastBackupAt ? formatRelativeDate(status.lastBackupAt) : "None"}
                    color={status.lastBackupAt ? undefined : "var(--warning)"}
                    onClick={() => setNav({ kind: "backup" })}
                  />
                </div>

                {/* BLACKBOX security bar */}
                <button
                  className="card flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-left text-xs transition-colors hover:border-[var(--border-strong)]"
                  onClick={() => setNav({ kind: "security" })}
                >
                  <span className="flex items-center gap-2">
                    <ShieldCheck className="h-3.5 w-3.5" style={{ color: "var(--success)" }} />
                    <span className="font-medium">BLACKBOX Security</span>
                    {status.merkleRootShort && (
                      <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                        Root {status.merkleRootShort}…
                      </span>
                    )}
                    {status.dpapiEnabled && (
                      <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                        · DPAPI
                      </span>
                    )}
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>Run CCIE diagnostics →</span>
                </button>

                <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
                  {/* Recent */}
                  <div className="card p-5 lg:col-span-2">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold">Recent Credentials</h2>
                      <button
                        className="text-xs font-medium hover:underline"
                        style={{ color: "var(--accent)" }}
                        onClick={() => openRecordsView("All Credentials", {})}
                      >
                        View all
                      </button>
                    </div>
                    {!stats || stats.recentRecords.length === 0 ? (
                      <div className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                        No credentials stored yet. Click <strong>New Credential</strong> to encrypt your first record.
                      </div>
                    ) : (
                      <div className="mt-3 divide-y" style={{ borderColor: "var(--border)" }}>
                        {stats.recentRecords.map((rec) => {
                          const meta = RECORD_TYPE_MAP[rec.recordType];
                          return (
                            <button
                              key={rec.id}
                              className="flex w-full cursor-pointer items-center justify-between gap-3 py-2.5 text-left transition-opacity hover:opacity-80"
                              style={{ borderColor: "var(--border)" }}
                              onClick={() => {
                                openRecordsView("All Credentials", {});
                                setSelectedId(rec.id);
                              }}
                            >
                              <div className="flex min-w-0 items-center gap-3">
                                <ServiceLogo
                                  provider={rec.provider}
                                  url={rec.url}
                                  name={rec.name}
                                  fallbackColor={meta.color}
                                  size="md"
                                  autoFetch={status.settings.fetchFavicons}
                                />
                                <div className="min-w-0">
                                  <div className="truncate text-sm font-medium">{rec.name}</div>
                                  <div className="mt-0.5 truncate text-xs" style={{ color: "var(--text-muted)" }}>
                                    {rec.provider || meta.label}
                                    {rec.username ? ` · ${rec.username}` : ""}
                                  </div>
                                </div>
                              </div>
                              <span className="shrink-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                                {formatRelativeDate(rec.updatedAt)}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Breakdown */}
                  <div className="card p-5">
                    <h2 className="text-sm font-semibold">By Record Type</h2>
                    {!stats || stats.byType.length === 0 ? (
                      <p className="mt-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                        No data yet
                      </p>
                    ) : (
                      <div className="mt-3 space-y-2.5">
                        {stats.byType.map(({ recordType, count }) => {
                          const meta = RECORD_TYPE_MAP[recordType];
                          const pct = Math.max(6, Math.round((count / Math.max(1, stats.totalRecords)) * 100));
                          return (
                            <button
                              key={recordType}
                              className="group block w-full cursor-pointer text-left"
                              onClick={() =>
                                openRecordsView(meta.label, { recordType })
                              }
                            >
                              <div className="flex items-center justify-between text-xs">
                                <span className="transition-colors group-hover:text-[var(--text-primary)]" style={{ color: "var(--text-secondary)" }}>
                                  {meta.shortLabel}
                                </span>
                                <span className="tabular-nums font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  {count}
                                </span>
                              </div>
                              <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full" style={{ background: "var(--bg-surface-2)" }}>
                                <div
                                  className="h-full rounded-full transition-opacity group-hover:opacity-100"
                                  style={{ width: `${pct}%`, background: "var(--text-secondary)", opacity: 0.7 }}
                                />
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {nav.kind === "records" && (
            <div className="flex h-full">
              {/* Record List Column */}
              <div
                className="flex w-96 shrink-0 flex-col border-r"
                style={{ borderColor: "var(--border)", background: "var(--bg-app)" }}
              >
                <div className="space-y-2 border-b p-3.5" style={{ borderColor: "var(--border)" }}>
                  <div className="flex items-center justify-between">
                    <h2 className="truncate text-sm font-semibold">{nav.title}</h2>
                    <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {records.length} record{records.length === 1 ? "" : "s"}
                    </span>
                  </div>
                  <div className="flex gap-1.5">
                    <select
                      className="input-base py-1 text-xs"
                      value={filterType}
                      onChange={(e) => setFilterType(e.target.value as RecordType | "")}
                      aria-label="Filter by record type"
                    >
                      <option value="">All types</option>
                      {RECORD_TYPES.map((rt) => (
                        <option key={rt.type} value={rt.type}>
                          {rt.shortLabel}
                        </option>
                      ))}
                    </select>
                    <select
                      className="input-base py-1 text-xs"
                      value={filterEnv}
                      onChange={(e) => setFilterEnv(e.target.value)}
                      aria-label="Filter by environment"
                    >
                      <option value="">All envs</option>
                      {ENVIRONMENTS.map((env) => (
                        <option key={env} value={env}>
                          {env}
                        </option>
                      ))}
                    </select>
                    <select
                      className="input-base py-1 text-xs"
                      value={sortBy}
                      onChange={(e) =>
                        setSortBy(e.target.value as "updated" | "created" | "name" | "provider" | "expiry")
                      }
                    >
                      <option value="updated">Sort: Updated</option>
                      <option value="name">Sort: Name</option>
                      <option value="provider">Sort: Provider</option>
                      <option value="created">Sort: Created</option>
                      <option value="expiry">Sort: Expiry</option>
                    </select>
                    <button
                      className="btn btn-secondary px-2 py-1 text-xs"
                      onClick={() => setSortDir((d) => (d === "asc" ? "desc" : "asc"))}
                      title="Toggle sort direction"
                    >
                      {sortDir === "asc" ? "↑" : "↓"}
                    </button>
                  </div>
                  {checkedIds.length > 0 && (
                    <div
                      className="flex items-center justify-between rounded-md px-2.5 py-1.5 text-xs"
                      style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                    >
                      <span>{checkedIds.length} selected</span>
                      <div className="flex gap-2">
                        <button
                          className="underline"
                          onClick={() => setNav({ kind: "backup" })}
                        >
                          Export...
                        </button>
                        <button className="underline" onClick={() => setCheckedIds([])}>
                          Clear
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex-1 overflow-y-auto p-2 space-y-1">
                  {records.length === 0 ? (
                    <div className="px-4 py-12 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                      No matching credentials found.
                    </div>
                  ) : (
                    records.map((rec) => {
                      const meta = RECORD_TYPE_MAP[rec.recordType];
                      const active = rec.id === selectedId;
                      const exp = getExpiryState(rec.expiresAt);
                      const checked = checkedIds.includes(rec.id);
                      return (
                        <div
                          key={rec.id}
                          className="flex items-start gap-2 rounded-lg border px-2.5 py-2.5 transition-colors cursor-pointer"
                          style={{
                            background: active ? "var(--bg-surface)" : "transparent",
                            borderColor: active ? "var(--accent)" : "transparent",
                          }}
                          onClick={() => setSelectedId(rec.id)}
                        >
                          <input
                            type="checkbox"
                            className="mt-1 h-3.5 w-3.5 accent-neutral-400"
                            checked={checked}
                            onClick={(e) => e.stopPropagation()}
                            onChange={(e) => {
                              setCheckedIds((prev) =>
                                e.target.checked
                                  ? [...prev, rec.id]
                                  : prev.filter((id) => id !== rec.id),
                              );
                            }}
                            aria-label={`Select ${rec.name}`}
                          />
                          <ServiceLogo
                            provider={rec.provider}
                            url={rec.url}
                            name={rec.name}
                            fallbackColor={meta.color}
                            size="md"
                            autoFetch={status.settings.fetchFavicons}
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate text-sm font-medium">{rec.name}</span>
                              {rec.isFavorite && (
                                <Star className="h-3.5 w-3.5 shrink-0" fill="#f59e0b" color="#f59e0b" />
                              )}
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                              <span className="truncate">{rec.provider || meta.shortLabel}</span>
                              {rec.environment && <span>· {rec.environment}</span>}
                              {exp === "expired" && (
                                <span style={{ color: "var(--danger)" }}>· Expired</span>
                              )}
                              {exp === "soon" && (
                                <span style={{ color: "var(--warning)" }}>· Expiring</span>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Detail Pane */}
              <div className="min-w-0 flex-1" style={{ background: "var(--bg-surface)" }}>
                {selectedDetail ? (
                  <RecordDetailPane
                    record={selectedDetail}
                    categories={categories}
                    projects={projects}
                    revealTimeoutSeconds={status.settings.revealTimeoutSeconds}
                    clipboardClearSeconds={status.settings.clipboardClearSeconds}
                    fetchFavicons={status.settings.fetchFavicons}
                    onEdit={() => {
                      setEditingRecord(selectedDetail);
                      setFormOpen(true);
                    }}
                    onDeleted={() => {
                      setSelectedId(null);
                      setSelectedDetail(null);
                      void refreshAll();
                    }}
                    onToggleFavorite={async (next) => {
                      await api.toggleFavorite(selectedDetail.id, next);
                      void refreshAll();
                    }}
                    onRefresh={() => void refreshAll()}
                    onNotify={notify}
                    onCopied={() => void refreshClipboard()}
                  />
                ) : (
                  <div className="flex h-full flex-col items-center justify-center p-6 text-center" style={{ color: "var(--text-muted)" }}>
                    <KeyRound className="h-10 w-10 opacity-30" />
                    <p className="mt-3 text-sm">Select a credential to inspect its metadata</p>
                    <p className="mt-1 text-xs">
                      Secrets remain masked and are never decrypted into the UI until you click Reveal.
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

          {nav.kind === "security" && (
            <div className="h-full overflow-y-auto">
              <SecurityDiagnosticsView
                onStatusChanged={() => void refreshStatus()}
                onNotify={notify}
              />
            </div>
          )}

          {nav.kind === "backup" && (
            <div className="h-full overflow-y-auto">
              <BackupView
                selectedRecordIds={checkedIds}
                totalRecords={stats?.totalRecords ?? 0}
                onVaultDataChanged={() => void refreshAll()}
                onNotify={notify}
              />
            </div>
          )}

          {nav.kind === "settings" && (
            <div className="h-full overflow-y-auto">
              <SettingsView
                status={status}
                customProviders={customProviders}
                customTemplates={customTemplates}
                onStatusUpdated={setStatus}
                onMetaChanged={() => void loadMetadata()}
                onNotify={notify}
              />
            </div>
          )}
        </main>
      </div>

      <RecordFormModal
        open={formOpen}
        editing={editingRecord}
        categories={categories}
        projects={projects}
        providers={providers}
        templates={customTemplates}
        fetchFavicons={status.settings.fetchFavicons}
        onClose={() => setFormOpen(false)}
        onSave={async (input) => {
          const saved = await api.upsertRecord(input);
          notify(editingRecord ? "Credential updated." : "Credential encrypted & saved.", "success");
          setSelectedId(saved.id);
          await refreshAll();
          if (nav.kind === "dashboard") {
            openRecordsView("All Credentials", {});
          }
        }}
      />

      <ConfirmDialog
        open={confirmMetaDelete !== null}
        title={`Delete ${confirmMetaDelete?.kind === "category" ? "Category" : "Project"}?`}
        message={`Delete "${confirmMetaDelete?.name}"? Credentials assigned to it will NOT be deleted — they will simply be unassigned.`}
        confirmLabel="Delete"
        onCancel={() => setConfirmMetaDelete(null)}
        onConfirm={async () => {
          const target = confirmMetaDelete;
          setConfirmMetaDelete(null);
          if (!target) return;
          if (target.kind === "category") {
            await api.deleteCategory(target.id);
          } else {
            await api.deleteProject(target.id);
          }
          if (nav.kind === "records") setNav({ kind: "dashboard" });
          void refreshAll();
        }}
      />

      <ToastStack toasts={toasts} />
    </div>
  );
}

function StatCard({
  label,
  value,
  color,
  onClick,
}: {
  label: string;
  value: number | string;
  color?: string;
  onClick: () => void;
}) {
  return (
    <button
      className="card cursor-pointer px-4 py-3.5 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-surface-2)]"
      onClick={onClick}
    >
      <div className="text-[11px] font-medium uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
        {label}
      </div>
      <div
        className="tabular-nums mt-1.5 text-2xl font-semibold tracking-tight"
        style={{ color: color ?? "var(--text-primary)" }}
      >
        {value}
      </div>
    </button>
  );
}

function ToastStack({ toasts }: { toasts: Toast[] }) {
  if (toasts.length === 0) return null;
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="card pointer-events-auto max-w-sm border px-3.5 py-2.5 text-xs shadow-lg"
          style={{
            borderColor:
              t.tone === "error"
                ? "var(--danger)"
                : t.tone === "success"
                  ? "var(--success)"
                  : "var(--border-strong)",
          }}
        >
          {t.message}
        </div>
      ))}
    </div>
  );
}

export default App;

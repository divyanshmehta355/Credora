import { useEffect, useState, type ReactNode } from "react";
import { api } from "../api";

// In-memory cache & inflight deduplication so lists sharing a provider only fetch once per session.
const faviconMemCache = new Map<string, string | null>();
const faviconInflight = new Map<string, Promise<string | null>>();

function getFaviconCacheKey(provider?: string, url?: string, name?: string): string {
  return `${(provider ?? "").trim().toLowerCase()}|${(url ?? "").trim().toLowerCase()}|${(name ?? "").trim().toLowerCase()}`;
}

function loadDynamicFavicon(provider: string, url: string, name: string): Promise<string | null> {
  const key = getFaviconCacheKey(provider, url, name);
  if (faviconMemCache.has(key)) {
    return Promise.resolve(faviconMemCache.get(key) ?? null);
  }
  const existing = faviconInflight.get(key);
  if (existing) return existing;

  const p = api
    .fetchFavicon(provider, url, name)
    .then((res) => {
      faviconMemCache.set(key, res);
      faviconInflight.delete(key);
      return res;
    })
    .catch(() => {
      faviconMemCache.set(key, null);
      faviconInflight.delete(key);
      return null;
    });
  faviconInflight.set(key, p);
  return p;
}

interface BrandEntry {
  key: string;
  bg: string;
  fg: string;
  patterns: RegExp[];
  icon: ReactNode;
}

// ponytail: curated offline inline SVGs (~20 dev services) so saving credentials never phones home
// or violates Credora's local-only CSP. Add entries here or opt-in favicon caching if needed later.
const BRANDS: BrandEntry[] = [
  {
    key: "neon",
    bg: "#0b1113",
    fg: "#00e599",
    patterns: [/\bneon\b/i, /(^|\.)neon\.tech$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" aria-hidden="true">
        <path
          d="M4 5.5A1.5 1.5 0 0 1 5.5 4h13A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-2.55 1.07L13 15.2V19a1 1 0 0 1-1 1H5.5A1.5 1.5 0 0 1 4 18.5v-13Z"
          stroke="#00e599"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path
          d="M8.2 15.6V8.4l7.6 7.4V8.4"
          stroke="#00e599"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
  {
    key: "github",
    bg: "#181d25",
    fg: "#ffffff",
    patterns: [/\bgithub\b/i, /(^|\.)github\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M12 2a10 10 0 0 0-3.16 19.49c.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.18-3.37-1.18-.45-1.15-1.11-1.46-1.11-1.46-.91-.62.07-.61.07-.61 1 .07 1.53 1.03 1.53 1.03.9 1.53 2.34 1.09 2.91.83.09-.65.35-1.09.63-1.34-2.22-.25-4.55-1.11-4.55-4.94 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.65 0 0 .84-.27 2.75 1.02a9.5 9.5 0 0 1 5 0c1.91-1.29 2.75-1.02 2.75-1.02.55 1.38.2 2.4.1 2.65.64.7 1.03 1.59 1.03 2.68 0 3.84-2.34 4.69-4.57 4.94.36.31.68.92.68 1.85V21c0 .27.18.58.69.48A10 10 0 0 0 12 2Z" />
      </svg>
    ),
  },
  {
    key: "gitlab",
    bg: "#261a2e",
    fg: "#fc6d26",
    patterns: [/\bgitlab\b/i, /(^|\.)gitlab\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M12 21 3 14.3 5.7 5.5c.2-.6 1-.6 1.2 0L9 11h6l2.1-5.5c.2-.6 1-.6 1.2 0L21 14.3 12 21Z" />
      </svg>
    ),
  },
  {
    key: "supabase",
    bg: "#0e1f18",
    fg: "#3ecf8e",
    patterns: [/\bsupabase\b/i, /(^|\.)supabase\.(co|com)$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M13.5 2 4 14h7l-.5 8L20 10h-7l.5-8Z" />
      </svg>
    ),
  },
  {
    key: "aws",
    bg: "#1f2933",
    fg: "#ff9900",
    patterns: [/\baws\b/i, /amazon web services/i, /(^|\.)amazonaws\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" aria-hidden="true">
        <path d="M4 15.5c4.5 3.2 11.5 3.2 16 0" stroke="#ff9900" strokeWidth="2.2" strokeLinecap="round" />
        <path d="M17.5 14.8 20.5 15l-.7 3" stroke="#ff9900" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        <text x="12" y="12" textAnchor="middle" fill="#fff" fontSize="8" fontWeight="700" fontFamily="sans-serif">aws</text>
      </svg>
    ),
  },
  {
    key: "azure",
    bg: "#0f2238",
    fg: "#38bdf8",
    patterns: [/\bazure\b/i, /(^|\.)azure\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M13.2 3 5.5 17h4.2L13 10.6 15.8 16H11l-1.7 3H20L13.2 3Z" />
      </svg>
    ),
  },
  {
    key: "gcp",
    bg: "#1b2434",
    fg: "#60a5fa",
    patterns: [/\bgoogle cloud\b/i, /\bgcp\b/i, /cloud\.google\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" aria-hidden="true">
        <path d="M7 18h10a4 4 0 0 0 .8-7.9A5.5 5.5 0 0 0 7.2 8.7 3.7 3.7 0 0 0 7 18Z" stroke="#60a5fa" strokeWidth="2" strokeLinejoin="round" />
      </svg>
    ),
  },
  {
    key: "cloudflare",
    bg: "#261b12",
    fg: "#f38020",
    patterns: [/\bcloudflare\b/i, /(^|\.)cloudflare\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M6.5 17h11.3a3.2 3.2 0 0 0 .4-6.4A5 5 0 0 0 8.5 9.2 3.8 3.8 0 0 0 6.5 17Z" />
      </svg>
    ),
  },
  {
    key: "vercel",
    bg: "#0b0b0c",
    fg: "#ffffff",
    patterns: [/\bvercel\b/i, /(^|\.)vercel\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-1/2 w-1/2" fill="currentColor" aria-hidden="true">
        <path d="M12 4 21 19H3L12 4Z" />
      </svg>
    ),
  },
  {
    key: "stripe",
    bg: "#1f1b3f",
    fg: "#635bff",
    patterns: [/\bstripe\b/i, /(^|\.)stripe\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" aria-hidden="true">
        <path d="M15.8 7.5c-1.1-.8-2.6-1.1-4.1-1.1-2.5 0-4.2 1.2-4.2 3 0 3.4 6.5 2.1 6.5 5 0 1.2-1 1.9-2.8 1.9-1.6 0-3-.5-4.1-1.3" stroke="#8b85ff" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    key: "openai",
    bg: "#131718",
    fg: "#f8fafc",
    patterns: [/\bopenai\b/i, /(^|\.)openai\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
        <circle cx="12" cy="12" r="3.2" />
        <path d="M12 3.5v4M12 16.5v4M4.6 7.8l3.5 2M15.9 14.2l3.5 2M19.4 7.8l-3.5 2M8.1 14.2l-3.5 2" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    key: "postgresql",
    bg: "#162438",
    fg: "#60a5fa",
    patterns: [/\bpostgres(ql)?\b/i, /\bpg\b/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="#60a5fa" strokeWidth="2" aria-hidden="true">
        <ellipse cx="12" cy="6.5" rx="7" ry="3" />
        <path d="M5 6.5v11c0 1.66 3.13 3 7 3s7-1.34 7-3v-11" />
        <path d="M5 12c0 1.66 3.13 3 7 3s7-1.34 7-3" />
      </svg>
    ),
  },
  {
    key: "mongodb",
    bg: "#102418",
    fg: "#00ed64",
    patterns: [/\bmongo(db)?\b/i, /(^|\.)mongodb\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M12 2.5C9 6.6 7.5 9.8 7.5 13c0 3.2 2 5.7 4 6.7V22h1v-2.3c2-1 4-3.5 4-6.7 0-3.2-1.5-6.4-4.5-10.5Z" />
      </svg>
    ),
  },
  {
    key: "redis",
    bg: "#2d1414",
    fg: "#ff4438",
    patterns: [/\bredis\b/i, /(^|\.)redis\.(io|com)$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
        <path d="m12 4 8 4-8 4-8-4 8-4Z" strokeLinejoin="round" />
        <path d="m4 12 8 4 8-4M4 16l8 4 8-4" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    ),
  },
  {
    key: "docker",
    bg: "#10263b",
    fg: "#2496ed",
    patterns: [/\bdocker\b/i, /(^|\.)docker\.(com|io)$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M4 12h3V9H4v3Zm4 0h3V9H8v3Zm4 0h3V9h-3v3Zm0-4h3V5h-3v3ZM3 13c0 4 2.8 6 7 6 4.7 0 8.5-2 9.8-6 .9.1 1.7-.2 2.2-.8-.7-.5-1.6-.6-2.4-.3-.3-.9-1-1.5-1.8-1.9-.5.8-.5 1.9 0 2.7H3V13Z" />
      </svg>
    ),
  },
  {
    key: "digitalocean",
    bg: "#0e223d",
    fg: "#0080ff",
    patterns: [/\bdigitalocean\b/i, /(^|\.)digitalocean\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="currentColor" strokeWidth="2.6" aria-hidden="true">
        <path d="M12 19a7 7 0 1 1 7-7" strokeLinecap="round" />
        <rect x="8.5" y="15.5" width="3.5" height="3.5" fill="currentColor" stroke="none" />
      </svg>
    ),
  },
  {
    key: "firebase",
    bg: "#281e0f",
    fg: "#ffca28",
    patterns: [/\bfirebase\b/i, /(^|\.)firebase\.google\.com$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="currentColor" aria-hidden="true">
        <path d="M6.5 18 9 5.5 12.2 11l3.6-4.5L17.5 18 12 21l-5.5-3Z" />
      </svg>
    ),
  },
  {
    key: "railway",
    bg: "#171124",
    fg: "#e5e7eb",
    patterns: [/\brailway\b/i, /(^|\.)railway\.(app|com)$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
        <rect x="6" y="4" width="12" height="12" rx="3" />
        <path d="m8 20 2-4M16 20l-2-4M9 12h6" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    key: "sentry",
    bg: "#23192f",
    fg: "#a78bfa",
    patterns: [/\bsentry\b/i, /(^|\.)sentry\.io$/i],
    icon: (
      <svg viewBox="0 0 24 24" className="h-3/5 w-3/5" fill="none" stroke="currentColor" strokeWidth="2.1" aria-hidden="true">
        <path d="M12 4 4 18h4a4 4 0 0 1 4-4v4h8L12 4Z" strokeLinejoin="round" />
      </svg>
    ),
  },
];

function extractHost(url?: string): string {
  if (!url) return "";
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return "";
  }
}

export function resolveServiceLogoKey(provider?: string, url?: string, name?: string): string | null {
  const host = extractHost(url);
  const candidates = [provider ?? "", host, name ?? ""];
  for (const text of candidates) {
    const t = text.trim();
    if (!t) continue;
    for (const brand of BRANDS) {
      if (brand.patterns.some((re) => re.test(t))) {
        return brand.key;
      }
    }
  }
  return null;
}

function getInitials(provider?: string, name?: string): string {
  const src = (provider || name || "?").trim();
  const parts = src.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return src.slice(0, 2).toUpperCase();
}

export function ServiceLogo({
  provider,
  url,
  name,
  fallbackColor = "#6366f1",
  size = "md",
  autoFetch = true,
  debounceMs = 0,
}: {
  provider?: string;
  url?: string;
  name?: string;
  fallbackColor?: string;
  size?: "sm" | "md" | "lg";
  autoFetch?: boolean;
  debounceMs?: number;
}) {
  const p = provider ?? "";
  const u = url ?? "";
  const n = name ?? "";
  const cacheKey = getFaviconCacheKey(p, u, n);
  const [fetchedUri, setFetchedUri] = useState<string | null>(() =>
    autoFetch ? (faviconMemCache.get(cacheKey) ?? null) : null,
  );
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
    if (!autoFetch || (!p.trim() && !u.trim() && !n.trim())) {
      setFetchedUri(null);
      return;
    }
    if (faviconMemCache.has(cacheKey)) {
      setFetchedUri(faviconMemCache.get(cacheKey) ?? null);
      return;
    }
    let cancelled = false;
    const run = () => {
      void loadDynamicFavicon(p, u, n).then((res) => {
        if (!cancelled) setFetchedUri(res);
      });
    };
    const timer = debounceMs > 0 ? window.setTimeout(run, debounceMs) : 0;
    if (debounceMs <= 0) run();
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
    };
  }, [autoFetch, cacheKey, debounceMs, n, p, u]);

  const key = resolveServiceLogoKey(provider, url, name);
  const brand = key ? BRANDS.find((b) => b.key === key) : undefined;
  const dim =
    size === "sm" ? "h-6 w-6 rounded-md text-[10px]" : size === "lg" ? "h-11 w-11 rounded-xl text-sm" : "h-8 w-8 rounded-lg text-[11px]";

  if (fetchedUri && !imgFailed) {
    return (
      <div
        className={`flex shrink-0 items-center justify-center overflow-hidden border border-white/10 ${dim}`}
        style={{ background: brand?.bg ?? "var(--bg-surface-2)" }}
        title={p || u || n}
      >
        <img
          src={fetchedUri}
          alt=""
          className="h-3/4 w-3/4 object-contain"
          onError={() => setImgFailed(true)}
        />
      </div>
    );
  }

  if (brand) {
    return (
      <div
        className={`flex shrink-0 items-center justify-center border border-white/10 ${dim}`}
        style={{ background: brand.bg, color: brand.fg }}
        title={brand.key}
      >
        {brand.icon}
      </div>
    );
  }

  return (
    <div
      className={`flex shrink-0 items-center justify-center font-semibold ${dim}`}
      style={{ background: `${fallbackColor}22`, color: fallbackColor }}
      aria-hidden="true"
    >
      {getInitials(provider, name)}
    </div>
  );
}

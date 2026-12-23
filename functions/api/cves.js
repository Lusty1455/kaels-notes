// Cloudflare Pages Function: hybrid live CVE / vulnerability advisory feed.
// Sources: CISA KEV catalog + GitHub Security Advisories (reviewed).
// All dynamic values are normalized server-side; no HTML is ever emitted.

const CACHE_KEY = "https://cache.internal/api/cves/v1";
const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const GHSA_URL = "https://api.github.com/advisories?type=reviewed&per_page=40";

const FETCH_TIMEOUT_MS = 8000;
const KEV_LIMIT = 60;
const MAX_SUMMARY = 280;
const MAX_CWES = 3;

const CC_FULL = "public, max-age=300, s-maxage=900, stale-while-revalidate=3600";
const CC_DEGRADED = "public, max-age=60, s-maxage=120";

const SEVERITIES = new Set(["critical", "high", "medium", "low"]);

/* ------------------------------------------------------------------ utils */

function jsonResponse(body, status, cacheControl) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": cacheControl,
    },
  });
}

/** Strip markdown / HTML noise and clamp to MAX_SUMMARY chars (plain text). */
function plainText(input, max = MAX_SUMMARY) {
  if (typeof input !== "string") return "";
  let s = input;
  s = s.replace(/```[\s\S]*?```/g, " "); // fenced code blocks
  s = s.replace(/`([^`]*)`/g, "$1"); // inline code
  s = s.replace(/!\[[^\]]*\]\([^)]*\)/g, " "); // images
  s = s.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1"); // links -> label
  s = s.replace(/<[^>]*>/g, " "); // raw html tags
  s = s.replace(/^\s{0,3}#{1,6}\s+/gm, ""); // headings
  s = s.replace(/^\s{0,3}>\s?/gm, ""); // blockquotes
  s = s.replace(/^\s{0,3}([-*+]|\d+\.)\s+/gm, ""); // list markers
  s = s.replace(/[*_~]{1,3}/g, ""); // emphasis / strikethrough
  s = s.replace(/\s+/g, " ").trim();
  if (s.length > max) s = `${s.slice(0, max - 1).trimEnd()}…`;
  return s;
}

/** Only https:// URLs are ever accepted. */
function safeHttpsUrl(candidate, fallback) {
  const tryUrl = (value) => {
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    if (!trimmed) return null;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "https:") return null;
      return parsed.toString();
    } catch {
      return null;
    }
  };
  return tryUrl(candidate) || tryUrl(fallback) || "";
}

function normalizeSeverity(value) {
  if (typeof value !== "string") return "unknown";
  const v = value.trim().toLowerCase();
  return SEVERITIES.has(v) ? v : "unknown";
}

/** Prefer cvss_v4 > cvss_v3 > cvss; each must have score > 0. */
function pickCvss(advisory) {
  if (!advisory || typeof advisory !== "object") return null;
  const sev = advisory.cvss_severities ?? {};
  const candidates = [
    advisory.cvss_v4,
    sev.cvss_v4,
    advisory.cvss_v3,
    sev.cvss_v3,
    advisory.cvss,
  ];
  for (const entry of candidates) {
    const score = entry && typeof entry === "object" ? Number(entry.score) : NaN;
    if (Number.isFinite(score) && score > 0) {
      return Math.round(score * 10) / 10;
    }
  }
  return null;
}

/** GHSA returns epss.percentage as a 0..1 fraction -> convert to 0..100 %. */
function pickEpss(advisory) {
  const raw = advisory?.epss?.percentage;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return null;
  const pct = num <= 1 ? num * 100 : num;
  const rounded = Math.round(pct * 100) / 100;
  return rounded > 0 ? rounded : null;
}

function toIsoDate(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return null;
  return new Date(parsed).toISOString();
}

function collectCwes(advisory, extra) {
  const out = [];
  const push = (raw) => {
    if (typeof raw !== "string") return;
    const cwe = raw.trim().toUpperCase();
    if (!cwe) return;
    if (!/^CWE-\d+$/i.test(cwe)) return;
    if (!out.includes(cwe)) out.push(cwe);
  };
  if (Array.isArray(advisory?.cwes)) {
    for (const c of advisory.cwes) push(typeof c === "string" ? c : c?.cwe_id);
  }
  if (Array.isArray(extra)) for (const c of extra) push(c);
  return out.slice(0, MAX_CWES);
}

function packageLabel(advisory) {
  const vulns = advisory?.vulnerabilities;
  if (!Array.isArray(vulns) || vulns.length === 0) return "";
  const first = vulns[0]?.package;
  if (!first) return "";
  const ecosystem = typeof first.ecosystem === "string" ? first.ecosystem.trim() : "";
  const name = typeof first.name === "string" ? first.name.trim() : "";
  if (ecosystem && name) return `${ecosystem}: ${name}`;
  return name || ecosystem || "";
}

/* -------------------------------------------------------------- upstreams */

async function fetchJson(url, options, label) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    if (!res.ok) throw new Error(`${label} HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function loadKev() {
  const data = await fetchJson(
    KEV_URL,
    {
      headers: { Accept: "application/json", "User-Agent": "kaels-notes-security-feed/1.0" },
      cf: { cacheTtl: 1800, cacheEverything: true },
    },
    "CISA KEV"
  );
  const list = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  const sorted = [...list].sort((a, b) => {
    const da = Date.parse(a?.dateAdded ?? "") || 0;
    const db = Date.parse(b?.dateAdded ?? "") || 0;
    return db - da;
  });
  return {
    items: sorted.slice(0, KEV_LIMIT),
    updatedAt: (typeof data?.dateReleased === "string" ? toIsoDate(data.dateReleased) : null) ?? toIsoDate(data?.catalogVersion),
    count: sorted.length,
  };
}

async function loadGhsa() {
  const data = await fetchJson(
    GHSA_URL,
    {
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "kaels-notes-security-feed/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      cf: { cacheTtl: 1800, cacheEverything: true },
    },
    "GitHub Advisories"
  );
  const list = Array.isArray(data) ? data : Array.isArray(data?.advisories) ? data.advisories : [];
  return { items: list, count: list.length };
}

/* ------------------------------------------------------------ normalize */

function normalizeKev(raw) {
  const cveId = typeof raw?.cveID === "string" ? raw.cveID.trim().toUpperCase() : "";
  if (!cveId) return null;
  const vendor = typeof raw?.vendorProject === "string" ? raw.vendorProject.trim() : "";
  const product = typeof raw?.product === "string" ? raw.product.trim() : "";
  const vendorOrPackage = [vendor, product].filter(Boolean).join(" ").trim();
  const title =
    (typeof raw?.vulnerabilityName === "string" && raw.vulnerabilityName.trim()) ||
    (vendorOrPackage ? `${vendorOrPackage} vulnerability` : cveId);
  const date = toIsoDate(raw?.dateAdded) ?? new Date().toISOString();
  return {
    id: cveId,
    cveId,
    ghsaId: null,
    sources: ["kev"],
    inKev: true,
    title,
    summary: plainText(raw?.shortDescription),
    severity: "unknown",
    cvss: null,
    epss: null,
    date,
    dueDate: toIsoDate(raw?.dueDate) ?? (typeof raw?.dueDate === "string" ? raw.dueDate : null),
    ransomware:
      typeof raw?.knownRansomwareCampaignUse === "string" &&
      raw.knownRansomwareCampaignUse.trim().toLowerCase() === "known",
    vendorOrPackage,
    cwes: collectCwes(null, raw?.cwes),
    url: safeHttpsUrl(null, `https://nvd.nist.gov/vuln/detail/${cveId}`),
  };
}

function normalizeGhsa(raw) {
  const ghsaId = typeof raw?.ghsa_id === "string" ? raw.ghsa_id.trim() : "";
  const cveId = typeof raw?.cve_id === "string" ? raw.cve_id.trim().toUpperCase() : "";
  if (!ghsaId && !cveId) return null;
  const title =
    (typeof raw?.summary === "string" && raw.summary.trim()) || ghsaId || cveId || "Advisory";
  const fallbackUrl = ghsaId
    ? `https://github.com/advisories/${encodeURIComponent(ghsaId)}`
    : cveId
      ? `https://nvd.nist.gov/vuln/detail/${cveId}`
      : "";
  return {
    id: cveId || ghsaId,
    cveId: cveId || null,
    ghsaId: ghsaId || null,
    sources: ["ghsa"],
    inKev: false,
    title,
    summary: plainText(raw?.description ?? raw?.summary),
    severity: normalizeSeverity(raw?.severity),
    cvss: pickCvss(raw),
    epss: pickEpss(raw),
    date: toIsoDate(raw?.published_at) ?? toIsoDate(raw?.updated_at) ?? new Date().toISOString(),
    dueDate: null,
    ransomware: false,
    vendorOrPackage: packageLabel(raw),
    cwes: collectCwes(raw),
    url: safeHttpsUrl(raw?.html_url, fallbackUrl),
  };
}

/** Merge a GHSA record into an existing (KEV) record, keeping KEV-only fields. */
function mergeInto(base, incoming) {
  const merged = { ...base };
  merged.sources = Array.from(new Set([...base.sources, ...incoming.sources]));
  merged.inKev = base.inKev || incoming.inKev;
  merged.ghsaId = base.ghsaId || incoming.ghsaId;
  merged.cveId = base.cveId || incoming.cveId;
  merged.severity = incoming.severity !== "unknown" ? incoming.severity : base.severity;
  if (incoming.cvss != null) merged.cvss = incoming.cvss;
  if (incoming.epss != null) merged.epss = incoming.epss;
  if (!merged.vendorOrPackage && incoming.vendorOrPackage) {
    merged.vendorOrPackage = incoming.vendorOrPackage;
  }
  if (incoming.cwes.length) {
    merged.cwes = Array.from(new Set([...base.cwes, ...incoming.cwes])).slice(0, MAX_CWES);
  }
  if (!merged.summary && incoming.summary) merged.summary = incoming.summary;
  if (!merged.title && incoming.title) merged.title = incoming.title;
  if (!merged.dueDate && incoming.dueDate) merged.dueDate = incoming.dueDate;
  merged.ransomware = base.ransomware || incoming.ransomware;
  // Prefer the more specific GitHub advisory page when we have a ghsaId.
  if (merged.ghsaId) {
    merged.url = safeHttpsUrl(
      `https://github.com/advisories/${encodeURIComponent(merged.ghsaId)}`,
      merged.url
    );
  }
  // Keep the earlier (usually KEV dateAdded) date only if incoming is newer.
  if (Date.parse(incoming.date) > Date.parse(base.date)) merged.date = incoming.date;
  merged.id = merged.cveId || merged.ghsaId || merged.id;
  return merged;
}

function dedupeAndSort(records) {
  const byKey = new Map();
  for (const rec of records) {
    if (!rec) continue;
    const key = (rec.cveId || rec.ghsaId || rec.id || "").toUpperCase();
    if (!key) continue;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, rec);
      continue;
    }
    // KEV record wins as the base so dueDate / ransomware survive the merge.
    if (rec.inKev && !existing.inKev) byKey.set(key, mergeInto(rec, existing));
    else byKey.set(key, mergeInto(existing, rec));
  }
  return [...byKey.values()].sort((a, b) => {
    const dt = (Date.parse(b.date) || 0) - (Date.parse(a.date) || 0);
    if (dt !== 0) return dt;
    if (a.inKev !== b.inKev) return a.inKev ? -1 : 1;
    return (b.cvss ?? -1) - (a.cvss ?? -1);
  });
}

/* -------------------------------------------------------------- handler */

export async function onRequestGet(context) {
  const cache =
    typeof caches !== "undefined" && caches && "default" in caches ? caches.default : null;

  if (cache) {
    try {
      const hit = await cache.match(CACHE_KEY);
      if (hit) return hit;
    } catch {
      /* cache read failures are non-fatal */
    }
  }

  const [kevResult, ghsaResult] = await Promise.allSettled([loadKev(), loadGhsa()]);

  const kevOk = kevResult.status === "fulfilled";
  const ghsaOk = ghsaResult.status === "fulfilled";

  const kevRecords = kevOk
    ? kevResult.value.items.map(normalizeKev).filter(Boolean)
    : [];
  const ghsaRecords = ghsaOk
    ? ghsaResult.value.items.map(normalizeGhsa).filter(Boolean)
    : [];

  const items = dedupeAndSort([...kevRecords, ...ghsaRecords]);

  const sources = {
    kev: kevOk
      ? {
          ok: true,
          count: kevRecords.length,
          ...(kevResult.value.updatedAt ? { updatedAt: kevResult.value.updatedAt } : {}),
        }
      : { ok: false, count: 0, error: String(kevResult.reason?.message ?? kevResult.reason ?? "KEV failed") },
    ghsa: ghsaOk
      ? { ok: true, count: ghsaRecords.length }
      : { ok: false, count: 0, error: String(ghsaResult.reason?.message ?? ghsaResult.reason ?? "GHSA failed") },
  };

  // Both sources failed -> 502, never cached.
  if (!kevOk && !ghsaOk) {
    return jsonResponse(
      {
        ok: false,
        degraded: false,
        fetchedAt: new Date().toISOString(),
        sources,
        items: [],
        error: "All upstream vulnerability sources are unavailable.",
      },
      502,
      "no-store"
    );
  }

  const degraded = !(kevOk && ghsaOk);
  const cacheControl = degraded ? CC_DEGRADED : CC_FULL;

  const response = jsonResponse(
    {
      ok: true,
      degraded,
      fetchedAt: new Date().toISOString(),
      sources,
      items,
    },
    200,
    cacheControl
  );

  if (cache) {
    const store = cache.put(CACHE_KEY, response.clone()).catch(() => {});
    if (typeof context?.waitUntil === "function") context.waitUntil(store);
    else await store;
  }

  return response;
}

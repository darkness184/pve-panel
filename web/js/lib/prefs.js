/**
 * Stage S1: Client-Side Preferences Storage, Server Profile Formatter & Branding Helpers.
 *
 * - Persists user overrides safely in localStorage under a dedicated key
 *   (`pve_panel_preferences_v1`) without ever touching auth or other keys.
 * - Merges `/api/meta` server defaults with local overrides so `/api/meta` refreshes
 *   and cluster switches preserve saved preferences while inheriting updated defaults.
 * - Pure ES module with guarded DOM/localStorage access for direct Node unit testing.
 */

import { formatBytes, formatUptime, isUnsafeUri } from "./dom.js";
import { resetLocale, t } from "./i18n.js";

export const PANEL_PREFS_STORAGE_KEY = "pve_panel_preferences_v1";

export const DEFAULT_BRAND_TITLE = "PVE Panel";
export const MAX_BRAND_TITLE_CHARS = 64;

export const ADVISOR_PCT_MIN = 1;
export const ADVISOR_PCT_MAX = 100;
export const ADVISOR_SNAPSHOT_DAYS_MIN = 1;
export const ADVISOR_SNAPSHOT_DAYS_MAX = 3650;

export const DEFAULT_ADVISOR_MEM_WARN_PCT = 90;
export const DEFAULT_ADVISOR_STORAGE_WARN_PCT = 85;
export const DEFAULT_ADVISOR_SNAPSHOT_AGE_DAYS = 30;

export const CONSOLE_FONT_SIZE_MIN = 10;
export const CONSOLE_FONT_SIZE_MAX = 20;
export const DEFAULT_CONSOLE_FONT_SIZE = 13;

export const CONSOLE_SCROLLBACK_MIN = 500;
export const CONSOLE_SCROLLBACK_MAX = 10000;
export const DEFAULT_CONSOLE_SCROLLBACK = 5000;

export const DEFAULT_CONSOLE_COPY_ON_SELECT = false;

const prefsListeners = new Set();

function safeStorageGet(key) {
  try {
    if (typeof localStorage !== "undefined") {
      return localStorage.getItem(key);
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function safeStorageSet(key, value) {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(key, value);
      return true;
    }
  } catch {
    // ignore storage errors
  }
  return false;
}

function safeStorageRemove(key) {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(key);
      return true;
    }
  } catch {
    // ignore storage errors
  }
  return false;
}

function parseIntInRange(raw, min, max) {
  if (raw === null || raw === undefined || raw === "") {
    return null;
  }
  const num = Number(raw);
  if (!Number.isFinite(num) || !Number.isInteger(num)) {
    return null;
  }
  if (num < min || num > max) {
    return null;
  }
  return num;
}

function clampInt(raw, min, max, fallback) {
  const parsed = parseIntInRange(raw, min, max);
  if (parsed !== null) {
    return parsed;
  }
  const n = Number(raw);
  if (Number.isFinite(n)) {
    return Math.max(min, Math.min(max, Math.round(n)));
  }
  return fallback;
}

/**
 * Resolves the sanitized panel branding title from `/api/meta` (XSS-safe text only).
 */
export function resolveBrandTitle(meta = null) {
  const raw = typeof meta?.brand_title === "string" ? meta.brand_title : "";
  const cleaned = raw.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!cleaned) {
    return DEFAULT_BRAND_TITLE;
  }
  const chars = Array.from(cleaned);
  return chars.length > MAX_BRAND_TITLE_CHARS
    ? chars.slice(0, MAX_BRAND_TITLE_CHARS).join("")
    : cleaned;
}

/**
 * Extracts server-configured defaults from `/api/meta` (gracefully handles null/partial meta).
 */
export function extractServerDefaultsFromMeta(meta = null) {
  return {
    advisorMemWarnPct: clampInt(
      meta?.advisor_mem_warn_pct,
      ADVISOR_PCT_MIN,
      ADVISOR_PCT_MAX,
      DEFAULT_ADVISOR_MEM_WARN_PCT
    ),
    advisorStorageWarnPct: clampInt(
      meta?.advisor_storage_warn_pct,
      ADVISOR_PCT_MIN,
      ADVISOR_PCT_MAX,
      DEFAULT_ADVISOR_STORAGE_WARN_PCT
    ),
    advisorSnapshotAgeDays: clampInt(
      meta?.advisor_snapshot_age_days,
      ADVISOR_SNAPSHOT_DAYS_MIN,
      ADVISOR_SNAPSHOT_DAYS_MAX,
      DEFAULT_ADVISOR_SNAPSHOT_AGE_DAYS
    ),
    consoleFontSize: DEFAULT_CONSOLE_FONT_SIZE,
    consoleScrollback: DEFAULT_CONSOLE_SCROLLBACK,
    consoleCopyOnSelect: DEFAULT_CONSOLE_COPY_ON_SELECT,
  };
}

/**
 * Sanitizes an untrusted JSON object loaded from localStorage, keeping only valid in-range overrides.
 */
export function sanitizeStoredPrefs(rawObj) {
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) {
    return {};
  }
  const out = {};

  const mem = parseIntInRange(rawObj.advisorMemWarnPct, ADVISOR_PCT_MIN, ADVISOR_PCT_MAX);
  if (mem !== null) out.advisorMemWarnPct = mem;

  const stor = parseIntInRange(rawObj.advisorStorageWarnPct, ADVISOR_PCT_MIN, ADVISOR_PCT_MAX);
  if (stor !== null) out.advisorStorageWarnPct = stor;

  const snap = parseIntInRange(
    rawObj.advisorSnapshotAgeDays,
    ADVISOR_SNAPSHOT_DAYS_MIN,
    ADVISOR_SNAPSHOT_DAYS_MAX
  );
  if (snap !== null) out.advisorSnapshotAgeDays = snap;

  const font = parseIntInRange(
    rawObj.consoleFontSize,
    CONSOLE_FONT_SIZE_MIN,
    CONSOLE_FONT_SIZE_MAX
  );
  if (font !== null) out.consoleFontSize = font;

  const scroll = parseIntInRange(
    rawObj.consoleScrollback,
    CONSOLE_SCROLLBACK_MIN,
    CONSOLE_SCROLLBACK_MAX
  );
  if (scroll !== null) out.consoleScrollback = scroll;

  if (typeof rawObj.consoleCopyOnSelect === "boolean") {
    out.consoleCopyOnSelect = rawObj.consoleCopyOnSelect;
  }

  return out;
}

/**
 * Validates editable Settings Modal inputs before saving.
 * Returns `{ valid, errors, values }`.
 */
export function validatePrefsInput(input = {}, meta = null) {
  const defaults = extractServerDefaultsFromMeta(meta);
  const errors = [];

  const memRaw =
    input.advisorMemWarnPct !== undefined ? input.advisorMemWarnPct : defaults.advisorMemWarnPct;
  const advisorMemWarnPct = parseIntInRange(memRaw, ADVISOR_PCT_MIN, ADVISOR_PCT_MAX);
  if (advisorMemWarnPct === null) {
    errors.push(
      `Memory warning threshold must be a whole number between ${ADVISOR_PCT_MIN}% and ${ADVISOR_PCT_MAX}%.`
    );
  }

  const storRaw =
    input.advisorStorageWarnPct !== undefined
      ? input.advisorStorageWarnPct
      : defaults.advisorStorageWarnPct;
  const advisorStorageWarnPct = parseIntInRange(storRaw, ADVISOR_PCT_MIN, ADVISOR_PCT_MAX);
  if (advisorStorageWarnPct === null) {
    errors.push(
      `Storage warning threshold must be a whole number between ${ADVISOR_PCT_MIN}% and ${ADVISOR_PCT_MAX}%.`
    );
  }

  const snapRaw =
    input.advisorSnapshotAgeDays !== undefined
      ? input.advisorSnapshotAgeDays
      : defaults.advisorSnapshotAgeDays;
  const advisorSnapshotAgeDays = parseIntInRange(
    snapRaw,
    ADVISOR_SNAPSHOT_DAYS_MIN,
    ADVISOR_SNAPSHOT_DAYS_MAX
  );
  if (advisorSnapshotAgeDays === null) {
    errors.push(
      `Snapshot age threshold must be a whole number between ${ADVISOR_SNAPSHOT_DAYS_MIN} and ${ADVISOR_SNAPSHOT_DAYS_MAX} days.`
    );
  }

  const fontRaw =
    input.consoleFontSize !== undefined ? input.consoleFontSize : defaults.consoleFontSize;
  const consoleFontSize = parseIntInRange(
    fontRaw,
    CONSOLE_FONT_SIZE_MIN,
    CONSOLE_FONT_SIZE_MAX
  );
  if (consoleFontSize === null) {
    errors.push(
      `Console font size must be a whole number between ${CONSOLE_FONT_SIZE_MIN} and ${CONSOLE_FONT_SIZE_MAX} px.`
    );
  }

  const scrollRaw =
    input.consoleScrollback !== undefined ? input.consoleScrollback : defaults.consoleScrollback;
  const consoleScrollback = parseIntInRange(
    scrollRaw,
    CONSOLE_SCROLLBACK_MIN,
    CONSOLE_SCROLLBACK_MAX
  );
  if (consoleScrollback === null) {
    errors.push(
      `Console scrollback must be a whole number between ${CONSOLE_SCROLLBACK_MIN} and ${CONSOLE_SCROLLBACK_MAX} lines.`
    );
  }

  const consoleCopyOnSelect =
    input.consoleCopyOnSelect !== undefined
      ? Boolean(input.consoleCopyOnSelect)
      : defaults.consoleCopyOnSelect;

  return {
    valid: errors.length === 0,
    errors,
    values: {
      advisorMemWarnPct: advisorMemWarnPct ?? defaults.advisorMemWarnPct,
      advisorStorageWarnPct: advisorStorageWarnPct ?? defaults.advisorStorageWarnPct,
      advisorSnapshotAgeDays: advisorSnapshotAgeDays ?? defaults.advisorSnapshotAgeDays,
      consoleFontSize: consoleFontSize ?? defaults.consoleFontSize,
      consoleScrollback: consoleScrollback ?? defaults.consoleScrollback,
      consoleCopyOnSelect,
    },
  };
}

/**
 * Pure merge of `/api/meta` server defaults and sanitized user overrides.
 */
export function mergeEffectivePrefs(storedOverrides = {}, meta = null) {
  const serverDefaults = extractServerDefaultsFromMeta(meta);
  const overrides = sanitizeStoredPrefs(storedOverrides);
  const effective = {
    ...serverDefaults,
    ...overrides,
  };
  const hasAdvisorOverrides =
    overrides.advisorMemWarnPct !== undefined ||
    overrides.advisorStorageWarnPct !== undefined ||
    overrides.advisorSnapshotAgeDays !== undefined;
  const hasConsoleOverrides =
    overrides.consoleFontSize !== undefined ||
    overrides.consoleScrollback !== undefined ||
    overrides.consoleCopyOnSelect !== undefined;
  return {
    effective,
    serverDefaults,
    overrides,
    hasAdvisorOverrides,
    hasConsoleOverrides,
  };
}

export function loadStoredPrefs() {
  const raw = safeStorageGet(PANEL_PREFS_STORAGE_KEY);
  if (!raw) return {};
  try {
    return sanitizeStoredPrefs(JSON.parse(raw));
  } catch {
    return {};
  }
}

export function getEffectivePrefs(meta = null) {
  return mergeEffectivePrefs(loadStoredPrefs(), meta).effective;
}

export function getEffectiveAdvisorThresholds(meta = null) {
  const eff = getEffectivePrefs(meta);
  return {
    memWarnPct: eff.advisorMemWarnPct,
    storageWarnPct: eff.advisorStorageWarnPct,
    snapshotAgeDays: eff.advisorSnapshotAgeDays,
  };
}

export function applyConsolePrefsToDom(effectivePrefs) {
  if (typeof document === "undefined" || !document.documentElement) {
    return;
  }
  const fontSize = clampInt(
    effectivePrefs?.consoleFontSize,
    CONSOLE_FONT_SIZE_MIN,
    CONSOLE_FONT_SIZE_MAX,
    DEFAULT_CONSOLE_FONT_SIZE
  );
  document.documentElement.style.setProperty("--console-font-size", `${fontSize}px`);
  document.documentElement.dataset.consoleFontSize = String(fontSize);
}

function notifyPrefsListeners(effectivePrefs, meta = null) {
  applyConsolePrefsToDom(effectivePrefs);
  for (const fn of prefsListeners) {
    try {
      fn(effectivePrefs, meta);
    } catch {
      // isolate subscriber errors
    }
  }
}

/**
 * Persists validated preference overrides to `PANEL_PREFS_STORAGE_KEY` and applies live effects.
 * Only stores keys that differ from server defaults (or explicit console preferences) so server
 * default changes continue to apply to untouched fields.
 */
export function saveStoredPrefs(nextValues, meta = null) {
  const check = validatePrefsInput(nextValues, meta);
  if (!check.valid) {
    return { ok: false, errors: check.errors, effective: getEffectivePrefs(meta) };
  }
  const defaults = extractServerDefaultsFromMeta(meta);
  const toStore = {};
  for (const key of [
    "advisorMemWarnPct",
    "advisorStorageWarnPct",
    "advisorSnapshotAgeDays",
    "consoleFontSize",
    "consoleScrollback",
    "consoleCopyOnSelect",
  ]) {
    if (check.values[key] !== defaults[key]) {
      toStore[key] = check.values[key];
    }
  }
  if (Object.keys(toStore).length === 0) {
    safeStorageRemove(PANEL_PREFS_STORAGE_KEY);
  } else {
    safeStorageSet(PANEL_PREFS_STORAGE_KEY, JSON.stringify(toStore));
  }
  const merged = mergeEffectivePrefs(toStore, meta);
  notifyPrefsListeners(merged.effective, meta);
  return { ok: true, errors: [], effective: merged.effective, overrides: merged.overrides };
}

/**
 * Clears only Advisor threshold overrides, keeping Console preferences intact.
 */
export function resetAdvisorThresholdOverrides(meta = null) {
  const current = loadStoredPrefs();
  delete current.advisorMemWarnPct;
  delete current.advisorStorageWarnPct;
  delete current.advisorSnapshotAgeDays;
  if (Object.keys(current).length === 0) {
    safeStorageRemove(PANEL_PREFS_STORAGE_KEY);
  } else {
    safeStorageSet(PANEL_PREFS_STORAGE_KEY, JSON.stringify(current));
  }
  const merged = mergeEffectivePrefs(current, meta);
  notifyPrefsListeners(merged.effective, meta);
  return merged.effective;
}

/**
 * Resets panel preferences by removing ONLY `PANEL_PREFS_STORAGE_KEY` (never wipes auth or other keys).
 */
export function resetStoredPrefs(meta = null) {
  safeStorageRemove(PANEL_PREFS_STORAGE_KEY);
  resetLocale();
  const merged = mergeEffectivePrefs({}, meta);
  notifyPrefsListeners(merged.effective, meta);
  return merged.effective;
}

export function subscribePrefs(listener) {
  if (typeof listener !== "function") {
    return () => {};
  }
  prefsListeners.add(listener);
  return () => {
    prefsListeners.delete(listener);
  };
}

export function getPrefsDiagnostics() {
  return {
    subscriberCount: prefsListeners.size,
  };
}

export const DEFAULT_REMEMBER_ME_DAYS = 7;

/**
 * Resolves login "Keep me signed in" checkbox defaults and label text from `/api/meta`.
 * - Local / LAN Comfort (`public_mode: false`): checked by default.
 * - Public Internet Fortress (`public_mode: true`): unchecked by default.
 */
export function resolveLoginRememberDefaults(meta = null) {
  const publicMode = Boolean(meta?.public_mode);
  const rememberMeDays = clampInt(meta?.remember_me_days, 1, 365, DEFAULT_REMEMBER_ME_DAYS);
  return {
    publicMode,
    rememberMeDays,
    defaultChecked: !publicMode,
    labelText:
      rememberMeDays === 1
        ? t("auth.rememberDay")
        : t("auth.rememberDays", { days: rememberMeDays }),
  };
}

/**
 * Formats a retry-after countdown duration in seconds for human-readable lockout banners.
 */
export function formatRetryAfterDuration(secs) {
  const total = Math.max(1, Math.ceil(Number(secs) || 0));
  if (total < 60) {
    return `${total} ${total === 1 ? "second" : "seconds"}`;
  }
  const mins = Math.floor(total / 60);
  const rem = total % 60;
  if (rem === 0) {
    return `${mins} ${mins === 1 ? "minute" : "minutes"}`;
  }
  return `${mins}m ${rem}s`;
}

/**
 * Formats an auth error into an XSS-safe plain-text banner descriptor.
 * Recognizes HTTP 429 / `RATE_LIMITED` responses and surfaces `retry_after_secs`.
 */
export function formatLoginErrorBanner(err) {
  const status = Number(err?.status);
  const code = typeof err?.code === "string" ? err.code : "";
  const isRateLimited = status === 429 || code === "RATE_LIMITED";
  const rawRetry = Number(err?.details?.retry_after_secs);
  const retryAfterSecs =
    Number.isFinite(rawRetry) && rawRetry > 0 ? Math.ceil(rawRetry) : null;

  if (isRateLimited) {
    const waitPart =
      retryAfterSecs !== null
        ? `Try again in ${formatRetryAfterDuration(retryAfterSecs)} (${retryAfterSecs}s).`
        : "Please wait before trying again.";
    return {
      text: `Too many failed login attempts. ${waitPart}`,
      isRateLimited: true,
      retryAfterSecs,
    };
  }
  const fallback =
    typeof err?.message === "string" && err.message.trim()
      ? err.message.trim()
      : "Authentication failed.";
  return {
    text: fallback,
    isRateLimited: false,
    retryAfterSecs: null,
  };
}

/**
 * Formats read-only Server Profile fields from `/api/meta` for the Settings Modal.
 * Gracefully handles null/missing meta with zero hardcoded ports or hostnames.
 */
export function formatServerProfileSummary(meta = null) {
  const brandTitle = resolveBrandTitle(meta);
  const publicMode = Boolean(meta?.public_mode);
  const profileMode =
    typeof meta?.profile_label === "string" && meta.profile_label.trim()
      ? meta.profile_label.trim()
      : publicMode
        ? "Public / Internet Fortress"
        : "Local / LAN Comfort";

  const bindHost = meta?.listen?.host ?? meta?.bind_host ?? "";
  const bindPort = meta?.listen?.port ?? meta?.bind_port ?? null;
  const fallbackHost =
    typeof window !== "undefined" && window.location?.host ? window.location.host : "—";
  const bindAddress =
    meta?.listen?.address ||
    meta?.bind_address ||
    (bindHost && bindPort ? `${bindHost}:${bindPort}` : fallbackHost);

  const authMode = meta?.mode
    ? meta.mock_pve
      ? `${meta.mode} (--mock-pve)`
      : String(meta.mode)
    : "—";

  const tlsEnabled = Boolean(meta?.tls_enabled);
  const tlsMode =
    typeof meta?.tls_mode === "string" && meta.tls_mode.trim()
      ? meta.tls_mode.trim()
      : tlsEnabled
        ? "auto-generated"
        : "disabled";
  const tlsModeDesc =
    tlsMode === "explicit"
      ? "explicit PEM"
      : tlsMode === "pve-reused" || tlsMode === "pve-reuse"
        ? "PVE cert reuse"
        : tlsMode === "auto-generated" || tlsMode === "auto"
          ? "auto-generated ECDSA"
          : tlsMode;
  const tlsStatus = tlsEnabled ? `Enabled (TLS 1.3 · ${tlsModeDesc})` : "Disabled (Plain HTTP)";

  const requireTfa = Boolean(meta?.require_tfa);

  const dataDir = typeof meta?.data_dir === "string" && meta.data_dir.trim() ? meta.data_dir : "—";

  const clusterCount = Number(meta?.cluster_count) || 0;
  const activeCluster = meta?.active_cluster_id
    ? `${meta.active_cluster_id}${clusterCount > 0 ? ` (${clusterCount} cluster${clusterCount === 1 ? "" : "s"})` : ""}`
    : "—";

  const activeUpstream =
    meta?.active_pve_endpoint?.origin || meta?.failover?.active_url || "—";

  const origins = Array.isArray(meta?.public_origins) ? meta.public_origins : [];
  const publicOriginsText =
    origins.length > 0 ? origins.join(", ") : "Same-Origin Host only";

  const proxies = Array.isArray(meta?.trusted_proxies) ? meta.trusted_proxies : [];
  const trustedProxiesCount = proxies.length;
  const trustedProxiesText =
    trustedProxiesCount > 0
      ? `${trustedProxiesCount} (${proxies.join(", ")})`
      : "None configured (direct peer only)";

  const hstsStatus = tlsEnabled
    ? "active (TLS)"
    : trustedProxiesCount > 0
      ? "via trusted HTTPS proxy"
      : "inactive (HTTP)";
  const securityPostureText = `OWASP + CSP · HSTS ${hstsStatus} · 2FA ${requireTfa ? "required" : "optional"}`;

  const pollIntervalText =
    Number.isFinite(Number(meta?.poll_interval_ms)) && Number(meta.poll_interval_ms) > 0
      ? `${Number(meta.poll_interval_ms)} ms`
      : "—";

  const wsKeepaliveText =
    Number.isFinite(Number(meta?.ws_keepalive_secs)) && Number(meta.ws_keepalive_secs) > 0
      ? `${Number(meta.ws_keepalive_secs)} s`
      : "—";

  const sessionIdle = Number(meta?.session_idle_mins);
  const rememberDays = Number(meta?.remember_me_days);
  const sessionPolicyText =
    Number.isFinite(sessionIdle) && sessionIdle > 0
      ? `${sessionIdle} min idle · ${Number.isFinite(rememberDays) && rememberDays > 0 ? rememberDays : DEFAULT_REMEMBER_ME_DAYS}d remember-me`
      : "—";

  const maxFails = Number(meta?.max_login_failures);
  const winSecs = Number(meta?.login_window_secs);
  const banSecs = Number(meta?.ban_duration_secs);
  const loginProtectionText =
    Number.isFinite(maxFails) && maxFails > 0
      ? `${maxFails} failures / ${Number.isFinite(winSecs) ? winSecs : 300}s -> ${Number.isFinite(banSecs) ? banSecs : 900}s ban`
      : "—";

  const versionText = meta?.panel?.version ? `v${meta.panel.version}` : "—";
  const schemaRaw = Number(meta?.config_schema_version);
  const configSchemaVersion =
    Number.isFinite(schemaRaw) && schemaRaw >= 1 ? Math.trunc(schemaRaw) : 2;
  const configSchemaText = `v${configSchemaVersion}`;

  return {
    brandTitle,
    publicMode,
    profileMode,
    bindHost: bindHost || "—",
    bindPort,
    bindAddress,
    authMode,
    tlsEnabled,
    tlsMode,
    tlsStatus,
    requireTfa,
    dataDir,
    activeCluster,
    activeUpstream,
    publicOriginsText,
    trustedProxiesCount,
    trustedProxiesText,
    securityPostureText,
    pollIntervalText,
    wsKeepaliveText,
    sessionPolicyText,
    loginProtectionText,
    versionText,
    configSchemaVersion,
    configSchemaText,
  };
}

/**
 * Validates an external release/advisory URL so only safe HTTP(S) URLs are ever rendered as links.
 */
export function sanitizeAdvisoryUrl(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\x00-\x20\x7f]/.test(trimmed) || isUnsafeUri(trimmed)) {
    return null;
  }
  if (!/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(trimmed)) {
    return null;
  }
  return trimmed;
}

/**
 * Formats Stage M3 update & CVE advisory state from `/api/meta` or `/api/system/update`.
 * Pure helper (safe in Node unit tests and browser DOM rendering).
 */
export function formatUpdateStatusSummary(metaOrUpdate = null) {
  const isMeta =
    metaOrUpdate &&
    typeof metaOrUpdate === "object" &&
    ("update_status" in metaOrUpdate ||
      "panel" in metaOrUpdate ||
      "config_schema_version" in metaOrUpdate);
  const meta = isMeta ? metaOrUpdate : null;
  const st = isMeta
    ? metaOrUpdate.update_status && typeof metaOrUpdate.update_status === "object"
      ? metaOrUpdate.update_status
      : {}
    : metaOrUpdate && typeof metaOrUpdate === "object"
      ? metaOrUpdate
      : {};

  const enabled = st.enabled !== false;
  const channel =
    typeof st.channel === "string" && st.channel.trim() ? st.channel.trim().toLowerCase() : "stable";
  const currentVersion =
    (typeof st.current_version === "string" && st.current_version.trim()) ||
    (typeof meta?.panel?.version === "string" && meta.panel.version.trim()) ||
    "0.1.0";
  const latestVersion =
    typeof st.latest_version === "string" && st.latest_version.trim()
      ? st.latest_version.trim()
      : null;

  const securityAdvisoryRequired = Boolean(
    meta?.security_advisory_required ||
      st.security_advisory_required ||
      st.security_required
  );
  const updateAvailable = Boolean(st.update_available || securityAdvisoryRequired);
  const securityMinVersion =
    (typeof meta?.security_min_version === "string" && meta.security_min_version.trim()) ||
    (typeof st.security_min_version === "string" && st.security_min_version.trim()) ||
    null;

  const rawCves = Array.isArray(meta?.cve_ids)
    ? meta.cve_ids
    : Array.isArray(st.cve_ids)
      ? st.cve_ids
      : [];
  const cveIds = rawCves
    .map((c) => String(c || "").replace(/[\x00-\x1f\x7f]/g, "").trim())
    .filter(Boolean);

  const advisoryUrl = sanitizeAdvisoryUrl(meta?.advisory_url ?? st.advisory_url ?? null);
  const rawNotes =
    (typeof meta?.advisory_notes_summary === "string" && meta.advisory_notes_summary) ||
    (typeof st.advisory_notes_summary === "string" && st.advisory_notes_summary) ||
    "";
  const advisoryNotesSummary = rawNotes.replace(/[\x00-\x1f\x7f]/g, "").trim() || null;

  const checkedRaw =
    (typeof st.last_checked_at === "string" && st.last_checked_at.trim()) ||
    (typeof st.checked_at === "string" && st.checked_at.trim()) ||
    "";
  const lastCheckedAt = checkedRaw || null;
  const lastError =
    typeof st.last_error === "string" && st.last_error.trim() ? st.last_error.trim() : null;
  const runtimeModeRaw =
    (typeof st.runtime_mode === "string" && st.runtime_mode.trim()) ||
    (typeof meta?.runtime_mode === "string" && meta.runtime_mode.trim()) ||
    "";
  const runtimeMode = runtimeModeRaw || (meta?.in_container ? "Container" : "Host Service");
  const inContainer =
    Boolean(meta?.in_container) ||
    runtimeMode === "Container" ||
    runtimeMode === "Unprivileged LXC";
  const explicitWritable =
    typeof st.self_update_writable === "boolean" ? st.self_update_writable : null;
  const selfUpdateSupported =
    explicitWritable !== null
      ? explicitWritable
      : !inContainer && (meta ? meta.self_update_supported !== false : true);
  const releaseUrl = sanitizeAdvisoryUrl(st.release_url ?? meta?.release_url ?? null);
  const upgradeCommand =
    (typeof st.upgrade_command === "string" && st.upgrade_command.trim()) ||
    "pve-panel self-update --yes && systemctl restart pve-panel";

  let statusKey = "up-to-date";
  let statusVariant = "ok";
  let statusText = t("settings.updateUpToDate");
  if (securityAdvisoryRequired) {
    statusKey = "security";
    statusVariant = "err";
    statusText = t("settings.updateSecurityBadge");
  } else if (updateAvailable) {
    statusKey = "available";
    statusVariant = "warn";
    statusText = t("settings.updateAvailableBadge");
  } else if (!enabled) {
    statusKey = "disabled";
    statusVariant = "muted";
    statusText = t("settings.updateDisabled");
  }

  return {
    enabled,
    channel,
    currentVersion,
    latestVersion,
    updateAvailable,
    securityAdvisoryRequired,
    securityMinVersion,
    cveIds,
    advisoryUrl,
    advisoryNotesSummary,
    lastCheckedAt,
    lastError,
    runtimeMode,
    inContainer,
    selfUpdateSupported,
    selfUpdateWritable: selfUpdateSupported,
    releaseUrl,
    upgradeCommand,
    statusKey,
    statusVariant,
    statusText,
  };
}

export const UPDATE_SNOOZE_STORAGE_KEY = "pve_panel_snoozed_update_version";

export function getSnoozedUpdateVersion() {
  const raw = safeStorageGet(UPDATE_SNOOZE_STORAGE_KEY);
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^v/i, "");
  return trimmed || null;
}

export function isUpdateVersionSnoozed(version) {
  const v = String(version || "").trim().replace(/^v/i, "");
  if (!v) return false;
  return getSnoozedUpdateVersion() === v;
}

export function snoozeUpdateVersion(version) {
  const v = String(version || "").trim().replace(/^v/i, "");
  if (!v) return false;
  return safeStorageSet(UPDATE_SNOOZE_STORAGE_KEY, v);
}

export function clearUpdateSnooze() {
  return safeStorageRemove(UPDATE_SNOOZE_STORAGE_KEY);
}

/**
 * Formats Panel Self-Resource Footprint telemetry from `/api/meta` or `/api/system/diagnostics`.
 * Pure helper safe for Node unit tests and browser UI rendering.
 */
export function formatSelfTelemetrySummary(meta = null) {
  const tel =
    meta?.self_telemetry && typeof meta.self_telemetry === "object"
      ? meta.self_telemetry
      : meta || {};
  const rawMode =
    typeof meta?.runtime_mode === "string" && meta.runtime_mode.trim()
      ? meta.runtime_mode.trim()
      : typeof tel.runtime_mode === "string" && tel.runtime_mode.trim()
        ? tel.runtime_mode.trim()
        : meta?.in_container
          ? "Container"
          : "Host Service";
  const runtimeMode =
    rawMode === "Unprivileged LXC" || rawMode === "Container" || rawMode === "Host Service"
      ? rawMode
      : "Host Service";
  const runtimeVariant =
    runtimeMode === "Unprivileged LXC"
      ? "ok"
      : runtimeMode === "Container"
        ? "info"
        : "warn";

  const rawPid = meta?.pid ?? tel.pid;
  const pid =
    Number.isFinite(Number(rawPid)) && Number(rawPid) > 0
      ? Math.trunc(Number(rawPid))
      : null;
  const pidText = pid !== null ? String(pid) : "—";

  const rawRss =
    meta && "rss_memory_bytes" in meta ? meta.rss_memory_bytes : tel.rss_memory_bytes;
  const rssBytes =
    rawRss !== null &&
    rawRss !== undefined &&
    Number.isFinite(Number(rawRss)) &&
    Number(rawRss) >= 0
      ? Math.trunc(Number(rawRss))
      : null;
  const rssText =
    rssBytes !== null ? formatBytes(rssBytes) : t("settings.rssUnavailable");

  const rawUptime = meta?.uptime_secs ?? tel.uptime_secs;
  const uptimeSecs =
    rawUptime !== null &&
    rawUptime !== undefined &&
    Number.isFinite(Number(rawUptime)) &&
    Number(rawUptime) >= 0
      ? Math.trunc(Number(rawUptime))
      : null;
  const uptimeText =
    uptimeSecs !== null
      ? uptimeSecs < 60
        ? `${uptimeSecs}s`
        : formatUptime(uptimeSecs)
      : "—";

  return {
    runtimeMode,
    runtimeVariant,
    pid,
    pidText,
    rssBytes,
    rssText,
    uptimeSecs,
    uptimeText,
  };
}

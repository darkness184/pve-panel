/**
 * Wave 2 (U5): Proactive Cluster Health & Misconfiguration Advisor.
 *
 * Pure client-side rule engine evaluating cluster snapshot + /api/cluster/advisor telemetry:
 *  1. Memory Overcommit Danger (running guests' maxmem > 90% Warning / > 100% Critical)
 *  2. Unprotected Running Guests (no matching enabled /cluster/backup job AND zero backups in storage)
 *  3. Aged CoW Snapshots (any non-"current" snapshot older than 14 days; > 30d Critical)
 *  4. QEMU Guest Agent Mismatch (agent enabled in config + running VM + agent unavailable -> 1-click Console + Playbook)
 *  5. Storage Capacity (> 85% Warning / >= 95% Critical) & Unauthenticated Enterprise Repo Nag Check
 *
 * Persists Dismiss / Snooze state in localStorage (restorable individually or via Reset All).
 * Pure ES module with zero /vendor imports and guarded DOM access so Node unit tests import it directly.
 */

import { apiGetSwr } from "./api.js";
import { badge, clear, el, formatBytes, formatPct } from "./dom.js";
import { getEffectiveAdvisorThresholds, subscribePrefs } from "./prefs.js";
import { PropString } from "./pve-propstring.js";
import {
  getGuests,
  getNodes,
  getResources,
  getState,
  getStorages,
  selectResource,
  subscribe,
} from "./store.js";
import { openModal, showToast } from "../ui/modal.js";
import { openSnippetsDrawer } from "../ui/snippets-drawer.js";

export const ADVISOR_DISMISS_STORAGE_KEY = "pve_panel_advisor_dismissed_v1";
export const DEFAULT_SNOOZE_MS = 24 * 60 * 60 * 1000;

const SEVERITY_ORDER = {
  critical: 0,
  warning: 1,
  info: 2,
};

// =============================================================================
// 1. Safe localStorage Helpers & Dismiss / Snooze State
// =============================================================================

function safeGetItem(key) {
  try {
    if (typeof localStorage !== "undefined") {
      return localStorage.getItem(key);
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function safeSetItem(key, value) {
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

function safeRemoveItem(key) {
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

export function loadAdvisorDismissals(nowMs = Date.now()) {
  const raw = safeGetItem(ADVISOR_DISMISS_STORAGE_KEY);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const clean = {};
    let mutated = false;
    for (const [id, entry] of Object.entries(parsed)) {
      if (!id || !entry || typeof entry !== "object") {
        mutated = true;
        continue;
      }
      const mode = entry.mode === "snooze" ? "snooze" : "dismiss";
      const untilMs =
        mode === "snooze" && Number.isFinite(Number(entry.untilMs))
          ? Number(entry.untilMs)
          : null;
      if (mode === "snooze" && (untilMs === null || untilMs <= nowMs)) {
        mutated = true;
        continue;
      }
      clean[id] = {
        mode,
        untilMs,
        atMs: Number.isFinite(Number(entry.atMs)) ? Number(entry.atMs) : nowMs,
      };
    }
    if (mutated) {
      saveAdvisorDismissals(clean);
    }
    return clean;
  } catch {
    return {};
  }
}

export function saveAdvisorDismissals(map) {
  const keys = Object.keys(map || {});
  if (keys.length === 0) {
    safeRemoveItem(ADVISOR_DISMISS_STORAGE_KEY);
    return {};
  }
  safeSetItem(ADVISOR_DISMISS_STORAGE_KEY, JSON.stringify(map));
  return map;
}

export function snoozeFinding(findingId, durationMs = DEFAULT_SNOOZE_MS, nowMs = Date.now()) {
  const id = String(findingId || "").trim();
  if (!id) return loadAdvisorDismissals(nowMs);
  const current = loadAdvisorDismissals(nowMs);
  const ms = Math.max(60 * 1000, Number(durationMs) || DEFAULT_SNOOZE_MS);
  current[id] = {
    mode: "snooze",
    untilMs: nowMs + ms,
    atMs: nowMs,
  };
  saveAdvisorDismissals(current);
  recomputeAndNotify(nowMs);
  return current;
}

export function dismissFinding(findingId, nowMs = Date.now()) {
  const id = String(findingId || "").trim();
  if (!id) return loadAdvisorDismissals(nowMs);
  const current = loadAdvisorDismissals(nowMs);
  current[id] = {
    mode: "dismiss",
    untilMs: null,
    atMs: nowMs,
  };
  saveAdvisorDismissals(current);
  recomputeAndNotify(nowMs);
  return current;
}

export function restoreFinding(findingId, nowMs = Date.now()) {
  const id = String(findingId || "").trim();
  const current = loadAdvisorDismissals(nowMs);
  if (id && Object.prototype.hasOwnProperty.call(current, id)) {
    delete current[id];
    saveAdvisorDismissals(current);
    recomputeAndNotify(nowMs);
  }
  return current;
}

export function clearAllAdvisorDismissals() {
  safeRemoveItem(ADVISOR_DISMISS_STORAGE_KEY);
  recomputeAndNotify();
  return {};
}

export function filterVisibleFindings(findings, dismissals = {}, nowMs = Date.now()) {
  const active = [];
  const suppressed = [];
  for (const f of findings || []) {
    const entry = dismissals?.[f.id];
    const isSuppressed =
      Boolean(entry) &&
      (entry.mode === "dismiss" ||
        (entry.mode === "snooze" &&
          Number.isFinite(Number(entry.untilMs)) &&
          Number(entry.untilMs) > nowMs));
    if (isSuppressed) {
      suppressed.push({ ...f, suppression: entry });
    } else {
      active.push(f);
    }
  }
  return { active, suppressed };
}

export function summarizeFindings(findings) {
  let critical = 0;
  let warning = 0;
  let info = 0;
  for (const f of findings || []) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "warning") warning += 1;
    else info += 1;
  }
  const total = critical + warning + info;
  const highestSeverity =
    critical > 0 ? "critical" : warning > 0 ? "warning" : info > 0 ? "info" : "ok";
  return { total, critical, warning, info, highestSeverity };
}

/**
 * Pure presentation helper for the Top Bar Advisor badge (#advisor-pill).
 * Renders clean single-count badges ("⚠ 4", "✕ 2", "ℹ 1") when findings exist,
 * and "✓ Healthy" when 0 — never duplicating the count alongside an "N Issues" label.
 */
export function formatAdvisorPillPresentation(summary = {}) {
  const total = Math.max(0, Number(summary?.total) || 0);
  const critical = Math.max(0, Number(summary?.critical) || 0);
  const warning = Math.max(0, Number(summary?.warning) || 0);
  const info = Math.max(0, Number(summary?.info) || 0);

  if (total <= 0) {
    return {
      className: "advisor-pill badge badge-ok",
      severity: "ok",
      icon: "✓",
      countText: null,
      labelText: "Healthy",
      displayText: "✓ Healthy",
      count: 0,
      title: "Proactive Health Advisor — All checks healthy",
    };
  }

  let className = "advisor-pill badge badge-info";
  let severity = "info";
  let icon = "ℹ";
  if (critical > 0) {
    className = "advisor-pill badge badge-err";
    severity = "critical";
    icon = "✕";
  } else if (warning > 0) {
    className = "advisor-pill badge badge-warn";
    severity = "warning";
    icon = "⚠";
  }

  const countText = String(total);
  return {
    className,
    severity,
    icon,
    countText,
    labelText: null,
    displayText: `${icon} ${countText}`,
    count: total,
    title: `Proactive Health Advisor: ${critical} Critical, ${warning} Warning, ${info} Info — click to inspect`,
  };
}

const STORAGE_REPO_CATEGORIES = new Set([
  "Storage Capacity",
  "APT Repositories",
  "Backup Protection",
]);
const STORAGE_REPO_RULES = new Set([
  "storage-capacity",
  "enterprise-repo-nag",
  "apt-repo-info",
  "unprotected-guest",
]);
const GUEST_CONFIG_CATEGORIES = new Set([
  "Memory Overcommit",
  "QEMU Guest Agent",
  "Aged Snapshot",
]);
const GUEST_CONFIG_RULES = new Set([
  "memory-overcommit",
  "guest-agent-mismatch",
  "aged-snapshot",
]);

/**
 * Maps an advisor finding's category/rule into a concise summary bucket for the
 * 1-line Datacenter Summary collapsible Advisor banner.
 */
export function mapAdvisorCategoryBucket(category, rule = "") {
  const cat = String(category || "").trim();
  const r = String(rule || "").trim();
  if (STORAGE_REPO_CATEGORIES.has(cat) || STORAGE_REPO_RULES.has(r)) {
    return "Storage/Repo";
  }
  if (GUEST_CONFIG_CATEGORIES.has(cat) || GUEST_CONFIG_RULES.has(r)) {
    return "Guest Config";
  }
  return cat || "Other";
}

/**
 * Pure presentation helper for the 1-line collapsible Datacenter Summary Advisor banner.
 * Produces deterministic category buckets sorted by count desc then bucket name, with
 * zero duplicate count text.
 */
export function formatAdvisorBannerSummary(
  findings = [],
  { loading = false, hasTelemetry = true } = {}
) {
  const list = Array.isArray(findings) ? findings : [];
  const summary = summarizeFindings(list);

  if (summary.total <= 0) {
    if (loading && !hasTelemetry) {
      return {
        severity: "info",
        icon: "⋯",
        headlineText: "Scanning Advisor Checks…",
        breakdownText: "",
        displayText: "⋯ Scanning Advisor Checks…",
        buckets: [],
        summary,
        title: "Proactive Health Advisor — scanning cluster checks",
      };
    }
    return {
      severity: "ok",
      icon: "✓",
      headlineText: "All Advisor Checks Healthy",
      breakdownText: "",
      displayText: "✓ All Advisor Checks Healthy",
      buckets: [],
      summary,
      title: "Proactive Health Advisor — All checks healthy",
    };
  }

  const bucketCounts = new Map();
  for (const item of list) {
    const b = mapAdvisorCategoryBucket(item?.category, item?.rule);
    bucketCounts.set(b, (bucketCounts.get(b) || 0) + 1);
  }
  const buckets = Array.from(bucketCounts.entries())
    .map(([bucket, count]) => ({ bucket, count }))
    .sort((a, b) => b.count - a.count || a.bucket.localeCompare(b.bucket));
  const breakdownText = buckets.map((b) => `${b.count} ${b.bucket}`).join(", ");

  let severity = "info";
  let icon = "ℹ";
  let headlineText = "";
  if (summary.critical > 0) {
    severity = "critical";
    icon = "✕";
    const parts = [`${summary.critical} Critical`];
    if (summary.warning > 0) {
      parts.push(`${summary.warning} Warning${summary.warning === 1 ? "" : "s"}`);
    }
    if (summary.info > 0) {
      parts.push(`${summary.info} Info`);
    }
    headlineText = parts.join(", ");
  } else if (summary.warning > 0) {
    severity = "warning";
    icon = "⚠";
    const warnPart = `${summary.warning} Advisor Warning${summary.warning === 1 ? "" : "s"}`;
    headlineText = summary.info > 0 ? `${warnPart}, ${summary.info} Info` : warnPart;
  } else {
    severity = "info";
    icon = "ℹ";
    headlineText = `${summary.info} Advisor Info`;
  }

  const displayText = breakdownText
    ? `${icon} ${headlineText} · ${breakdownText}`
    : `${icon} ${headlineText}`;

  return {
    severity,
    icon,
    headlineText,
    breakdownText,
    displayText,
    buckets,
    summary,
    title: `Proactive Health Advisor: ${summary.critical} Critical, ${summary.warning} Warning, ${summary.info} Info${breakdownText ? ` · ${breakdownText}` : ""}`,
  };
}

// =============================================================================
// 2. Pure Rule Evaluators (U5 Rules 1–5)
// =============================================================================

function isTruthyFlag(val) {
  if (val === true || val === 1) return true;
  if (typeof val === "string") {
    const s = val.trim().toLowerCase();
    return s === "1" || s === "true" || s === "yes" || s === "on";
  }
  return false;
}

function isFalsyFlag(val) {
  if (val === false || val === 0) return true;
  if (typeof val === "string") {
    const s = val.trim().toLowerCase();
    return s === "0" || s === "false" || s === "no" || s === "off";
  }
  return false;
}

function parseVmidList(raw) {
  if (raw === null || raw === undefined) return [];
  if (Array.isArray(raw)) {
    return raw.map((v) => String(v).trim()).filter(Boolean);
  }
  return String(raw)
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Parses Proxmox QEMU `agent` config value (e.g. `1`, `"1"`, `"enabled=1,fstrim_cloned_disks=1"`).
 */
export function isQemuAgentEnabledInConfig(rawAgent) {
  if (rawAgent === null || rawAgent === undefined) return false;
  if (typeof rawAgent === "boolean") return rawAgent;
  if (typeof rawAgent === "number") return rawAgent === 1;
  const str = String(rawAgent).trim();
  if (!str) return false;
  if (isTruthyFlag(str)) return true;
  if (isFalsyFlag(str)) return false;

  const ps = PropString.parse(str);
  const explicit = ps.get("enabled");
  if (explicit !== undefined) {
    return isTruthyFlag(explicit);
  }
  const leading = ps.leading();
  if (leading !== undefined) {
    return isTruthyFlag(leading);
  }
  return false;
}

/**
 * Rule 1: Memory Overcommit Danger
 * Flags nodes where sum(running non-template guests' maxmem) > warnPct% (default 90% Warning)
 * or > 100% (Critical).
 */
export function evaluateMemoryOvercommit(nodes = [], guests = [], warnPct = 90) {
  const findings = [];
  const allocByNode = new Map();
  const safeWarnPct =
    Number.isFinite(Number(warnPct)) && Number(warnPct) >= 1 && Number(warnPct) <= 100
      ? Number(warnPct)
      : 90;
  const warnRatio = safeWarnPct / 100;

  for (const g of guests || []) {
    if (!g || g.template || g.status !== "running") continue;
    const nodeName = g.node;
    if (!nodeName) continue;
    const maxmem = Number(g.maxmem) || 0;
    const prev = allocByNode.get(nodeName) || { bytes: 0, count: 0 };
    prev.bytes += maxmem;
    prev.count += 1;
    allocByNode.set(nodeName, prev);
  }

  for (const n of nodes || []) {
    if (!n || !n.node) continue;
    const maxmem = Number(n.maxmem) || 0;
    if (maxmem <= 0) continue;
    const alloc = allocByNode.get(n.node) || { bytes: 0, count: 0 };
    const ratio = alloc.bytes / maxmem;
    if (ratio <= warnRatio) continue;

    const isCritical = ratio > 1.0;
    const pctText = `${(ratio * 100).toFixed(1)}%`;
    findings.push({
      id: `mem-overcommit:node/${n.node}`,
      rule: "memory-overcommit",
      category: "Memory Overcommit",
      severity: isCritical ? "critical" : "warning",
      scopeNodes: [n.node],
      node: n.node,
      title: isCritical
        ? `Memory Overcommit Critical on ${n.node} (${pctText})`
        : `High Memory Allocation on ${n.node} (${pctText})`,
      explanation: `${alloc.count} running guest(s) on ${n.node} allocate ${formatBytes(alloc.bytes)} against ${formatBytes(maxmem)} physical RAM (${pctText}). ${isCritical ? "Host OOM killer may terminate VMs under memory pressure." : `Exceeds ${safeWarnPct}% headroom safety threshold; migrate a guest to another node.`}`,
      metrics: {
        allocatedBytes: alloc.bytes,
        totalBytes: maxmem,
        ratio,
        runningGuests: alloc.count,
      },
      action: {
        kind: "node-guests",
        label: "Inspect & Migrate Guests",
        node: n.node,
      },
    });
  }

  return findings;
}

/**
 * Checks whether a single /cluster/backup schedule covers a given guest.
 */
export function isGuestMatchedByBackupJob(guest, job) {
  if (!guest || !job || typeof job !== "object") return false;
  if (isFalsyFlag(job.enabled) || isTruthyFlag(job.disable)) {
    return false;
  }
  if (job.node && String(job.node).trim() && String(job.node).trim() !== String(guest.node || "")) {
    return false;
  }
  const vmidStr = String(guest.vmid ?? "");
  const excluded = parseVmidList(job.exclude);
  if (excluded.includes(vmidStr)) {
    return false;
  }
  if (isTruthyFlag(job.all)) {
    return true;
  }
  const included = parseVmidList(job.vmid);
  if (included.includes(vmidStr)) {
    return true;
  }
  if (job.pool && guest.pool && String(job.pool).trim() === String(guest.pool).trim()) {
    return true;
  }
  return false;
}

/**
 * Rule 2: Unprotected Running Guests
 * Flags running non-template VMs/LXCs not matched by any enabled /cluster/backup job
 * AND having zero backups in cluster storage.
 */
export function evaluateUnprotectedGuests(guests = [], backupJobs = [], backedUpVmids = []) {
  const findings = [];
  const backedUpSet = new Set();

  if (backedUpVmids instanceof Set) {
    for (const v of backedUpVmids) backedUpSet.add(String(v));
  } else if (Array.isArray(backedUpVmids)) {
    for (const v of backedUpVmids) backedUpSet.add(String(v));
  } else if (backedUpVmids && typeof backedUpVmids === "object") {
    for (const [k, cnt] of Object.entries(backedUpVmids)) {
      if (Number(cnt) > 0 || cnt === true) backedUpSet.add(String(k));
    }
  }

  const jobs = Array.isArray(backupJobs) ? backupJobs : [];

  for (const g of guests || []) {
    if (!g || g.template || g.status !== "running") continue;
    const gtype = g.type === "lxc" ? "lxc" : "qemu";
    const vmidStr = String(g.vmid);
    const hasBackupVol = backedUpSet.has(vmidStr);
    const matchedJob = jobs.some((job) => isGuestMatchedByBackupJob(g, job));
    if (hasBackupVol || matchedJob) continue;

    const guestId = `${gtype}/${g.vmid}`;
    const label = `${gtype.toUpperCase()} ${g.vmid} (${g.name || guestId})`;
    findings.push({
      id: `unprotected-guest:${guestId}`,
      rule: "unprotected-guest",
      category: "Backup Protection",
      severity: "warning",
      scopeNodes: g.node ? [g.node] : [],
      node: g.node || "",
      vmid: Number(g.vmid),
      guestType: gtype,
      title: `Unprotected Running Guest: ${label}`,
      explanation: `${label} on ${g.node || "cluster"} is not covered by any enabled /cluster/backup schedule and has 0 backup archives across storage pools.`,
      action: {
        kind: "backup-guest",
        label: "Backup Now",
        guestId,
        node: g.node,
        vmid: Number(g.vmid),
        guestType: gtype,
      },
      secondaryAction: {
        kind: "datacenter-backup",
        label: "Backup Schedules",
      },
    });
  }

  return findings;
}

function normalizeGuestDetailsMap(guestDetails) {
  const map = new Map();
  if (!guestDetails) return map;
  if (guestDetails instanceof Map) {
    return guestDetails;
  }
  if (Array.isArray(guestDetails)) {
    for (const item of guestDetails) {
      if (!item) continue;
      const key = item.id || (item.type && item.vmid !== undefined ? `${item.type}/${item.vmid}` : null);
      if (key) map.set(key, item);
    }
    return map;
  }
  if (typeof guestDetails === "object") {
    for (const [k, v] of Object.entries(guestDetails)) {
      map.set(k, v);
    }
  }
  return map;
}

/**
 * Rule 3: Aged CoW Snapshots
 * Flags any guest snapshot older than 14 days (snaptime < now - 14d; > 30d Critical).
 */
export function evaluateAgedSnapshots(
  guests = [],
  guestDetails = [],
  nowUnixSecs = Math.floor(Date.now() / 1000),
  maxAgeDays = 14
) {
  const findings = [];
  const detailsMap = normalizeGuestDetailsMap(guestDetails);
  const cutoff = Number(nowUnixSecs) - Number(maxAgeDays) * 86400;

  for (const g of guests || []) {
    if (!g || g.template) continue;
    const gtype = g.type === "lxc" ? "lxc" : "qemu";
    const guestId = `${gtype}/${g.vmid}`;
    const detail = detailsMap.get(guestId);
    const snapshots = Array.isArray(detail?.snapshots) ? detail.snapshots : [];

    for (const snap of snapshots) {
      if (!snap || !snap.name || snap.name === "current") continue;
      const snaptime = Number(snap.snaptime) || 0;
      if (snaptime <= 0 || snaptime >= cutoff) continue;

      const ageDays = Math.max(maxAgeDays + 1, Math.floor((nowUnixSecs - snaptime) / 86400));
      const critDays = Math.max(30, Number(maxAgeDays) * 2);
      const severity = ageDays > critDays ? "critical" : "warning";
      const label = `${gtype.toUpperCase()} ${g.vmid} (${g.name || guestId})`;

      findings.push({
        id: `aged-snapshot:${guestId}:${snap.name}`,
        rule: "aged-snapshot",
        category: "Aged Snapshot",
        severity,
        scopeNodes: g.node ? [g.node] : [],
        node: g.node || "",
        vmid: Number(g.vmid),
        guestType: gtype,
        title: `Aged CoW Snapshot '${snap.name}' on ${label} (${ageDays}d old)`,
        explanation: `Snapshot '${snap.name}' is ${ageDays} days old (> ${maxAgeDays}d threshold) and can silently bloat ZFS/LVM-Thin/qcow2 CoW delta chains.`,
        metrics: { ageDays, snaptime, snapname: snap.name },
        action: {
          kind: "guest-snapshots",
          label: "Open Snapshots DAG",
          guestId,
          snapname: snap.name,
        },
      });
    }
  }

  return findings;
}

/**
 * Rule 4: QEMU Guest Agent Mismatch
 * Flags running QEMU VMs where `agent` is enabled in config yet guest agent interfaces report unavailable.
 * Provides 1-click jump to Guest Console + preloaded `Install & Enable qemu-guest-agent` snippet.
 */
export function evaluateGuestAgentMismatch(guests = [], guestDetails = []) {
  const findings = [];
  const detailsMap = normalizeGuestDetailsMap(guestDetails);

  for (const g of guests || []) {
    if (!g || g.template || g.type !== "qemu" || g.status !== "running") continue;
    const guestId = `qemu/${g.vmid}`;
    const detail = detailsMap.get(guestId);
    if (!detail) continue;

    const agentEnabled = isQemuAgentEnabledInConfig(detail.agent_config);
    if (!agentEnabled || detail.agent_available !== false) continue;

    const label = `VM ${g.vmid} (${g.name || guestId})`;
    findings.push({
      id: `agent-mismatch:${guestId}`,
      rule: "guest-agent-mismatch",
      category: "QEMU Guest Agent",
      severity: "warning",
      scopeNodes: g.node ? [g.node] : [],
      node: g.node || "",
      vmid: Number(g.vmid),
      guestType: "qemu",
      title: `QEMU Guest Agent Unreachable on ${label}`,
      explanation: `${label} has QEMU Guest Agent enabled in Proxmox config, but the guest OS agent is not responding (no live IPs or clean fs-freeze on snapshots/backups).`,
      action: {
        kind: "console-agent-snippet",
        label: "Open Console + Install Agent",
        guestId,
        node: g.node,
        vmid: Number(g.vmid),
        snippetId: "builtin-qemu-guest-agent",
      },
      secondaryAction: {
        kind: "guest-options",
        label: "Guest Options",
        guestId,
      },
    });
  }

  return findings;
}

/**
 * Rule 5: Storage Capacity (> storageWarnPct% Warning / >= 95% Critical) & Unauthenticated Enterprise Repo Nag Check.
 */
export function evaluateStorageAndRepoHealth(storages = [], nodeAptList = [], storageWarnPct = 85) {
  const findings = [];
  const safeWarnPct =
    Number.isFinite(Number(storageWarnPct)) &&
    Number(storageWarnPct) >= 1 &&
    Number(storageWarnPct) <= 100
      ? Number(storageWarnPct)
      : 85;
  const warnRatio = safeWarnPct / 100;

  // 5a. Storage Capacity (deduplicate shared pools while keeping all mounted nodes in scopeNodes)
  const storageMap = new Map();
  for (const s of storages || []) {
    if (!s || !s.storage) continue;
    const isShared = Boolean(s.shared === 1 || s.shared === true);
    const key = isShared ? `shared:${s.storage}` : `local:${s.node || ""}:${s.storage}`;
    const existing = storageMap.get(key);
    if (existing) {
      if (s.node && !existing.scopeNodes.includes(s.node)) {
        existing.scopeNodes.push(s.node);
      }
      if ((Number(s.disk) || 0) > existing.disk) {
        existing.disk = Number(s.disk) || 0;
      }
      if ((Number(s.maxdisk) || 0) > existing.maxdisk) {
        existing.maxdisk = Number(s.maxdisk) || 0;
      }
    } else {
      storageMap.set(key, {
        storage: s.storage,
        shared: isShared,
        node: s.node || "",
        id: s.id || `storage/${s.node || "pve-01"}/${s.storage}`,
        disk: Number(s.disk) || 0,
        maxdisk: Number(s.maxdisk) || 0,
        scopeNodes: s.node ? [s.node] : [],
      });
    }
  }

  for (const st of storageMap.values()) {
    if (st.maxdisk <= 0) continue;
    const ratio = st.disk / st.maxdisk;
    if (ratio <= warnRatio) continue;

    const isCritical = ratio >= 0.95;
    const pctText = `${(ratio * 100).toFixed(1)}%`;
    const freeBytes = Math.max(0, st.maxdisk - st.disk);
    const scopeLabel = st.shared ? `${st.storage} (shared)` : `${st.storage} on ${st.node}`;

    findings.push({
      id: `storage-capacity:${st.shared ? "shared" : st.node}/${st.storage}`,
      rule: "storage-capacity",
      category: "Storage Capacity",
      severity: isCritical ? "critical" : "warning",
      scopeNodes: st.scopeNodes,
      node: st.node,
      storage: st.storage,
      title: isCritical
        ? `Storage Nearly Full: ${scopeLabel} (${pctText})`
        : `Storage High Usage: ${scopeLabel} (${pctText})`,
      explanation: `${scopeLabel} is using ${formatBytes(st.disk)} of ${formatBytes(st.maxdisk)} (${formatBytes(freeBytes)} free). Inspect the Storage Treemap to prune old backups, ISOs, or orphan volumes.`,
      metrics: { usedBytes: st.disk, totalBytes: st.maxdisk, freeBytes, ratio },
      action: {
        kind: "storage-summary",
        label: "Inspect Treemap & Prune",
        resourceId: st.id,
        node: st.node,
        storage: st.storage,
      },
    });
  }

  // 5b. Unauthenticated Enterprise Repo without Active Subscription
  for (const entry of nodeAptList || []) {
    if (!entry || !entry.node) continue;
    const subActive = Boolean(entry.subscription_active);
    const hasPveEnt = Boolean(entry.pve_enterprise_enabled);
    const hasCephEnt = Boolean(entry.ceph_enterprise_enabled);

    if ((hasPveEnt || hasCephEnt) && !subActive) {
      const repos = [];
      if (hasPveEnt) repos.push("pve-enterprise");
      if (hasCephEnt) repos.push("ceph-enterprise");
      findings.push({
        id: `apt-enterprise-nag:node/${entry.node}`,
        rule: "enterprise-repo-nag",
        category: "APT Repositories",
        severity: "warning",
        scopeNodes: [entry.node],
        node: entry.node,
        title: `Unauthenticated Enterprise Repo on ${entry.node}`,
        explanation: `Node ${entry.node} has ${repos.join(" & ")} enabled without an active Proxmox subscription (${entry.subscription_status || "NotFound"}). APT updates will fail with HTTP 401 until switched to No-Subscription.`,
        action: {
          kind: "node-apt",
          label: "Switch to No-Subscription",
          resourceId: `node/${entry.node}`,
          node: entry.node,
        },
      });
    } else if (!subActive && !entry.pve_no_subscription_enabled && entry.pve_no_subscription_enabled === false) {
      findings.push({
        id: `apt-no-updates-repo:node/${entry.node}`,
        rule: "apt-repo-info",
        category: "APT Repositories",
        severity: "info",
        scopeNodes: [entry.node],
        node: entry.node,
        title: `No Proxmox APT Channel Active on ${entry.node}`,
        explanation: `Node ${entry.node} has neither Enterprise nor No-Subscription Proxmox repositories enabled; security updates will not be discovered.`,
        action: {
          kind: "node-apt",
          label: "Configure APT Repos",
          resourceId: `node/${entry.node}`,
          node: entry.node,
        },
      });
    }
  }

  return findings;
}

/**
 * Evaluates all 5 Proactive Health Advisor rules and sorts findings by severity (Critical > Warning > Info).
 * Thresholds default to active effective preferences (backed by `/api/meta` defaults 90 / 85 / 30).
 */
export function evaluateClusterAdvisor({
  nodes = [],
  guests = [],
  storages = [],
  advisorData = null,
  nowUnixSecs = Math.floor(Date.now() / 1000),
  thresholds = null,
} = {}) {
  const backupJobs = advisorData?.backup_jobs || [];
  const backedUpVmids = advisorData?.backed_up_vmids || [];
  const guestDetails = advisorData?.guest_details || [];
  const nodeApt = advisorData?.node_apt || [];

  const eff = thresholds || getEffectiveAdvisorThresholds(getState()?.meta);
  const memWarnPct = eff?.memWarnPct ?? 90;
  const storageWarnPct = eff?.storageWarnPct ?? 85;
  const snapshotAgeDays = eff?.snapshotAgeDays ?? 30;

  const all = [
    ...evaluateMemoryOvercommit(nodes, guests, memWarnPct),
    ...evaluateUnprotectedGuests(guests, backupJobs, backedUpVmids),
    ...evaluateAgedSnapshots(guests, guestDetails, nowUnixSecs, snapshotAgeDays),
    ...evaluateGuestAgentMismatch(guests, guestDetails),
    ...evaluateStorageAndRepoHealth(storages, nodeApt, storageWarnPct),
  ];

  all.sort((a, b) => {
    const sa = SEVERITY_ORDER[a.severity] ?? 9;
    const sb = SEVERITY_ORDER[b.severity] ?? 9;
    if (sa !== sb) return sa - sb;
    return String(a.id).localeCompare(String(b.id));
  });

  return all;
}

// =============================================================================
// 3. Reactive Advisor Store Controller & 1-Click Action Dispatcher
// =============================================================================

const advisorListeners = new Set();
let advisorApiData = null;
let advisorLoading = false;
let advisorError = null;
let advisorLastUpdated = 0;
let advisorAllFindings = [];
let advisorActiveFindings = [];
let advisorSuppressedFindings = [];
let advisorSummary = { total: 0, critical: 0, warning: 0, info: 0, highestSeverity: "ok" };

let storeUnsub = null;
let prefsUnsub = null;
let pollTimer = null;
let fetchInFlight = null;
let advisorAbort = null;
let advisorEpoch = 0;
let actionHandlers = {
  onBackupGuest: null,
};

export function registerAdvisorActionHandlers(handlers = {}) {
  actionHandlers = { ...actionHandlers, ...handlers };
}

function recomputeAdvisorState(nowMs = Date.now()) {
  const dismissals = loadAdvisorDismissals(nowMs);
  const all = evaluateClusterAdvisor({
    nodes: getNodes(),
    guests: getGuests(),
    storages: getStorages(),
    advisorData: advisorApiData,
    nowUnixSecs: advisorApiData?.timestamp || Math.floor(nowMs / 1000),
  });
  const { active, suppressed } = filterVisibleFindings(all, dismissals, nowMs);
  advisorAllFindings = all;
  advisorActiveFindings = active;
  advisorSuppressedFindings = suppressed;
  advisorSummary = summarizeFindings(active);
}

function notifyAdvisorListeners() {
  const snapshot = getAdvisorState();
  for (const fn of advisorListeners) {
    try {
      fn(snapshot);
    } catch {
      // isolate listener errors
    }
  }
}

function recomputeAndNotify(nowMs = Date.now()) {
  recomputeAdvisorState(nowMs);
  notifyAdvisorListeners();
}

export function recomputeAdvisorNow(nowMs = Date.now()) {
  recomputeAndNotify(nowMs);
  return getAdvisorState();
}

export function getAdvisorState() {
  return {
    loading: advisorLoading,
    error: advisorError,
    lastUpdated: advisorLastUpdated,
    hasTelemetry: Boolean(advisorApiData),
    allFindings: advisorAllFindings,
    activeFindings: advisorActiveFindings,
    suppressedFindings: advisorSuppressedFindings,
    summary: advisorSummary,
  };
}

export function getAdvisorGuestDetails() {
  return Array.isArray(advisorApiData?.guest_details)
    ? advisorApiData.guest_details
    : [];
}

export function subscribeAdvisor(listener) {
  advisorListeners.add(listener);
  listener(getAdvisorState());
  return () => advisorListeners.delete(listener);
}

export async function refreshAdvisor({ force = false } = {}) {
  if (!getState().auth.authenticated) {
    return getAdvisorState();
  }
  if (fetchInFlight && !force) {
    return fetchInFlight;
  }
  const myEpoch = ++advisorEpoch;
  if (advisorAbort) {
    advisorAbort.abort();
  }
  const ctrl = new AbortController();
  advisorAbort = ctrl;

  advisorLoading = true;
  advisorError = null;
  notifyAdvisorListeners();

  const run = (async () => {
    try {
      const res = await apiGetSwr("/api/cluster/advisor", {
        freshMs: 12000,
        force,
        signal: ctrl.signal,
        onRevalidate: (fresh) => {
          if (myEpoch !== advisorEpoch || ctrl.signal.aborted) return;
          if (fresh?.data) {
            advisorApiData = fresh.data;
            advisorLastUpdated = Date.now();
            recomputeAndNotify();
          }
        },
      });
      if (myEpoch !== advisorEpoch || ctrl.signal.aborted) {
        return getAdvisorState();
      }
      if (res?.data) {
        advisorApiData = res.data;
        advisorLastUpdated = Date.now();
      }
      advisorError = null;
    } catch (err) {
      if (err?.name === "AbortError" || myEpoch !== advisorEpoch || ctrl.signal.aborted) {
        return getAdvisorState();
      }
      advisorError = err?.message || "Failed to load advisor telemetry";
    } finally {
      if (myEpoch === advisorEpoch) {
        if (advisorAbort === ctrl) advisorAbort = null;
        advisorLoading = false;
        fetchInFlight = null;
        recomputeAndNotify();
      }
    }
    return getAdvisorState();
  })();

  fetchInFlight = run;
  return run;
}

export function getAdvisorDiagnostics() {
  return {
    subscriberCount: advisorListeners.size,
    hasPollTimer: Boolean(pollTimer),
    hasStoreSub: Boolean(storeUnsub),
  };
}

export function initAdvisorController() {
  if (!storeUnsub) {
    let lastResourceSig = "";
    storeUnsub = subscribe((state, reason) => {
      if (!state.auth.authenticated) return;
      if (reason === "cluster-switch") {
        advisorEpoch += 1;
        if (advisorAbort) {
          advisorAbort.abort();
          advisorAbort = null;
        }
        fetchInFlight = null;
        advisorApiData = null;
        advisorLastUpdated = 0;
        advisorError = null;
        lastResourceSig = "";
        recomputeAndNotify();
        refreshAdvisor({ force: true }).catch(() => {});
        return;
      }
      if (reason === "meta") {
        recomputeAndNotify();
        return;
      }
      const res = getResources();
      const sig = `${res.length}|${res
        .map((r) => `${r.id}:${r.status || ""}:${r.maxmem || ""}:${r.type === "storage" ? r.disk || "" : ""}`)
        .join(",")}`;
      if (sig !== lastResourceSig) {
        lastResourceSig = sig;
        recomputeAndNotify();
      }
    });
  }
  if (!prefsUnsub) {
    prefsUnsub = subscribePrefs(() => {
      if (getState().auth.authenticated) {
        recomputeAndNotify();
      }
    });
  }
  if (!pollTimer && typeof setInterval !== "undefined") {
    pollTimer = setInterval(() => {
      if (getState().auth.authenticated) {
        refreshAdvisor({ force: false }).catch(() => {});
      }
    }, 30000);
  }
  refreshAdvisor({ force: false }).catch(() => {});
}

export function stopAdvisorController() {
  advisorEpoch += 1;
  if (advisorAbort) {
    advisorAbort.abort();
    advisorAbort = null;
  }
  fetchInFlight = null;
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (storeUnsub) {
    storeUnsub();
    storeUnsub = null;
  }
  if (prefsUnsub) {
    prefsUnsub();
    prefsUnsub = null;
  }
  advisorApiData = null;
  advisorLoading = false;
  advisorError = null;
  advisorLastUpdated = 0;
  advisorAllFindings = [];
  advisorActiveFindings = [];
  advisorSuppressedFindings = [];
  advisorSummary = { total: 0, critical: 0, warning: 0, info: 0, highestSeverity: "ok" };
  notifyAdvisorListeners();
}

export function executeAdvisorAction(action, { closeModal = null } = {}) {
  if (!action || typeof action !== "object") return;
  if (typeof closeModal === "function") {
    closeModal();
  }
  switch (action.kind) {
    case "node-guests":
      if (action.node) selectResource(`node/${action.node}`, "guests");
      break;
    case "backup-guest":
      if (typeof actionHandlers.onBackupGuest === "function") {
        actionHandlers.onBackupGuest({
          node: action.node,
          vmid: action.vmid,
          guestType: action.guestType,
          guestId: action.guestId,
        });
      } else if (action.guestId) {
        selectResource(action.guestId, "backup");
      }
      break;
    case "datacenter-backup":
      selectResource("datacenter", "backup");
      break;
    case "guest-snapshots":
      if (action.guestId) selectResource(action.guestId, "snapshots");
      break;
    case "console-agent-snippet":
      if (action.guestId) {
        selectResource(action.guestId, "console");
      }
      openSnippetsDrawer({
        initialSearch: "qemu-guest-agent",
        highlightSnippetId: action.snippetId || "builtin-qemu-guest-agent",
      });
      showToast(
        "Opened Guest Console with 'Install & Enable qemu-guest-agent' playbook ready to send.",
        "info"
      );
      break;
    case "guest-options":
      if (action.guestId) selectResource(action.guestId, "options");
      break;
    case "storage-summary":
      if (action.resourceId) selectResource(action.resourceId, "summary");
      break;
    case "node-apt":
      if (action.node) selectResource(`node/${action.node}`, "apt");
      break;
    default:
      selectResource("datacenter", "advisor");
      break;
  }
}

// =============================================================================
// 4. Reusable Advisor Insights Card & Top-Bar Modal UI (XSS-Safe DOM)
// =============================================================================

function severityBadge(severity) {
  if (severity === "critical") return badge("Critical", "err");
  if (severity === "warning") return badge("Warning", "warn");
  return badge("Info", "info");
}

function formatSuppressionHint(suppression) {
  if (!suppression) return "";
  if (suppression.mode === "snooze" && suppression.untilMs) {
    const minsLeft = Math.max(1, Math.round((suppression.untilMs - Date.now()) / 60000));
    if (minsLeft >= 60) {
      return `Snoozed (${Math.round(minsLeft / 60)}h left)`;
    }
    return `Snoozed (${minsLeft}m left)`;
  }
  return "Dismissed";
}

function scopeFilterList(list, scope, nodeName) {
  if (scope !== "node" || !nodeName) return list;
  return list.filter(
    (f) =>
      f.node === nodeName ||
      (Array.isArray(f.scopeNodes) && f.scopeNodes.includes(nodeName))
  );
}

/**
 * Mountable Proactive Health Advisor Card (used on Datacenter Overview, Datacenter Advisor Tab,
 * Node Summary, and Top-Bar Advisor Modal).
 */
export function createAdvisorInsightsCard({
  scope = "cluster",
  nodeName = null,
  compact = false,
  maxItems = 6,
  closeModal = null,
  onOpenAll = null,
} = {}) {
  let currentScopeNode = nodeName;
  let activeFilter = "all"; // all | critical | warning | info | suppressed

  const root = el("div", {
    className: `card advisor-card${compact ? " is-compact" : ""}`,
    dataset: { advisorScope: scope, advisorNode: currentScopeNode || "" },
  });

  let pbsAuditCache = null;
  let pbsAuditRequested = false;

  function renderPbsAuditStrip() {
    if (scope !== "cluster" || compact) return null;
    if (!pbsAuditRequested) {
      pbsAuditRequested = true;
      apiGetSwr("/api/cluster/backup/audit", { freshMs: 10000 })
        .then((res) => {
          if (res?.data?.summary) {
            pbsAuditCache = res.data.summary;
            render(getAdvisorState());
          }
        })
        .catch(() => {});
    }
    if (!pbsAuditCache) return null;
    const s = pbsAuditCache;
    return el(
      "div",
      { className: "pill-row advisor-pbs-strip", dataset: { advisorPbsStrip: "1" }, style: { marginBottom: "8px" } },
      el("span", { className: "muted", text: "PBS Protection:" }),
      el("span", { className: "badge badge-ok", dataset: { pbsState: "Verified" }, text: `✓ Verified: ${s.verified ?? 0}` }),
      el("span", { className: "badge badge-warn", dataset: { pbsState: "Unverified" }, text: `⚠ Unverified: ${s.unverified ?? 0}` }),
      el("span", { className: "badge badge-warn", dataset: { pbsState: "Stale > 7d" }, text: `⏱ Stale > 7d: ${s.stale ?? 0}` }),
      el("span", { className: "badge badge-err", dataset: { pbsState: "Unprotected" }, text: `✕ Unprotected: ${s.unprotected ?? 0}` }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Open Backup Audit →",
        onClick: () => selectResource("datacenter", "backup"),
      })
    );
  }

  function render(advState) {
    clear(root);

    const activeScoped = scopeFilterList(advState.activeFindings, scope, currentScopeNode);
    const suppressedScoped = scopeFilterList(advState.suppressedFindings, scope, currentScopeNode);
    const summary = summarizeFindings(activeScoped);

    const titleText =
      scope === "node" && currentScopeNode
        ? `Proactive Health Advisor (${currentScopeNode})`
        : "Proactive Cluster Health Advisor";

    const headerLeft = el(
      "div",
      { className: "actions-row advisor-header-left" },
      el("h3", { className: "card-title", text: titleText }),
      summary.critical > 0 ? badge(`${summary.critical} Critical`, "err") : null,
      summary.warning > 0 ? badge(`${summary.warning} Warning`, "warn") : null,
      summary.info > 0 ? badge(`${summary.info} Info`, "info") : null,
      summary.total === 0 ? badge("All Checks Healthy", "ok") : null
    );

    const headerRight = el(
      "div",
      { className: "actions-row" },
      suppressedScoped.length > 0
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { advisorRestoreAll: "1" },
            text: `Restore (${suppressedScoped.length})`,
            title: "Restore all snoozed and dismissed findings",
            onClick: () => {
              clearAllAdvisorDismissals();
              showToast("Restored all dismissed and snoozed advisor findings.", "ok");
            },
          })
        : null,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: advState.loading ? "Scanning..." : "Re-Scan",
        disabled: advState.loading,
        onClick: () => refreshAdvisor({ force: true }),
      }),
      compact && typeof onOpenAll === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Full Advisor →",
            onClick: () => onOpenAll(),
          })
        : null
    );

    root.appendChild(el("div", { className: "card-header" }, headerLeft, headerRight));

    if (advState.error) {
      root.appendChild(
        el("div", {
          className: "notice warn",
          text: `Advisor telemetry partial/unavailable: ${advState.error}`,
        })
      );
    }

    // Filter pills (shown in full mode or whenever there are findings/suppressed items)
    if (!compact || activeScoped.length > 0 || suppressedScoped.length > 0) {
      const filters = [
        { id: "all", label: `All (${activeScoped.length})` },
        { id: "critical", label: `Critical (${summary.critical})` },
        { id: "warning", label: `Warning (${summary.warning})` },
        { id: "info", label: `Info (${summary.info})` },
        { id: "suppressed", label: `Snoozed / Dismissed (${suppressedScoped.length})` },
      ];
      const filterRow = el("div", { className: "advisor-filter-row" });
      for (const f of filters) {
        if (compact && f.id !== "all" && f.id !== "suppressed" && !f.label.includes("(")) continue;
        filterRow.appendChild(
          el("button", {
            type: "button",
            className: `btn btn-sm ${activeFilter === f.id ? "btn-primary" : "btn-secondary"}`,
            dataset: { advisorFilter: f.id },
            text: f.label,
            onClick: () => {
              activeFilter = f.id;
              render(getAdvisorState());
            },
          })
        );
      }
      root.appendChild(filterRow);
    }

    let visibleList =
      activeFilter === "suppressed"
        ? suppressedScoped
        : activeFilter === "all"
          ? activeScoped
          : activeScoped.filter((f) => f.severity === activeFilter);

    const truncatedCount =
      compact && activeFilter !== "suppressed" && visibleList.length > maxItems
        ? visibleList.length - maxItems
        : 0;
    if (truncatedCount > 0) {
      visibleList = visibleList.slice(0, maxItems);
    }

    const listEl = el("div", { className: "advisor-list" });
    if (visibleList.length === 0) {
      listEl.appendChild(
        el(
          "div",
          { className: "advisor-empty muted" },
          activeFilter === "suppressed"
            ? "No snoozed or dismissed advisor findings."
            : advState.loading && !advState.hasTelemetry
              ? "Scanning cluster health rules..."
              : "No active health or misconfiguration issues in this view."
        )
      );
    } else {
      for (const item of visibleList) {
        const isSuppressedView = activeFilter === "suppressed";
        const row = el(
          "article",
          {
            className: `advisor-finding sev-${item.severity}`,
            dataset: { advisorFindingId: item.id, advisorRule: item.rule },
          },
          el(
            "div",
            { className: "advisor-finding-main" },
            el(
              "div",
              { className: "advisor-finding-head" },
              severityBadge(item.severity),
              badge(item.category),
              item.rule === "unprotected-guest"
                ? el("span", {
                    className: "badge badge-err",
                    dataset: { pbsState: "Unprotected" },
                    "aria-label": "Backup protection status: Unprotected",
                    text: "✕ Unprotected",
                  })
                : null,
              item.node ? badge(item.node, "muted") : null,
              isSuppressedView && item.suppression
                ? badge(formatSuppressionHint(item.suppression), "info")
                : null,
              el("strong", { className: "advisor-finding-title", text: item.title })
            ),
            el("p", { className: "advisor-finding-desc muted", text: item.explanation })
          ),
          el(
            "div",
            { className: "actions-row advisor-finding-actions" },
            item.action
              ? el("button", {
                  type: "button",
                  className: "btn btn-sm btn-primary",
                  dataset: { advisorAction: item.action.kind, advisorFindingAction: item.id },
                  text: item.action.label,
                  onClick: () => executeAdvisorAction(item.action, { closeModal }),
                })
              : null,
            item.secondaryAction
              ? el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: item.secondaryAction.label,
                  onClick: () => executeAdvisorAction(item.secondaryAction, { closeModal }),
                })
              : null,
            isSuppressedView
              ? el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  dataset: { advisorRestore: item.id },
                  text: "Restore",
                  onClick: () => {
                    restoreFinding(item.id);
                    showToast("Finding restored to active advisor list.", "ok");
                  },
                })
              : el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  dataset: { advisorSnooze: item.id },
                  text: "Snooze 24h",
                  title: "Hide this finding for 24 hours",
                  onClick: () => {
                    snoozeFinding(item.id, DEFAULT_SNOOZE_MS);
                    showToast("Snoozed finding for 24 hours.", "info");
                  },
                }),
            !isSuppressedView
              ? el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  dataset: { advisorDismiss: item.id },
                  text: "Dismiss",
                  title: "Dismiss this finding (restorable via Snoozed / Dismissed filter)",
                  onClick: () => {
                    dismissFinding(item.id);
                    showToast("Dismissed advisor finding (restorable anytime).", "info");
                  },
                })
              : null
          )
        );
        listEl.appendChild(row);
      }
    }

    const pbsStripEl = renderPbsAuditStrip();
    if (pbsStripEl) {
      root.appendChild(pbsStripEl);
    }
    root.appendChild(listEl);

    if (truncatedCount > 0 && typeof onOpenAll === "function") {
      root.appendChild(
        el(
          "div",
          { className: "advisor-more-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: `Show ${truncatedCount} more finding(s) in Health Advisor →`,
            onClick: () => onOpenAll(),
          })
        )
      );
    }
  }

  const unsub = subscribeAdvisor(render);

  return {
    element: root,
    setNode(nextNodeName) {
      if (currentScopeNode !== nextNodeName) {
        currentScopeNode = nextNodeName;
        root.dataset.advisorNode = currentScopeNode || "";
        render(getAdvisorState());
      }
    },
    destroy() {
      unsub();
    },
  };
}

/**
 * Compact 1-line collapsible Advisor Summary Banner for Datacenter -> Summary.
 * Collapsed by default to preserve above-the-fold density for KPIs, Nodes, and Top-10 Consumers.
 */
export function createAdvisorSummaryBanner({
  scope = "cluster",
  nodeName = null,
  maxItems = 4,
  onOpenAll = null,
} = {}) {
  let expanded = false;
  let currentScopeNode = nodeName;
  let lastState = getAdvisorState();

  const chevronEl = el("span", {
    className: "advisor-banner-chevron",
    "aria-hidden": "true",
    text: "▸",
  });
  const iconEl = el("span", {
    className: "advisor-banner-icon",
    "aria-hidden": "true",
    text: "✓",
  });
  const headlineEl = el("span", {
    className: "advisor-banner-headline",
    text: "All Advisor Checks Healthy",
  });
  const breakdownEl = el("span", {
    className: "advisor-banner-breakdown",
    hidden: true,
    text: "",
  });

  const toggleBtn = el(
    "button",
    {
      type: "button",
      className: "advisor-banner-toggle",
      "aria-expanded": "false",
      onClick: () => setExpanded(!expanded),
    },
    chevronEl,
    iconEl,
    headlineEl,
    breakdownEl
  );

  const expandBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary advisor-banner-expand",
    "aria-expanded": "false",
    text: "Expand",
    onClick: () => setExpanded(!expanded),
  });

  const openBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary advisor-banner-open",
    text: "Open Full Advisor →",
    onClick: () => {
      if (typeof onOpenAll === "function") {
        onOpenAll();
      } else {
        selectResource("datacenter", "advisor");
      }
    },
  });

  const mainRow = el(
    "div",
    { className: "advisor-banner-main" },
    toggleBtn,
    el("div", { className: "advisor-banner-actions" }, expandBtn, openBtn)
  );

  const detailsEl = el("div", {
    className: "advisor-banner-details",
    hidden: true,
  });

  const root = el(
    "div",
    {
      className: "card advisor-summary-banner sev-ok",
      dataset: {
        advisorScope: scope,
        collapsed: "true",
        advisorSeverity: "ok",
        advisorCount: "0",
      },
    },
    mainRow,
    detailsEl
  );

  function renderDetails(activeScoped) {
    clear(detailsEl);
    if (activeScoped.length === 0) {
      detailsEl.appendChild(
        el("div", {
          className: "muted advisor-banner-empty",
          text: "No active health or misconfiguration findings.",
        })
      );
      return;
    }

    const shown = activeScoped.slice(0, maxItems);
    for (const item of shown) {
      detailsEl.appendChild(
        el(
          "div",
          {
            className: `advisor-banner-item sev-${item.severity}`,
            dataset: { advisorFindingId: item.id, advisorRule: item.rule },
          },
          el(
            "div",
            { className: "advisor-banner-item-main" },
            severityBadge(item.severity),
            el("span", {
              className: "advisor-banner-item-title",
              text: item.title,
              title: item.explanation || item.title,
            }),
            badge(mapAdvisorCategoryBucket(item.category, item.rule)),
            item.node ? badge(item.node, "muted") : null
          ),
          item.action
            ? el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary advisor-banner-item-action",
                dataset: { advisorAction: item.action.kind },
                text: item.action.label,
                onClick: () => executeAdvisorAction(item.action),
              })
            : null
        )
      );
    }

    if (activeScoped.length > maxItems) {
      detailsEl.appendChild(
        el(
          "div",
          { className: "advisor-banner-more" },
          el("span", {
            className: "muted",
            text: `+${activeScoped.length - maxItems} more finding(s) in Full Advisor`,
          })
        )
      );
    }
  }

  function syncExpandedDom() {
    root.dataset.collapsed = String(!expanded);
    toggleBtn.setAttribute("aria-expanded", String(expanded));
    expandBtn.setAttribute("aria-expanded", String(expanded));
    expandBtn.textContent = expanded ? "Collapse" : "Expand";
    chevronEl.textContent = expanded ? "▾" : "▸";
    detailsEl.hidden = !expanded;
    if (expanded) {
      const activeScoped = scopeFilterList(lastState.activeFindings, scope, currentScopeNode);
      renderDetails(activeScoped);
    }
  }

  function setExpanded(next) {
    expanded = Boolean(next);
    syncExpandedDom();
  }

  function render(advState) {
    lastState = advState;
    const activeScoped = scopeFilterList(advState.activeFindings, scope, currentScopeNode);
    const pres = formatAdvisorBannerSummary(activeScoped, {
      loading: advState.loading,
      hasTelemetry: advState.hasTelemetry,
    });

    root.className = `card advisor-summary-banner sev-${pres.severity}`;
    root.dataset.advisorSeverity = pres.severity;
    root.dataset.advisorCount = String(pres.summary.total);
    toggleBtn.title = pres.title;
    toggleBtn.setAttribute("aria-label", pres.title);
    iconEl.textContent = pres.icon;
    headlineEl.textContent = pres.headlineText;
    if (pres.breakdownText) {
      breakdownEl.textContent = `· ${pres.breakdownText}`;
      breakdownEl.hidden = false;
    } else {
      breakdownEl.textContent = "";
      breakdownEl.hidden = true;
    }
    if (expanded) {
      renderDetails(activeScoped);
    }
  }

  const unsub = subscribeAdvisor(render);

  return {
    element: root,
    destroy() {
      unsub();
    },
  };
}

export function openAdvisorModal({ filterNode = null } = {}) {
  let cardHandle = null;
  openModal({
    title: filterNode
      ? `Proactive Health Advisor — ${filterNode}`
      : "Proactive Cluster Health & Misconfiguration Advisor",
    subtitle:
      "Live checks for Memory Overcommit, Unprotected Guests, Aged CoW Snapshots, QEMU Agent Mismatch, Storage Capacity & APT Repos",
    width: 820,
    onClose: () => {
      if (cardHandle) {
        cardHandle.destroy();
        cardHandle = null;
      }
    },
    renderBody: (bodyEl, modal) => {
      cardHandle = createAdvisorInsightsCard({
        scope: filterNode ? "node" : "cluster",
        nodeName: filterNode,
        compact: false,
        closeModal: () => modal.close(),
      });
      bodyEl.appendChild(cardHandle.element);
    },
    actions: [
      {
        label: "Open Datacenter Advisor Tab",
        variant: "secondary",
        onClick: (modal) => {
          modal.close();
          selectResource("datacenter", "advisor");
        },
      },
      { label: "Close", variant: "primary" },
    ],
  });
}

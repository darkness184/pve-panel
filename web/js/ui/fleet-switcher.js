/**
 * Wave 3 (W3-2): Multi-Cluster Fleet Switcher Pill, Manage Clusters Modal &
 * Unified Fleet Galaxy Overview (Multi-Archipelago 3D Basalt Matrix + Global KPIs +
 * Cross-Cluster Advisor + Top-N Global Consumers).
 *
 * Pure ES module with guarded DOM access so Node unit tests import pure helpers directly.
 * 100% XSS-safe DOM builders (pure el()/clear()/textContent).
 */

import { apiDelete, apiGet, apiPost, isAbortError } from "../lib/api.js";
import {
  evaluateClusterAdvisor,
  filterVisibleFindings,
  loadAdvisorDismissals,
  summarizeFindings,
} from "../lib/advisor.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatPct,
  formatRate,
  skeletonBlock,
  statusBadge,
  statusDot,
} from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import {
  connectSse,
  deriveQuorumStatus,
  getClusterSummary,
  getFleetClusters,
  getFleetState,
  getState,
  parseFlexBool,
  resetStoreForClusterSwitch,
  selectResource,
  setAuth,
  setFleetClustersPayload,
  setFleetSwitching,
  setMeta,
} from "../lib/store.js";
import { confirmModal, openModal, showToast } from "./modal.js";
import { createPrism3dView } from "./prism-3d.js";
import { createPveumWizard } from "./pveum-wizard.js";

export const CLUSTER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;

let fleetDropdownOpen = false;
let activeSwitchSeq = 0;
let switchAbortCtrl = null;

function scrubUrlForError(raw) {
  return String(raw || "")
    .replace(/:\/\/[^\s/?#"'<>]+@/g, "://[REDACTED]@")
    .replace(/PVEAPIToken=[^\s,;'"`&]+/gi, "PVEAPIToken=[REDACTED]")
    .replace(/([A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=)[^\s,;'"`&)>}\]]{6,}/g, "$1[REDACTED]");
}

function enc(s) {
  return encodeURIComponent(String(s ?? ""));
}

function progressVariant(ratio) {
  if (ratio >= 0.85) return "err";
  if (ratio >= 0.7) return "warn";
  return "ok";
}

// =============================================================================
// 1. Pure Exported Validation & Fleet Galaxy Aggregation Helpers
// =============================================================================

/**
 * Validates runtime cluster profile inputs client-side before POST /api/clusters.
 * Never returns or embeds secret token values in error messages.
 */
export function validateClusterProfileInput({
  id = "",
  name = "",
  pveUrls = "",
  token = "",
  insecure = true,
} = {}) {
  const errors = [];
  const cleanId = String(id || "").trim();
  const cleanName = String(name || "").trim();
  const cleanToken = String(token || "").trim();

  if (!cleanId) {
    errors.push("Cluster ID is required.");
  } else if (!CLUSTER_ID_RE.test(cleanId)) {
    errors.push("Cluster ID must start with a letter/digit and use only A-Z, 0-9, '-' or '_' (max 64 chars).");
  }

  if (cleanName.length > 128) {
    errors.push("Display name must be at most 128 characters.");
  }

  const rawUrlList = Array.isArray(pveUrls)
    ? pveUrls.map((u) => String(u || "").trim()).filter(Boolean)
    : String(pveUrls || "")
        .split(/[\s,]+/)
        .map((u) => u.trim())
        .filter(Boolean);

  const parsedUrls = [];
  if (rawUrlList.length === 0) {
    errors.push("At least one Proxmox VE URL (e.g. https://pve-01.example.internal) is required.");
  } else if (rawUrlList.length > 16) {
    errors.push("At most 16 upstream Proxmox VE URLs may be specified.");
  } else {
    for (const raw of rawUrlList) {
      const safeRaw = scrubUrlForError(raw);
      try {
        const u = new URL(raw);
        if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) {
          errors.push(`Invalid URL scheme or host: '${safeRaw}' (expected http:// or https://).`);
        } else if (u.username || u.password) {
          errors.push(
            "Embedded credentials in URLs are not permitted; use the API Token field instead."
          );
        } else {
          parsedUrls.push(raw);
        }
      } catch {
        errors.push(`Malformed URL: '${safeRaw}'.`);
      }
    }
  }

  if (cleanToken) {
    const stripped = cleanToken.startsWith("PVEAPIToken=")
      ? cleanToken.slice("PVEAPIToken=".length)
      : cleanToken;
    const eqIdx = stripped.indexOf("=");
    const lhs = eqIdx >= 0 ? stripped.slice(0, eqIdx).trim() : "";
    const rhs = eqIdx >= 0 ? stripped.slice(eqIdx + 1).trim() : "";
    const bangIdx = lhs.indexOf("!");
    const userPart = bangIdx >= 0 ? lhs.slice(0, bangIdx) : "";
    const tokPart = bangIdx >= 0 ? lhs.slice(bangIdx + 1) : "";
    const atIdx = userPart.indexOf("@");
    const validToken =
      eqIdx > 0 &&
      rhs.length > 0 &&
      bangIdx > 0 &&
      tokPart.length > 0 &&
      atIdx > 0 &&
      atIdx < userPart.length - 1;
    if (!validToken) {
      errors.push("Invalid API Token format; expected USER@REALM!TOKENID=SECRET.");
    }
  }

  const payload = {
    id: cleanId,
    name: cleanName || cleanId,
    pve_urls: parsedUrls,
    insecure: Boolean(insecure),
  };
  if (cleanToken) {
    payload.token = cleanToken;
  }

  return {
    valid: errors.length === 0,
    errors,
    payload,
  };
}

/**
 * Pure multi-cluster Fleet Galaxy aggregation engine.
 * Combines live per-cluster snapshots + Advisor telemetry into:
 * - Global KPI totals (clusters, quorum, nodes, VMs/CTs, CPU, RAM, deduplicated storage)
 * - Per-cluster normalized summary cards
 * - Cross-cluster Proactive Health Advisor findings (reusing lib/advisor.js)
 * - Top-10 Global Resource Consumers (CPU, RAM, Disk+Net I/O)
 * - Multi-archipelago payload array for prism-3d.js buildGalaxyBasaltScene()
 */
export function aggregateFleetGalaxyMetrics(
  clusterEntries = [],
  dismissals = {},
  nowMs = Date.now()
) {
  let totalClusters = 0;
  let onlineClusters = 0;
  let quorateClusters = 0;
  let totalNodes = 0;
  let onlineNodes = 0;
  let totalVms = 0;
  let runningVms = 0;
  let totalCts = 0;
  let runningCts = 0;
  let maxCpu = 0;
  let cpuWeighted = 0;
  let memUsed = 0;
  let memTotal = 0;
  let diskUsed = 0;
  let diskTotal = 0;

  const perCluster = [];
  const allGuestsGlobal = [];
  const allAdvisorFindings = [];
  const galaxySceneClusters = [];

  for (const entry of clusterEntries || []) {
    if (!entry || !entry.id) continue;
    totalClusters += 1;

    const cid = String(entry.id);
    const cname = String(entry.name || cid);
    const snap = entry.snapshot || null;
    const resources = Array.isArray(snap?.resources) ? snap.resources : [];
    const hasLiveResources = resources.length > 0;

    const nodes = [];
    const guests = [];
    const storages = [];

    for (const r of resources) {
      if (!r || typeof r !== "object") continue;
      if (r.type === "node") nodes.push(r);
      else if (r.type === "qemu" || r.type === "lxc") guests.push(r);
      else if (r.type === "storage") storages.push(r);
    }

    const h = entry.health || {};
    const cOnline = snap ? Boolean(snap.connected) : Boolean(h.online);
    const hasClusterStatus = Array.isArray(snap?.cluster_status) && snap.cluster_status.length > 0;
    const snapQuorum =
      snap && (hasLiveResources || hasClusterStatus)
        ? deriveQuorumStatus(snap.cluster_status, resources)
        : null;
    const cNodes = hasLiveResources
      ? nodes.length
      : snapQuorum
        ? snapQuorum.totalNodes
        : Number(h.total_nodes) || 0;
    const cOnlineNodes = hasLiveResources
      ? nodes.filter((n) => n.status === "online").length
      : snapQuorum
        ? snapQuorum.onlineNodes
        : Number(h.online_nodes) || 0;
    const cStandalone = snapQuorum
      ? snapQuorum.standalone
      : parseFlexBool(h.standalone) === true;
    const cQuorate = snapQuorum
      ? snapQuorum.quorate
      : h.quorate !== undefined
        ? parseFlexBool(h.quorate) === true
        : cStandalone && cOnline && cOnlineNodes === 1 && cNodes === 1;
    const cQuorumLabel = snapQuorum
      ? snapQuorum.label
      : cStandalone
        ? cQuorate
          ? "1/1 Quorate (Standalone)"
          : "0/1 Offline (Standalone)"
        : cQuorate
          ? `${cOnlineNodes}/${cNodes} Quorate`
          : `${cOnlineNodes}/${cNodes} Quorum Degraded`;

    if (cOnline) onlineClusters += 1;
    if (cOnline && cQuorate) quorateClusters += 1;
    totalNodes += cNodes;
    onlineNodes += cOnlineNodes;

    let cMaxCpu = 0;
    let cCpuWeighted = 0;
    let cMemUsed = 0;
    let cMemTotal = 0;
    if (hasLiveResources) {
      for (const n of nodes) {
        const mc = Number(n.maxcpu) || 0;
        const cpu = Number(n.cpu) || 0;
        cMaxCpu += mc;
        cCpuWeighted += cpu * mc;
        cMemUsed += Number(n.mem) || 0;
        cMemTotal += Number(n.maxmem) || 0;
      }
    } else {
      cMaxCpu = Number(h.maxcpu) || 0;
      cCpuWeighted = (Number(h.cpu_ratio) || 0) * cMaxCpu;
      cMemUsed = Number(h.mem_used) || 0;
      cMemTotal = Number(h.mem_total) || 0;
    }

    let cDiskUsed = 0;
    let cDiskTotal = 0;
    if (hasLiveResources) {
      const seenShared = new Set();
      for (const s of storages) {
        if (parseFlexBool(s.shared) === true) {
          if (seenShared.has(s.storage)) continue;
          seenShared.add(s.storage);
        }
        cDiskUsed += Number(s.disk) || 0;
        cDiskTotal += Number(s.maxdisk) || 0;
      }
    } else {
      cDiskUsed = Number(h.disk_used) || 0;
      cDiskTotal = Number(h.disk_total) || 0;
    }

    let cTotalVms = 0;
    let cRunVms = 0;
    let cTotalCts = 0;
    let cRunCts = 0;
    if (hasLiveResources) {
      for (const g of guests) {
        if (g.type === "qemu") {
          cTotalVms += 1;
          if (g.status === "running") cRunVms += 1;
        } else if (g.type === "lxc") {
          cTotalCts += 1;
          if (g.status === "running") cRunCts += 1;
        }
        const diskIo = (Number(g.diskread) || 0) + (Number(g.diskwrite) || 0);
        const netIo = (Number(g.netin) || 0) + (Number(g.netout) || 0);
        allGuestsGlobal.push({
          ...g,
          clusterId: cid,
          clusterName: cname,
          globalId: `${cid}:${g.id || `${g.type}/${g.vmid}`}`,
          rawId: g.id || `${g.type}/${g.vmid}`,
          totalIoBps: diskIo + netIo,
          diskIoBps: diskIo,
          netIoBps: netIo,
          memRatio: Number(g.maxmem) > 0 ? (Number(g.mem) || 0) / Number(g.maxmem) : 0,
        });
      }
    } else {
      cTotalVms = Number(h.total_vms) || 0;
      cRunVms = Number(h.running_vms) || 0;
      cTotalCts = Number(h.total_cts) || 0;
      cRunCts = Number(h.running_cts) || 0;
    }

    maxCpu += cMaxCpu;
    cpuWeighted += cCpuWeighted;
    memUsed += cMemUsed;
    memTotal += cMemTotal;
    diskUsed += cDiskUsed;
    diskTotal += cDiskTotal;
    totalVms += cTotalVms;
    runningVms += cRunVms;
    totalCts += cTotalCts;
    runningCts += cRunCts;

    let clusterAdvisorCount = 0;
    if (hasLiveResources) {
      const advData = entry.advisorData || null;
      const rawFindings = evaluateClusterAdvisor({
        nodes,
        guests,
        storages,
        advisorData: advData,
        nowUnixSecs: advData?.timestamp || Math.floor(nowMs / 1000),
      });
      clusterAdvisorCount = rawFindings.length;
      for (const f of rawFindings) {
        allAdvisorFindings.push({
          ...f,
          id: `${cid}::${f.id}`,
          rawFindingId: f.id,
          clusterId: cid,
          clusterName: cname,
        });
      }
    }

    perCluster.push({
      id: cid,
      name: cname,
      source: entry.source || "config",
      runtime: Boolean(entry.runtime),
      active: Boolean(entry.active),
      online: cOnline,
      quorate: cQuorate,
      standalone: cStandalone,
      quorumLabel: cQuorumLabel,
      pveVersion: h.pve_version || entry.capabilities?.version?.raw_version || null,
      totalNodes: cNodes,
      onlineNodes: cOnlineNodes,
      totalGuests: cTotalVms + cTotalCts,
      runningGuests: cRunVms + cRunCts,
      totalVms: cTotalVms,
      runningVms: cRunVms,
      totalCts: cTotalCts,
      runningCts: cRunCts,
      maxCpu: cMaxCpu,
      cpuRatio: cMaxCpu > 0 ? cCpuWeighted / cMaxCpu : 0,
      memUsed: cMemUsed,
      memTotal: cMemTotal,
      memRatio: cMemTotal > 0 ? cMemUsed / cMemTotal : 0,
      diskUsed: cDiskUsed,
      diskTotal: cDiskTotal,
      diskRatio: cDiskTotal > 0 ? cDiskUsed / cDiskTotal : 0,
      advisorCount: clusterAdvisorCount,
      lastError: snap?.last_error || h.last_error || null,
      failover: snap?.failover || h.failover || null,
    });

    if (nodes.length > 0) {
      galaxySceneClusters.push({
        id: cid,
        name: cname,
        online: cOnline,
        quorate: cQuorate,
        nodes,
        guests,
        storages,
        tasks: Array.isArray(snap?.tasks) ? snap.tasks : [],
      });
    }
  }

  const severityRank = { critical: 0, warning: 1, info: 2 };
  allAdvisorFindings.sort((a, b) => {
    const sa = severityRank[a.severity] ?? 9;
    const sb = severityRank[b.severity] ?? 9;
    if (sa !== sb) return sa - sb;
    return String(a.id).localeCompare(String(b.id));
  });

  const { active: activeFindings, suppressed: suppressedFindings } = filterVisibleFindings(
    allAdvisorFindings,
    dismissals,
    nowMs
  );
  const advisorSummary = summarizeFindings(activeFindings);

  const runningGuestsList = allGuestsGlobal.filter(
    (g) => g.status === "running" && parseFlexBool(g.template) !== true
  );
  const topCpu = runningGuestsList
    .slice()
    .sort((a, b) => (Number(b.cpu) || 0) - (Number(a.cpu) || 0))
    .slice(0, 10);
  const topMem = runningGuestsList
    .slice()
    .sort((a, b) => (Number(b.mem) || 0) - (Number(a.mem) || 0))
    .slice(0, 10);
  const topIo = runningGuestsList
    .slice()
    .sort((a, b) => (Number(b.totalIoBps) || 0) - (Number(a.totalIoBps) || 0))
    .slice(0, 10);

  return {
    totals: {
      totalClusters,
      onlineClusters,
      quorateClusters,
      totalNodes,
      onlineNodes,
      totalGuests: totalVms + totalCts,
      runningGuests: runningVms + runningCts,
      totalVms,
      runningVms,
      totalCts,
      runningCts,
      maxCpu,
      cpuRatio: maxCpu > 0 ? cpuWeighted / maxCpu : 0,
      memUsed,
      memTotal,
      memRatio: memTotal > 0 ? memUsed / memTotal : 0,
      diskUsed,
      diskTotal,
      diskRatio: diskTotal > 0 ? diskUsed / diskTotal : 0,
    },
    perCluster,
    advisor: {
      allFindings: allAdvisorFindings,
      activeFindings,
      suppressedFindings,
      summary: advisorSummary,
    },
    topConsumers: {
      cpu: topCpu,
      mem: topMem,
      io: topIo,
    },
    galaxySceneClusters,
  };
}

// =============================================================================
// 2. Fleet API Actions (Bootstrap, Refresh & Race-Free Cluster Switch)
// =============================================================================

export async function refreshFleetClusters() {
  if (!getState().auth.authenticated) {
    return null;
  }
  const payload = await apiGet("/api/clusters");
  setFleetClustersPayload(payload, { syncHeader: true });
  return payload;
}

/**
 * Called right after login: populates Top Bar cluster list WITHOUT touching the
 * already-open initial SSE stream (keeps SSE connect count strictly 1 on startup).
 */
export async function bootstrapFleetOnAuth() {
  try {
    return await refreshFleetClusters();
  } catch (err) {
    if (!isAbortError(err)) {
      console.warn("Failed to load /api/clusters:", err?.message || err);
    }
    return null;
  }
}

/**
 * Switches active cluster for the current browser session:
 * 1. Persists active cluster via POST /api/clusters/:id/activate (with X-Panel-CSRF)
 * 2. Clears SWR cache, bumps SSE epoch, resets snapshot & stale per-cluster selections
 * 3. Refreshes /api/meta and /api/auth/status for the new cluster's capabilities/ticket
 * 4. Reconnects SSE to the newly active cluster and refreshes fleet metadata
 */
export async function switchActiveCluster(
  clusterId,
  { targetResourceId = null, targetTab = null, silent = false } = {}
) {
  const cleanId = String(clusterId || "").trim();
  if (!cleanId) return false;

  const curState = getState();
  const wasGalaxy = curState.selectedId === "datacenter" && curState.activeTab === "galaxy";
  const resolvedTargetRes = targetResourceId || (wasGalaxy ? "datacenter" : null);
  const resolvedTargetTab = targetTab || (wasGalaxy ? "summary" : "summary");

  const fleetState = getFleetState();
  if (fleetState.activeClusterId === cleanId) {
    if (resolvedTargetRes) {
      selectResource(resolvedTargetRes, resolvedTargetTab);
    }
    return true;
  }

  const mySeq = ++activeSwitchSeq;
  if (switchAbortCtrl) {
    switchAbortCtrl.abort();
  }
  const ctrl = new AbortController();
  switchAbortCtrl = ctrl;

  setFleetSwitching(true);
  try {
    const res = await apiPost(`/api/clusters/${enc(cleanId)}/activate`, {});
    if (mySeq !== activeSwitchSeq) return false;
    const resolvedId = res?.active_cluster_id || cleanId;

    resetStoreForClusterSwitch(resolvedId);

    const [meta, authStatus] = await Promise.all([
      apiGet("/api/meta", { clusterId: resolvedId, signal: ctrl.signal }),
      apiGet("/api/auth/status", { clusterId: resolvedId, signal: ctrl.signal }),
    ]);
    if (mySeq !== activeSwitchSeq || ctrl.signal.aborted) return false;
    setMeta(meta);
    setAuth(authStatus);

    connectSse();
    await refreshFleetClusters().catch(() => {});
    if (mySeq !== activeSwitchSeq || ctrl.signal.aborted) return false;

    if (resolvedTargetRes) {
      selectResource(resolvedTargetRes, resolvedTargetTab);
    }

    if (!silent) {
      const label = res?.cluster?.name || resolvedId;
      showToast(`Switched active cluster to ${label} (${resolvedId})`, "ok");
    }
    return true;
  } catch (err) {
    if (isAbortError(err) || mySeq !== activeSwitchSeq) return false;
    showToast(`Failed to switch cluster '${cleanId}': ${err.message}`, "err");
    return false;
  } finally {
    if (mySeq === activeSwitchSeq) {
      if (switchAbortCtrl === ctrl) {
        switchAbortCtrl = null;
      }
      setFleetSwitching(false);
    }
  }
}

export function openFleetGalaxyView() {
  selectResource("datacenter", "galaxy");
}

export function getFleetUiDiagnostics() {
  const f = getFleetState();
  return {
    activeClusterId: f.activeClusterId,
    defaultClusterId: f.defaultClusterId,
    clusterCount: (f.clusters || []).length,
    switching: Boolean(f.switching),
    dropdownOpen: fleetDropdownOpen,
  };
}

// =============================================================================
// 3. Top Bar Cluster Switcher Pill & Dropdown
// =============================================================================

export function initFleetSwitcher({
  wrapEl,
  pillBtn,
  dotEl,
  nameEl,
  metaEl,
  dropdownEl,
} = {}) {
  if (!wrapEl || !pillBtn || !dropdownEl) {
    return {
      render() {},
      close() {},
      destroy() {},
    };
  }

  let lastPillSig = "";
  let lastMenuSig = "";

  function setOpen(open) {
    fleetDropdownOpen = Boolean(open);
    dropdownEl.hidden = !fleetDropdownOpen;
    pillBtn.setAttribute("aria-expanded", String(fleetDropdownOpen));
    if (fleetDropdownOpen) {
      renderDropdown(getState(), true);
    }
  }

  function renderPill(state) {
    const fleet = state.fleet || {};
    const clusters = fleet.clusters || [];
    const activeId = fleet.activeClusterId || state.meta?.active_cluster_id || "default";
    const activeCluster = clusters.find((c) => c.id === activeId) || clusters[0] || null;
    const isGalaxy = state.selectedId === "datacenter" && state.activeTab === "galaxy";
    const hasLiveSnap = Boolean(state.snapshot?.resourcesMap && state.snapshot.resourcesMap.size > 0);
    const summary = getClusterSummary();

    const online = hasLiveSnap
      ? state.snapshot?.connected !== false
      : activeCluster
        ? Boolean(activeCluster.health?.online)
        : true;
    const onlineNodes = hasLiveSnap
      ? summary.onlineNodes
      : Number(activeCluster?.health?.online_nodes) || 0;
    const totalNodes = hasLiveSnap
      ? summary.totalNodes
      : Number(activeCluster?.health?.total_nodes) || 0;
    const quorate = hasLiveSnap
      ? Boolean(summary.quorate)
      : activeCluster?.health?.quorate !== undefined
        ? parseFlexBool(activeCluster.health.quorate) === true
        : false;
    const standalone = hasLiveSnap
      ? Boolean(summary.standalone)
      : parseFlexBool(activeCluster?.health?.standalone) === true;

    const dotVariant = !online ? "err" : quorate ? "ok" : standalone ? "err" : "warn";
    const nameText = isGalaxy
      ? t("galaxy.allClusters") || "All Clusters"
      : activeCluster
        ? activeCluster.name
        : summary.name || activeId;
    const totalCount = clusters.length;
    const failover = state.snapshot?.failover || state.meta?.failover || activeCluster?.health?.failover || null;
    const failoverCount = Number(failover?.failover_count) || 0;
    const sseState = state.sseState || "idle";

    const nodeMeta =
      totalNodes > 0
        ? `${onlineNodes}/${totalNodes}${failoverCount > 0 ? ` · ↻${failoverCount}` : ""}`
        : "";
    const quorumText = standalone
      ? quorate
        ? "1/1 Quorate (Standalone)"
        : "0/1 Offline (Standalone)"
      : quorate
        ? "Quorate"
        : "Degraded";
    const metaText =
      totalCount > 1
        ? `${totalCount}C${nodeMeta ? ` · ${nodeMeta}` : ""}`
        : standalone && totalNodes === 1
          ? `${quorumText}${failoverCount > 0 ? ` · ↻${failoverCount}` : ""}`
          : nodeMeta
            ? `${nodeMeta} ${quorate ? "Quorate" : "Degraded"}`
            : "";

    const failoverTip = failover
      ? ` · Upstream node ${failover.active_index + 1}/${failover.total_nodes} (${failover.active_url}, failovers: ${failoverCount})`
      : "";
    const pillTitle = isGalaxy
      ? `Fleet Galaxy — All Clusters (${totalCount} clusters) · SSE ${sseState} — click to switch to a specific cluster`
      : `Active cluster: ${nameText} (${activeId}) · ${onlineNodes}/${totalNodes} nodes (${quorumText})${failoverTip} · SSE ${sseState} — click to switch or open Fleet Galaxy`;

    const sig = `${dotVariant}|${nameText}|${metaText}|${pillTitle}|${isGalaxy ? 1 : 0}|${fleet.switching ? 1 : 0}`;
    if (sig === lastPillSig) return;
    lastPillSig = sig;

    if (dotEl) {
      dotEl.className = `status-dot ${dotVariant}`;
    }
    if (nameEl) {
      nameEl.textContent = fleet.switching ? "Switching..." : nameText;
    }
    if (metaEl) {
      metaEl.textContent = metaText;
    }
    pillBtn.dataset.activeCluster = activeId;
    pillBtn.dataset.fleetMode = isGalaxy ? "galaxy" : "cluster";
    pillBtn.classList.toggle("is-galaxy", isGalaxy);
    pillBtn.disabled = Boolean(fleet.switching);
    pillBtn.title = pillTitle;
  }

  function renderDropdown(state, force = false) {
    const fleet = state.fleet || {};
    const clusters = fleet.clusters || [];
    const activeId = fleet.activeClusterId || state.meta?.active_cluster_id || "";
    const isGalaxy = state.selectedId === "datacenter" && state.activeTab === "galaxy";

    const sig = `${activeId}|${isGalaxy ? 1 : 0}|${clusters
      .map(
        (c) =>
          `${c.id}:${c.name}:${c.runtime ? 1 : 0}:${c.health?.online ? 1 : 0}:${c.health?.quorate ? 1 : 0}:${c.health?.standalone ? 1 : 0}:${c.health?.online_nodes}/${c.health?.total_nodes}:${c.health?.running_guests}/${c.health?.total_guests}`
      )
      .join("|")}`;
    if (sig === lastMenuSig && !force) return;
    lastMenuSig = sig;

    clear(dropdownEl);

    const totalNodes = clusters.reduce((acc, c) => acc + (Number(c.health?.total_nodes) || 0), 0);
    const totalGuests = clusters.reduce((acc, c) => acc + (Number(c.health?.total_guests) || 0), 0);

    dropdownEl.appendChild(
      el(
        "div",
        { className: "fleet-dropdown-header" },
        el("span", { className: "fleet-dropdown-title", text: `Proxmox Fleet (${clusters.length})` }),
        el("button", {
          type: "button",
          className: "icon-btn fleet-refresh-btn",
          title: "Refresh cluster health list",
          "aria-label": "Refresh cluster health list",
          text: "↻",
          onClick: async (ev) => {
            ev.stopPropagation();
            await refreshFleetClusters().catch(() => {});
          },
        })
      )
    );

    // All Clusters (Fleet Galaxy) entry — strictly mutually exclusive with individual cluster items
    dropdownEl.appendChild(
      el(
        "button",
        {
          type: "button",
          role: "menuitem",
          className: `dropdown-item fleet-galaxy-item cluster-item${isGalaxy ? " active is-active" : ""}`,
          "aria-current": isGalaxy ? "true" : "false",
          dataset: { fleetGalaxy: "1", clusterId: "__all__" },
          onClick: () => {
            setOpen(false);
            openFleetGalaxyView();
          },
        },
        el(
          "div",
          { className: "fleet-item-main" },
          el("strong", { text: "🌐 All Clusters (Fleet Galaxy)" }),
          el("span", {
            className: "muted mono fleet-item-sub",
            text: `${clusters.length} clusters · ${totalNodes} nodes · ${totalGuests} guests`,
          })
        ),
        badge("Galaxy", isGalaxy ? "ok" : "info")
      )
    );

    dropdownEl.appendChild(el("div", { className: "fleet-dropdown-divider" }));

    if (clusters.length === 0) {
      dropdownEl.appendChild(
        el("div", { className: "dropdown-info muted", text: "Loading cluster profiles..." })
      );
    } else {
      for (const c of clusters) {
        // Strict mutual exclusion: when All Clusters (Fleet Galaxy) is active, NO individual cluster is active
        const isClusterSelected = !isGalaxy && c.id === activeId;
        const h = c.health || {};
        const hQuorate = parseFlexBool(h.quorate) === true;
        const hStandalone = parseFlexBool(h.standalone) === true;
        const dotCls = !h.online ? "err" : hQuorate ? "ok" : hStandalone ? "err" : "warn";
        const nodesPart = hStandalone && hQuorate
          ? "1/1 Quorate (Standalone)"
          : `${h.online_nodes}/${h.total_nodes} nodes`;
        const statsText = h.online
          ? `${nodesPart} · ${h.running_guests}/${h.total_guests} guests${h.pve_version ? ` · PVE ${h.pve_version}` : ""}`
          : h.last_error
            ? `Offline · ${h.last_error}`
            : "Offline / pending auth";

        dropdownEl.appendChild(
          el(
            "button",
            {
              type: "button",
              role: "menuitem",
              className: `dropdown-item fleet-cluster-item cluster-item${isClusterSelected ? " active is-active" : ""}`,
              "aria-current": isClusterSelected ? "true" : "false",
              dataset: { fleetSwitch: c.id, clusterId: c.id },
              onClick: async () => {
                setOpen(false);
                const currentlyGalaxy =
                  getState().selectedId === "datacenter" && getState().activeTab === "galaxy";
                await switchActiveCluster(c.id, {
                  targetResourceId: currentlyGalaxy ? "datacenter" : null,
                  targetTab: currentlyGalaxy ? "summary" : null,
                });
              },
            },
            statusDot(dotCls),
            el(
              "div",
              { className: "fleet-item-main" },
              el(
                "div",
                { className: "fleet-item-title-row" },
                el("strong", { text: c.name }),
                el("span", { className: "mono muted fleet-item-id", text: c.id })
              ),
              el("div", { className: "muted mono fleet-item-sub", text: statsText })
            ),
            el(
              "div",
              { className: "fleet-item-badges" },
              c.runtime ? badge("Runtime", "info") : null,
              isClusterSelected ? badge("Active", "ok") : null
            )
          )
        );
      }
    }

    dropdownEl.appendChild(el("div", { className: "fleet-dropdown-divider" }));

    dropdownEl.appendChild(
      el("button", {
        type: "button",
        role: "menuitem",
        className: "dropdown-item fleet-manage-item",
        dataset: { fleetManage: "1" },
        text: "⚙ Manage Clusters...",
        onClick: () => {
          setOpen(false);
          openManageClustersModal();
        },
      })
    );
  }

  function onPillClick(ev) {
    ev.stopPropagation();
    const nextOpen = dropdownEl.hidden;
    setOpen(nextOpen);
    if (nextOpen) {
      refreshFleetClusters().catch(() => {});
    }
  }

  function onDocClick(ev) {
    if (
      !dropdownEl.hidden &&
      (typeof ev.target?.closest !== "function" || !ev.target.closest("#fleet-switcher-wrap"))
    ) {
      setOpen(false);
    }
  }

  function onDocKeydown(ev) {
    if (ev.key === "Escape" && !dropdownEl.hidden) {
      setOpen(false);
      pillBtn.focus();
    }
  }

  pillBtn.addEventListener("click", onPillClick);
  document.addEventListener("click", onDocClick);
  document.addEventListener("keydown", onDocKeydown);

  return {
    render(state) {
      renderPill(state);
      renderDropdown(state, false);
    },
    close() {
      setOpen(false);
    },
    destroy() {
      setOpen(false);
      pillBtn.removeEventListener("click", onPillClick);
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("keydown", onDocKeydown);
      lastPillSig = "";
      lastMenuSig = "";
    },
  };
}

// =============================================================================
// 4. Manage Clusters Modal (List, Activate, Add Runtime Profile, Delete Runtime)
// =============================================================================

export function openManageClustersModal() {
  let pveumWizard = null;
  openModal({
    title: "Manage Proxmox VE Clusters",
    subtitle: "Switch active cluster, inspect live health, or register/remove runtime cluster profiles (secrets are never displayed)",
    width: 780,
    onClose: () => {
      if (pveumWizard) {
        pveumWizard.destroy();
        pveumWizard = null;
      }
    },
    renderBody: (bodyEl, modalRef) => {
      const listHost = el("div", { className: "fleet-manage-list" });
      const errBanner = el("div", {
        className: "notice error",
        role: "alert",
        dataset: { fleetFormError: "1" },
        hidden: true,
      });

      const idInput = el("input", {
        type: "text",
        name: "cluster_id",
        placeholder: "e.g. dr-tokyo-01",
        autocomplete: "off",
        dataset: { fleetField: "id" },
      });
      const nameInput = el("input", {
        type: "text",
        name: "cluster_name",
        placeholder: "e.g. Tokyo DR Cluster",
        autocomplete: "off",
        dataset: { fleetField: "name" },
      });
      const urlsInput = el("input", {
        type: "text",
        name: "cluster_urls",
        placeholder: "https://pve-01.example.internal, https://pve-02.example.internal",
        autocomplete: "off",
        dataset: { fleetField: "pve_urls" },
      });
      const tokenInput = el("input", {
        type: "password",
        name: "cluster_token",
        placeholder: "Optional: root@pam!panel=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        autocomplete: "new-password",
        dataset: { fleetField: "token" },
      });
      const insecureCheck = el("input", {
        type: "checkbox",
        checked: true,
        dataset: { fleetField: "insecure" },
      });
      const submitBtn = el("button", {
        type: "submit",
        className: "btn btn-primary btn-sm",
        dataset: { fleetAddSubmit: "1" },
        text: "+ Add Runtime Cluster",
      });

      function showFormErrors(messages) {
        if (!messages || messages.length === 0) {
          errBanner.hidden = true;
          errBanner.textContent = "";
          return;
        }
        errBanner.textContent = Array.isArray(messages) ? messages.join(" ") : String(messages);
        errBanner.hidden = false;
      }

      async function renderClusterRows() {
        const clusters = getFleetClusters();
        const activeId = getFleetState().activeClusterId;
        const curState = getState();
        const isGalaxy = curState.selectedId === "datacenter" && curState.activeTab === "galaxy";
        clear(listHost);

        if (clusters.length === 0) {
          listHost.appendChild(el("div", { className: "muted", text: "No clusters registered." }));
          return;
        }

        // All Clusters (Fleet Galaxy) mutual-exclusion row inside Manage Clusters modal
        listHost.appendChild(
          el(
            "div",
            {
              className: `fleet-manage-row fleet-manage-galaxy-row${isGalaxy ? " active is-active" : ""}`,
              dataset: { fleetGalaxyRow: "1" },
            },
            el(
              "div",
              { className: "fleet-manage-info" },
              el(
                "div",
                { className: "fleet-manage-title" },
                el("strong", { text: "🌐 All Clusters (Fleet Galaxy)" }),
                badge(`${clusters.length} Clusters`, "info"),
                isGalaxy ? badge("Active", "ok") : null
              ),
              el("div", {
                className: "mono muted fleet-manage-stats",
                text: "Unified 3D multi-cluster spiral galaxy view across all registered Proxmox VE clusters",
              })
            ),
            el(
              "div",
              { className: "actions-row" },
              el("button", {
                type: "button",
                className: `btn btn-sm ${isGalaxy ? "btn-secondary" : "btn-primary"}`,
                disabled: isGalaxy,
                dataset: { fleetModalActivateGalaxy: "1" },
                text: isGalaxy ? "Active" : "Open Galaxy",
                onClick: () => {
                  modalRef.close();
                  openFleetGalaxyView();
                },
              })
            )
          )
        );

        for (const c of clusters) {
          const h = c.health || {};
          // Strict mutual exclusion: individual row is highlighted ONLY when NOT in All Clusters mode
          const isAct = !isGalaxy && c.id === activeId;
          const hQuorate = parseFlexBool(h.quorate) === true;
          const hStandalone = parseFlexBool(h.standalone) === true;
          const dotCls = !h.online ? "err" : hQuorate ? "ok" : hStandalone ? "err" : "warn";

          const activateBtn = el("button", {
            type: "button",
            className: `btn btn-sm ${isAct ? "btn-secondary" : "btn-primary"}`,
            disabled: isAct,
            dataset: { fleetModalActivate: c.id },
            text: isAct ? "Active" : "Activate",
            onClick: async () => {
              const ok = await switchActiveCluster(c.id, {
                targetResourceId: isGalaxy ? "datacenter" : null,
                targetTab: isGalaxy ? "summary" : null,
              });
              if (ok) {
                modalRef.close();
              }
            },
          });

          const deleteBtn = c.runtime
            ? el("button", {
                type: "button",
                className: "btn btn-sm btn-danger",
                dataset: { fleetModalDelete: c.id },
                text: "Remove",
                onClick: async () => {
                  const yes = await confirmModal({
                    title: `Remove Runtime Cluster '${c.name}'`,
                    message: `Stop background polling and remove runtime profile '${c.id}'?`,
                    confirmLabel: "Remove Cluster",
                    danger: true,
                  });
                  if (!yes) return;
                  try {
                    const res = await apiDelete(`/api/clusters/${enc(c.id)}`);
                    showToast(`Removed runtime cluster '${c.id}'`, "ok");
                    if (res?.active_cluster_id && res.active_cluster_id !== getFleetState().activeClusterId) {
                      resetStoreForClusterSwitch(res.active_cluster_id);
                      connectSse();
                    }
                    await refreshFleetClusters();
                    renderClusterRows();
                  } catch (err) {
                    showToast(`Failed to remove cluster '${c.id}': ${err.message}`, "err");
                  }
                },
              })
            : el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                disabled: true,
                dataset: { fleetModalProtected: c.id },
                title: "Configured / seed clusters cannot be deleted at runtime",
                text: "Protected",
              });

          listHost.appendChild(
            el(
              "div",
              { className: `fleet-manage-row${isAct ? " active is-active" : ""}`, dataset: { fleetRow: c.id } },
              el(
                "div",
                { className: "fleet-manage-info" },
                el(
                  "div",
                  { className: "fleet-manage-title" },
                  statusDot(dotCls),
                  el("strong", { text: c.name }),
                  el("span", { className: "mono muted", text: `(${c.id})` }),
                  badge(c.source || (c.runtime ? "runtime" : "config"), c.runtime ? "info" : ""),
                  c.has_token ? badge("API Token", "ok") : badge("Session Auth"),
                  isAct ? badge("Active", "ok") : null
                ),
                el("div", {
                  className: "mono muted fleet-manage-urls",
                  text: (c.urls || []).join(", "),
                }),
                el("div", {
                  className: "mono muted fleet-manage-stats",
                  text: h.online
                    ? `${h.online_nodes}/${h.total_nodes} nodes · ${h.running_guests}/${h.total_guests} guests · CPU ${formatPct(h.cpu_ratio)} · RAM ${formatPct(h.mem_ratio)}${h.pve_version ? ` · PVE ${h.pve_version}` : ""}`
                    : h.last_error || "Offline / awaiting credentials",
                })
              ),
              el("div", { className: "actions-row" }, activateBtn, deleteBtn)
            )
          );
        }
      }

      const addForm = el(
        "form",
        {
          className: "fleet-add-form card",
          dataset: { fleetAddForm: "1" },
          onSubmit: async (ev) => {
            ev.preventDefault();
            showFormErrors([]);
            const check = validateClusterProfileInput({
              id: idInput.value,
              name: nameInput.value,
              pveUrls: urlsInput.value,
              token: tokenInput.value,
              insecure: insecureCheck.checked,
            });
            if (!check.valid) {
              showFormErrors(check.errors);
              return;
            }
            submitBtn.disabled = true;
            try {
              await apiPost("/api/clusters", check.payload);
              // Immediately scrub secret input from DOM
              tokenInput.value = "";
              idInput.value = "";
              nameInput.value = "";
              urlsInput.value = "";
              showToast(`Added runtime cluster '${check.payload.id}'`, "ok");
              await refreshFleetClusters();
              renderClusterRows();
            } catch (err) {
              showFormErrors(err.message || "Failed to add runtime cluster");
              showToast(`Add cluster failed: ${err.message}`, "err");
            } finally {
              tokenInput.value = "";
              submitBtn.disabled = false;
            }
          },
        },
        el("h4", { className: "card-title", text: "Add Runtime Cluster Profile" }),
        errBanner,
        el(
          "div",
          { className: "fleet-form-grid" },
          el("div", { className: "field" }, el("label", { text: "Cluster ID *" }), idInput),
          el("div", { className: "field" }, el("label", { text: "Display Name *" }), nameInput),
          el(
            "div",
            { className: "field fleet-form-span2" },
            el("label", { text: "Proxmox VE URLs (comma-separated) *" }),
            urlsInput
          ),
          el(
            "div",
            { className: "field fleet-form-span2" },
            el("label", { text: "API Token (optional, write-only — never stored in browser)" }),
            tokenInput
          ),
          el(
            "div",
            { className: "fleet-form-span2" },
            (() => {
              pveumWizard = createPveumWizard({
                mountId: "fleet-add",
                collapsed: true,
              });
              return pveumWizard.element;
            })()
          )
        ),
        el(
          "div",
          { className: "actions-row", style: { justifyContent: "space-between", marginTop: "8px" } },
          el(
            "label",
            { className: "checkbox-inline" },
            insecureCheck,
            el("span", { text: "Accept self-signed TLS certificates (--insecure)" })
          ),
          submitBtn
        )
      );

      bodyEl.append(listHost, addForm);
      renderClusterRows();
      refreshFleetClusters()
        .then(() => renderClusterRows())
        .catch(() => {});
    },
    actions: [
      {
        label: "🌐 Open Fleet Galaxy",
        variant: "secondary",
        onClick: (modal) => {
          modal.close();
          openFleetGalaxyView();
        },
      },
      { label: "Close", variant: "primary" },
    ],
  });
}

// =============================================================================
// 5. Unified Fleet Galaxy View (Multi-Archipelago 3D + KPIs + Advisor + Top-N)
// =============================================================================

export function mountFleetGalaxyView(container) {
  let destroyed = false;
  let abortCtrl = null;
  let activeHogMetric = "cpu";
  let viewMode = "3d"; // "3d" | "details"
  let lastGalaxyData = null;
  let prismView = null;

  clear(container);

  const root = el("div", {
    className: "fleet-galaxy-root is-mode-3d",
    dataset: { fleetGalaxyView: "1", galaxyViewMode: "3d" },
  });

  const refreshBtns = [];
  function makeRefreshBtn(compactLabel = false) {
    const btn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { galaxyRefresh: "1" },
      title: "Refresh Fleet telemetry",
      text: compactLabel ? "↻" : "↻ Refresh Fleet",
      onClick: () => loadGalaxyData(),
    });
    refreshBtns.push(btn);
    return btn;
  }

  function makeManageBtn(compactLabel = false) {
    return el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      dataset: { galaxyManage: "1" },
      title: "Manage Proxmox VE Clusters",
      text: compactLabel ? "⚙ Clusters" : "⚙ Manage Clusters",
      onClick: () => openManageClustersModal(),
    });
  }

  const modeSwitchButtons = [];
  function makeModeSwitch() {
    const btn3d = el("button", {
      type: "button",
      role: "radio",
      className: "btn btn-sm btn-primary galaxy-mode-btn is-active",
      "aria-checked": "true",
      dataset: { galaxyViewModeBtn: "3d" },
      text: t("galaxy.mode3d") || "✦ Galaxy 3D",
      onClick: () => setViewMode("3d"),
    });
    const btnDetails = el("button", {
      type: "button",
      role: "radio",
      className: "btn btn-sm btn-secondary galaxy-mode-btn",
      "aria-checked": "false",
      dataset: { galaxyViewModeBtn: "details" },
      text: t("galaxy.modeDetails") || "▤ Fleet Details & Table",
      onClick: () => setViewMode("details"),
    });
    modeSwitchButtons.push({ mode: "3d", btn: btn3d }, { mode: "details", btn: btnDetails });
    return el(
      "div",
      {
        className: "galaxy-mode-switch",
        role: "radiogroup",
        "aria-label": "Fleet Galaxy View Mode",
        dataset: { galaxyModeSwitch: "1" },
      },
      btn3d,
      btnDetails
    );
  }

  // Translucent overlaid top HUD bar inside the primary 3D viewport
  const hudKpisHost = el("div", {
    className: "galaxy-hud-kpis",
    dataset: { galaxyHudKpis: "1" },
  });
  const hudBar = el(
    "div",
    { className: "galaxy-hud-bar", dataset: { galaxyHud: "1" } },
    hudKpisHost,
    el(
      "div",
      { className: "galaxy-hud-controls" },
      makeModeSwitch(),
      makeRefreshBtn(true),
      makeManageBtn(true)
    )
  );

  const prismCardBody = el("div", { className: "galaxy-prism-body" });
  const stageErrorHost = el("div", { className: "galaxy-stage-error", hidden: true });
  const galaxyStageWrap = el(
    "div",
    { className: "galaxy-stage-wrap", dataset: { galaxyStageWrap: "1", galaxyPrismCard: "1" } },
    prismCardBody,
    hudBar,
    stageErrorHost
  );

  // Secondary Details & Table pane (1 click away via segmented switch)
  const detailsHeaderBar = el(
    "div",
    { className: "galaxy-header-bar" },
    el(
      "div",
      {},
      el("h2", { className: "galaxy-title", text: "🌐 Fleet Galaxy — Multi-Cluster Details" }),
      el("div", {
        className: "muted",
        text: "Aggregated cluster KPIs, per-cluster health cards, cross-cluster Advisor & global Top-10 consumers",
      })
    ),
    el("div", { className: "actions-row" }, makeModeSwitch(), makeRefreshBtn(false), makeManageBtn(false))
  );

  const kpiHost = el("div", { className: "kpi-grid", dataset: { galaxyKpis: "1" } });
  const clusterCardsHost = el("div", {
    className: "galaxy-clusters-grid",
    dataset: { galaxyClusterCards: "1" },
  });
  const advisorCard = el("div", { className: "card", dataset: { galaxyAdvisor: "1" } });
  const hogsCard = el("div", { className: "card", dataset: { galaxyTopConsumers: "1" } });

  const detailsPane = el(
    "div",
    { className: "galaxy-details-pane", dataset: { galaxyDetailsPane: "1" }, hidden: true },
    detailsHeaderBar,
    kpiHost,
    clusterCardsHost,
    advisorCard,
    hogsCard
  );

  function setViewMode(nextMode) {
    const clean = nextMode === "details" ? "details" : "3d";
    viewMode = clean;
    root.dataset.galaxyViewMode = clean;
    root.classList.toggle("is-mode-3d", clean === "3d");
    root.classList.toggle("is-mode-details", clean === "details");
    galaxyStageWrap.hidden = clean !== "3d";
    detailsPane.hidden = clean !== "details";
    for (const item of modeSwitchButtons) {
      const act = item.mode === clean;
      item.btn.className = `btn btn-sm ${act ? "btn-primary is-active" : "btn-secondary"} galaxy-mode-btn`;
      item.btn.setAttribute("aria-checked", String(act));
    }
    if (prismView) {
      if (clean === "3d") {
        prismView.resume();
        prismView.fitScene();
      } else {
        prismView.pause();
      }
    }
  }

  root.append(galaxyStageWrap, detailsPane);
  container.appendChild(root);

  function makeHudKpiPill(label, value, dataKey) {
    return el(
      "div",
      { className: "galaxy-hud-kpi", dataset: dataKey ? { galaxyKpi: dataKey } : {} },
      el("span", { className: "galaxy-hud-kpi-label", text: label }),
      el("span", { className: "kpi-value mono", text: value })
    );
  }

  function makeKpiCard(label, value, sub, ratio = null, dataKey = "") {
    const card = el(
      "div",
      { className: "kpi-card", dataset: dataKey ? { galaxyKpi: dataKey } : {} },
      el("div", { className: "kpi-label", text: label }),
      el("div", { className: "kpi-value", text: value }),
      sub ? el("div", { className: "kpi-sub", text: sub }) : null
    );
    if (ratio !== null && ratio !== undefined) {
      const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
      card.appendChild(
        el(
          "div",
          { className: "progress-track" },
          el("div", {
            className: `progress-fill ${progressVariant(ratio)}`,
            style: { width: `${pct}%` },
          })
        )
      );
    }
    return card;
  }

  function renderTopConsumers(agg) {
    clear(hogsCard);
    const tabs = el(
      "div",
      { className: "actions-row" },
      ...[
        ["cpu", "Top CPU"],
        ["mem", "Top RAM"],
        ["io", "Top Disk & Net I/O"],
      ].map(([id, label]) =>
        el("button", {
          type: "button",
          className: `btn btn-sm ${activeHogMetric === id ? "btn-primary" : "btn-secondary"}`,
          text: label,
          onClick: () => {
            activeHogMetric = id;
            renderTopConsumers(agg);
          },
        })
      )
    );
    hogsCard.appendChild(
      el(
        "div",
        { className: "card-header" },
        el("h3", { className: "card-title", text: "Top-10 Global Consumers (All Clusters)" }),
        tabs
      )
    );

    const rows = agg.topConsumers[activeHogMetric] || [];
    if (rows.length === 0) {
      hogsCard.appendChild(
        el("div", { className: "muted", text: "No running guests reported across fleet." })
      );
      return;
    }

    const list = el("div", { className: "top-consumers-list" });
    rows.forEach((g, idx) => {
      let metricVal = "";
      let ratio = 0;
      if (activeHogMetric === "cpu") {
        metricVal = `${formatPct(g.cpu)} (${g.maxcpu || 0} vCPU)`;
        ratio = Number(g.cpu) || 0;
      } else if (activeHogMetric === "mem") {
        metricVal = `${formatBytes(g.mem)} / ${formatBytes(g.maxmem)} (${formatPct(g.memRatio)})`;
        ratio = g.memRatio || 0;
      } else {
        metricVal = `${formatRate(g.totalIoBps)} (D ${formatRate(g.diskIoBps)} · N ${formatRate(g.netIoBps)})`;
        const maxIo = Math.max(1, rows[0]?.totalIoBps || 1);
        ratio = Math.min(1, (g.totalIoBps || 0) / maxIo);
      }
      const pct = Math.max(2, Math.min(100, Math.round(ratio * 100)));
      list.appendChild(
        el(
          "button",
          {
            type: "button",
            className: "top-consumer-row galaxy-consumer-row",
            onClick: () =>
              switchActiveCluster(g.clusterId, {
                targetResourceId: g.rawId,
                targetTab: "summary",
              }),
          },
          el("span", { className: "mono muted", text: `#${idx + 1}` }),
          badge(g.clusterName, "info"),
          el("strong", { text: `${g.type === "qemu" ? "VM" : "CT"} ${g.vmid}` }),
          el("span", { className: "top-consumer-name", text: g.name || g.rawId }),
          el("span", { className: "mono muted", text: g.node }),
          el(
            "div",
            { className: "progress-track" },
            el("div", {
              className: `progress-fill ${progressVariant(ratio)}`,
              style: { width: `${pct}%` },
            })
          ),
          el("span", { className: "mono", text: metricVal })
        )
      );
    });
    hogsCard.appendChild(list);
  }

  function renderCrossClusterAdvisor(agg) {
    clear(advisorCard);
    const s = agg.advisor.summary;
    const summaryBadge =
      s.critical > 0
        ? badge(`${s.critical} Critical · ${s.warning} Warning`, "err")
        : s.warning > 0
          ? badge(`${s.warning} Warning${s.warning === 1 ? "" : "s"}`, "warn")
          : badge("All Clusters Healthy", "ok");

    advisorCard.appendChild(
      el(
        "div",
        { className: "card-header" },
        el("h3", { className: "card-title", text: "Cross-Cluster Proactive Health Advisor" }),
        summaryBadge
      )
    );

    const findings = agg.advisor.activeFindings.slice(0, 12);
    if (findings.length === 0) {
      advisorCard.appendChild(
        el("div", { className: "muted", text: "No active health findings across the fleet." })
      );
      return;
    }

    const list = el("div", { className: "advisor-list" });
    for (const f of findings) {
      const sevCls =
        f.severity === "critical" ? "err" : f.severity === "warning" ? "warn" : "info";
      list.appendChild(
        el(
          "div",
          {
            className: `advisor-finding sev-${f.severity}`,
            dataset: { galaxyAdvisorCluster: f.clusterId },
          },
          el(
            "div",
            { className: "advisor-finding-main" },
            el(
              "div",
              { className: "advisor-finding-head" },
              badge(f.severity.toUpperCase(), sevCls),
              badge(f.clusterName, "info"),
              f.node ? badge(f.node, "muted") : null,
              el("strong", { className: "advisor-finding-title", text: f.title })
            ),
            el("p", { className: "advisor-finding-desc muted", text: f.explanation })
          ),
          el(
            "div",
            { className: "actions-row" },
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: `Inspect in ${f.clusterId}`,
              onClick: () =>
                switchActiveCluster(f.clusterId, {
                  targetResourceId: f.node ? `node/${f.node}` : "datacenter",
                  targetTab: f.node ? "summary" : "advisor",
                }),
            })
          )
        )
      );
    }
    advisorCard.appendChild(list);
  }

  function renderGalaxy(agg) {
    if (destroyed) return;
    lastGalaxyData = agg;
    const tot = agg.totals;
    stageErrorHost.hidden = true;
    clear(stageErrorHost);

    // Compact translucent top HUD KPI pills (visible above the fold inside 3D stage)
    clear(hudKpisHost);
    hudKpisHost.append(
      makeHudKpiPill("Clusters", `${tot.quorateClusters}/${tot.totalClusters}`, "clusters"),
      makeHudKpiPill("Nodes", `${tot.onlineNodes}/${tot.totalNodes}`, "nodes"),
      makeHudKpiPill("Guests", `${tot.runningGuests}/${tot.totalGuests}`, "guests"),
      makeHudKpiPill("CPU", formatPct(tot.cpuRatio), "cpu"),
      makeHudKpiPill("RAM", formatPct(tot.memRatio), "memory"),
      makeHudKpiPill("Storage", formatPct(tot.diskRatio), "storage")
    );

    // Full KPI cards inside Details & Table pane (zero duplicate data-galaxy-kpi keys)
    clear(kpiHost);
    kpiHost.append(
      makeKpiCard(
        "Clusters & Quorum",
        `${tot.quorateClusters} / ${tot.totalClusters}`,
        `${tot.onlineClusters} online cluster(s)`,
        tot.totalClusters > 0 ? tot.quorateClusters / tot.totalClusters : 0,
        ""
      ),
      makeKpiCard(
        "Global Nodes",
        `${tot.onlineNodes} / ${tot.totalNodes}`,
        "Across all registered clusters",
        tot.totalNodes > 0 ? tot.onlineNodes / tot.totalNodes : 0,
        ""
      ),
      makeKpiCard(
        "Global Guests",
        `${tot.runningGuests} / ${tot.totalGuests}`,
        `${tot.runningVms}/${tot.totalVms} VMs · ${tot.runningCts}/${tot.totalCts} LXCs`,
        null,
        ""
      ),
      makeKpiCard("Fleet CPU", formatPct(tot.cpuRatio), `${tot.maxCpu} total vCPUs`, tot.cpuRatio, ""),
      makeKpiCard(
        "Fleet Memory",
        formatPct(tot.memRatio),
        `${formatBytes(tot.memUsed)} / ${formatBytes(tot.memTotal)}`,
        tot.memRatio,
        ""
      ),
      makeKpiCard(
        "Fleet Storage",
        formatPct(tot.diskRatio),
        `${formatBytes(tot.diskUsed)} / ${formatBytes(tot.diskTotal)}`,
        tot.diskRatio,
        ""
      )
    );

    // Mount or update Multi-Archipelago 3D Volumetric Spiral Galaxy
    if (!prismView) {
      clear(prismCardBody);
      prismView = createPrism3dView({
        scope: "galaxy",
        overlayToolbar: true,
        galaxyClusters: agg.galaxySceneClusters,
        onJumpToClusterResource: (cid, resId, tab) => {
          switchActiveCluster(cid, { targetResourceId: resId, targetTab: tab });
        },
      });
      prismCardBody.appendChild(prismView.element);
      if (viewMode === "3d") {
        prismView.fitScene();
      } else {
        prismView.pause();
      }
    } else {
      prismView.setGalaxyClusters(agg.galaxySceneClusters);
    }

    // Per-Cluster Fleet Cards
    clear(clusterCardsHost);
    for (const c of agg.perCluster) {
      clusterCardsHost.appendChild(
        el(
          "div",
          {
            className: `card galaxy-cluster-card${c.active ? " is-active" : ""}`,
            dataset: { galaxyClusterCard: c.id },
          },
          el(
            "div",
            { className: "card-header" },
            el(
              "div",
              { className: "actions-row" },
              statusDot(!c.online ? "err" : c.quorate ? "ok" : "warn"),
              el("strong", { text: c.name }),
              el("span", { className: "mono muted", text: c.id })
            ),
            el(
              "div",
              { className: "actions-row" },
              c.pveVersion ? badge(`PVE ${c.pveVersion}`, "info") : null,
              c.online && c.quorate && c.standalone
                ? badge("1/1 Quorate (Standalone)", "ok")
                : statusBadge(c.online ? (c.quorate ? "quorate" : "degraded") : "offline"),
              c.active ? badge("Active", "ok") : null
            )
          ),
          el(
            "div",
            { className: "galaxy-card-metrics mono" },
            el("div", {
              text: `Nodes: ${c.onlineNodes}/${c.totalNodes} · Guests: ${c.runningGuests}/${c.totalGuests} (${c.totalVms} VM, ${c.totalCts} CT)`,
            }),
            el("div", {
              text: `CPU: ${formatPct(c.cpuRatio)} (${c.maxCpu} vCPU) · RAM: ${formatBytes(c.memUsed)} / ${formatBytes(c.memTotal)} (${formatPct(c.memRatio)})`,
            }),
            el("div", {
              text: `Storage: ${formatBytes(c.diskUsed)} / ${formatBytes(c.diskTotal)} (${formatPct(c.diskRatio)}) · Advisor: ${c.advisorCount} issue(s)`,
            })
          ),
          el(
            "div",
            { className: "actions-row", style: { marginTop: "8px" } },
            el("button", {
              type: "button",
              className: `btn btn-sm ${c.active ? "btn-secondary" : "btn-primary"}`,
              dataset: { galaxyActivateCluster: c.id },
              text: c.active ? "Open Summary" : "Activate & Inspect",
              onClick: () =>
                switchActiveCluster(c.id, {
                  targetResourceId: "datacenter",
                  targetTab: "summary",
                }),
            })
          )
        )
      );
    }

    renderCrossClusterAdvisor(agg);
    renderTopConsumers(agg);
  }

  async function loadGalaxyData() {
    if (destroyed) return;
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;

    if (!lastGalaxyData) {
      clear(kpiHost);
      kpiHost.appendChild(skeletonBlock({ lines: 3 }));
    }
    for (const b of refreshBtns) b.disabled = true;

    try {
      const fleetResp = await apiGet("/api/clusters", { signal: sig });
      if (destroyed || sig.aborted) return;
      setFleetClustersPayload(fleetResp, { syncHeader: false });
      const clusters = fleetResp?.clusters || [];

      const enriched = await Promise.all(
        clusters.map(async (c) => {
          const isOnline = Boolean(c.health?.online);
          const [snapRes, advRes] = await Promise.allSettled([
            apiGet("/api/cluster/snapshot", {
              clusterId: c.id,
              signal: sig,
              suppressAuthHooks: true,
            }),
            isOnline
              ? apiGet("/api/cluster/advisor", {
                  clusterId: c.id,
                  signal: sig,
                  suppressAuthHooks: true,
                })
              : Promise.resolve(null),
          ]);
          return {
            ...c,
            snapshot: snapRes.status === "fulfilled" ? snapRes.value : null,
            advisorData: advRes.status === "fulfilled" ? advRes.value?.data || null : null,
          };
        })
      );
      if (destroyed || sig.aborted) return;

      const agg = aggregateFleetGalaxyMetrics(enriched, loadAdvisorDismissals());
      renderGalaxy(agg);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(stageErrorHost);
      stageErrorHost.appendChild(
        errorBanner(`Failed to load Fleet Galaxy overview: ${err.message}`, () => loadGalaxyData())
      );
      stageErrorHost.hidden = false;
      clear(kpiHost);
      kpiHost.appendChild(
        errorBanner(`Failed to load Fleet Galaxy overview: ${err.message}`, () => loadGalaxyData())
      );
    } finally {
      if (!destroyed) {
        for (const b of refreshBtns) b.disabled = false;
      }
    }
  }

  loadGalaxyData();

  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      if (prismView) {
        prismView.destroy();
        prismView = null;
      }
    },
  };
}

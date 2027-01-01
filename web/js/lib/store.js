/**
 * Reactive panel state store + Server-Sent Events (/api/events) client.
 * Stage 10: rAF + 120ms coalesced telemetry updates, memoized selectors,
 * and persisted UI density preference (comfortable | compact).
 */

import {
  apiGet,
  getCacheStats,
  invalidateCache,
  setActiveClusterId,
  setCsrfToken,
} from "./api.js";

const THEME_KEY = "pve_panel_theme";
const DENSITY_KEY = "pve_panel_density";
const TREE_VIEW_KEY = "pve_panel_tree_view";

const TELEMETRY_PRIORITY = {
  sse: 1,
  health: 2,
  failover: 3,
  diff: 4,
  snapshot: 5,
};

const listeners = new Set();
let eventSource = null;
let reconnectTimer = null;
let onTrackUpidCallback = null;
let sseConnectCount = 0;
let sseClusterEpoch = 0;

// Coalesced emit scheduling state
let pendingReason = null;
let pendingRafId = null;
let pendingTimerId = null;

// Selector memoization state
let snapshotVersion = 1;
const selectorCache = {
  version: -1,
  resources: null,
  nodes: null,
  guests: null,
  storages: null,
  pools: null,
  tasks: null,
  summary: null,
};

// Performance telemetry
const perfStats = {
  sseEventsReceived: 0,
  coalescedEvents: 0,
  storeFlushes: 0,
  lastFlushMs: 0,
  totalFlushMs: 0,
};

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

function safeStorageSet(key, val) {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(key, val);
    }
  } catch {
    // ignore storage errors
  }
}

function loadInitialTheme() {
  const saved = safeStorageGet(THEME_KEY);
  return saved === "light" ? "light" : "dark";
}

function loadInitialDensity() {
  const saved = safeStorageGet(DENSITY_KEY);
  return saved === "compact" ? "compact" : "comfortable";
}

function loadInitialTreeView() {
  const saved = safeStorageGet(TREE_VIEW_KEY);
  if (saved === "server" || saved === "tag" || saved === "pool") {
    return saved;
  }
  return "server";
}

const state = {
  meta: null,
  auth: {
    authenticated: false,
    mode: "passthrough",
    panel_password_required: false,
    username: null,
    has_ticket: false,
    ticket_user: null,
    ticket_expires_in_secs: null,
  },
  theme: loadInitialTheme(),
  density: loadInitialDensity(), // comfortable | compact
  sseState: "idle", // idle | connecting | live | reconnecting
  snapshot: {
    seq: 0,
    timestamp_ms: 0,
    connected: false,
    quorate: false,
    standalone: false,
    last_error: null,
    failover: null,
    cluster_status: [],
    resourcesMap: new Map(),
    tasksMap: new Map(),
  },
  treeView: loadInitialTreeView(), // server | tag | pool
  treeSearch: "",
  selectedId: "datacenter",
  activeTab: "summary",
  checkedIds: new Set(),
  drawerOpen: false,
  selectedTaskUpid: null,
  mobileSidebarOpen: false,
  requestedNodeNetworkSubTab: null,
  requestedNode3dOpen: false,
  requestedFirewallTracerOpen: null,
  requestedFirewallRuleHighlight: null,
  fleet: {
    activeClusterId: null,
    defaultClusterId: null,
    clusters: [],
    switching: false,
  },
};

export function requestNodeNetworkSubTab(subTab) {
  state.requestedNodeNetworkSubTab = subTab || null;
}

export function consumeNodeNetworkSubTab() {
  const val = state.requestedNodeNetworkSubTab;
  state.requestedNodeNetworkSubTab = null;
  return val;
}

export function requestNodeSummary3dOpen(open = true) {
  state.requestedNode3dOpen = Boolean(open);
}

export function consumeNodeSummary3dOpen() {
  const val = state.requestedNode3dOpen;
  state.requestedNode3dOpen = false;
  return val;
}

export function requestFirewallTracerOpen(req = {}) {
  state.requestedFirewallTracerOpen = req && typeof req === "object" ? { ...req } : { open: true };
}

export function consumeFirewallTracerOpen() {
  const val = state.requestedFirewallTracerOpen;
  state.requestedFirewallTracerOpen = null;
  return val;
}

export function requestFirewallRuleHighlight(req = null) {
  state.requestedFirewallRuleHighlight = req && typeof req === "object" ? { ...req } : null;
}

export function consumeFirewallRuleHighlight() {
  const val = state.requestedFirewallRuleHighlight;
  state.requestedFirewallRuleHighlight = null;
  return val;
}

function cancelScheduledEmit() {
  if (pendingRafId !== null && typeof cancelAnimationFrame === "function") {
    cancelAnimationFrame(pendingRafId);
  }
  pendingRafId = null;
  if (pendingTimerId !== null) {
    clearTimeout(pendingTimerId);
    pendingTimerId = null;
  }
  pendingReason = null;
}

function notifyListeners(reason) {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  for (const fn of listeners) {
    try {
      fn(state, reason);
    } catch (err) {
      console.error("store listener error:", err);
    }
  }
  const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
  perfStats.storeFlushes += 1;
  perfStats.lastFlushMs = Number(dt.toFixed(3));
  perfStats.totalFlushMs += dt;
}

function emitImmediate(reason = "update") {
  cancelScheduledEmit();
  notifyListeners(reason);
}

function flushScheduledEmit() {
  const reason = pendingReason;
  cancelScheduledEmit();
  if (!reason) {
    return;
  }
  notifyListeners(reason);
}

function scheduleEmit(reason = "diff") {
  perfStats.sseEventsReceived += 1;
  if (pendingReason) {
    perfStats.coalescedEvents += 1;
    const prevPrio = TELEMETRY_PRIORITY[pendingReason] || 0;
    const nextPrio = TELEMETRY_PRIORITY[reason] || 0;
    if (nextPrio >= prevPrio) {
      pendingReason = reason;
    }
    return;
  }
  pendingReason = reason;
  if (typeof requestAnimationFrame === "function") {
    pendingRafId = requestAnimationFrame(flushScheduledEmit);
    pendingTimerId = setTimeout(flushScheduledEmit, 120);
  } else {
    pendingTimerId = setTimeout(flushScheduledEmit, 16);
  }
}

export function flushPendingUpdates() {
  flushScheduledEmit();
}

export function getPerfStats() {
  return {
    ...perfStats,
    avgFlushMs:
      perfStats.storeFlushes > 0
        ? Number((perfStats.totalFlushMs / perfStats.storeFlushes).toFixed(3))
        : 0,
    snapshotVersion,
  };
}

export function resetPerfStats() {
  perfStats.sseEventsReceived = 0;
  perfStats.coalescedEvents = 0;
  perfStats.storeFlushes = 0;
  perfStats.lastFlushMs = 0;
  perfStats.totalFlushMs = 0;
}

export function __testEmitTelemetry(reason = "diff") {
  snapshotVersion += 1;
  scheduleEmit(reason);
}

export function getStoreDiagnostics() {
  return {
    subscriberCount: listeners.size,
    hasEventSource: Boolean(eventSource),
    eventSourceReadyState: eventSource ? eventSource.readyState : -1,
    sseConnectCount,
    hasReconnectTimer: Boolean(reconnectTimer),
  };
}

if (typeof window !== "undefined") {
  window.__pvePanelPerf = {
    getPerfStats,
    resetPerfStats,
    getCacheStats,
    getStoreDiagnostics,
  };
}

export function getState() {
  return state;
}

export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function applyTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  state.theme = next;
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.dataset.theme = next;
  }
  safeStorageSet(THEME_KEY, next);
  if (typeof window !== "undefined" && typeof CustomEvent === "function") {
    window.dispatchEvent(new CustomEvent("pve-theme-change", { detail: { theme: next } }));
  }
  emitImmediate("theme");
}

export function toggleTheme() {
  applyTheme(state.theme === "dark" ? "light" : "dark");
}

export function applyDensity(density) {
  const next = density === "compact" ? "compact" : "comfortable";
  state.density = next;
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.dataset.density = next;
  }
  safeStorageSet(DENSITY_KEY, next);
  emitImmediate("density");
}

export function toggleDensity() {
  applyDensity(state.density === "compact" ? "comfortable" : "compact");
}

export function setMeta(meta) {
  state.meta = meta;
  if (meta?.active_cluster_id) {
    if (!state.fleet.activeClusterId) {
      state.fleet.activeClusterId = meta.active_cluster_id;
    }
    setActiveClusterId(state.fleet.activeClusterId);
  }
  if (meta?.failover && !state.snapshot.failover) {
    state.snapshot.failover = meta.failover;
  }
  emitImmediate("meta");
}

export function getFleetState() {
  return state.fleet;
}

export function getFleetClusters() {
  return state.fleet.clusters || [];
}

export function setFleetClustersPayload(payload, { syncHeader = true } = {}) {
  if (!payload || typeof payload !== "object") return;
  if (payload.active_cluster_id) {
    state.fleet.activeClusterId = payload.active_cluster_id;
    if (syncHeader) {
      setActiveClusterId(payload.active_cluster_id);
    }
  }
  if (payload.default_cluster_id) {
    state.fleet.defaultClusterId = payload.default_cluster_id;
  }
  if (Array.isArray(payload.clusters)) {
    state.fleet.clusters = payload.clusters;
  }
  emitImmediate("fleet");
}

export function setFleetSwitching(switching) {
  state.fleet.switching = Boolean(switching);
  emitImmediate("fleet");
}

export function resetStoreForClusterSwitch(nextClusterId) {
  sseClusterEpoch += 1;
  disconnectSse();
  cancelScheduledEmit();
  invalidateCache();
  state.fleet.activeClusterId = nextClusterId || null;
  setActiveClusterId(state.fleet.activeClusterId);
  state.snapshot = {
    seq: 0,
    timestamp_ms: 0,
    connected: false,
    quorate: false,
    standalone: false,
    last_error: null,
    failover: null,
    cluster_status: [],
    resourcesMap: new Map(),
    tasksMap: new Map(),
  };
  snapshotVersion += 1;
  state.checkedIds = new Set();
  state.selectedTaskUpid = null;
  const keepSelection =
    state.selectedId === "datacenter" ||
    state.selectedId === "multiconsole";
  if (!keepSelection) {
    state.selectedId = "datacenter";
    state.activeTab = "summary";
  }
  emitImmediate("cluster-switch");
}

export function setAuth(authStatus) {
  state.auth = {
    authenticated: Boolean(authStatus?.authenticated),
    mode: authStatus?.mode || "passthrough",
    panel_password_required: Boolean(authStatus?.panel_password_required),
    username: authStatus?.username || null,
    has_ticket: Boolean(authStatus?.has_ticket),
    ticket_user: authStatus?.ticket_user || null,
    ticket_expires_in_secs: authStatus?.ticket_expires_in_secs ?? null,
  };
  setCsrfToken(authStatus?.csrf_token || null);
  emitImmediate("auth");
}

export function setTreeView(view) {
  if (view !== "server" && view !== "tag" && view !== "pool") {
    return;
  }
  state.treeView = view;
  safeStorageSet(TREE_VIEW_KEY, view);
  emitImmediate("tree");
}

export function setTreeSearch(text) {
  state.treeSearch = String(text || "");
  emitImmediate("tree");
}

export function selectResource(id, tab = "summary") {
  state.selectedId = id || "datacenter";
  state.activeTab = tab;
  state.mobileSidebarOpen = false;
  emitImmediate("selection");
}

export function setActiveTab(tab) {
  state.activeTab = tab;
  emitImmediate("tab");
}

export function toggleCheckedResource(id, checked) {
  if (checked === undefined) {
    if (state.checkedIds.has(id)) {
      state.checkedIds.delete(id);
    } else {
      state.checkedIds.add(id);
    }
  } else if (checked) {
    state.checkedIds.add(id);
  } else {
    state.checkedIds.delete(id);
  }
  emitImmediate("checked");
}

export function setCheckedResources(ids) {
  state.checkedIds = new Set(ids || []);
  emitImmediate("checked");
}

export function clearCheckedResources() {
  state.checkedIds.clear();
  emitImmediate("checked");
}

export function setDrawerOpen(open) {
  state.drawerOpen = Boolean(open);
  emitImmediate("drawer");
}

export function setTrackUpidHook(fn) {
  onTrackUpidCallback = typeof fn === "function" ? fn : null;
}

export function openTaskInDrawer(upid) {
  state.selectedTaskUpid = upid;
  state.drawerOpen = true;
  if (typeof upid === "string" && upid.startsWith("UPID:") && onTrackUpidCallback) {
    try {
      onTrackUpidCallback(upid);
    } catch {
      // isolate hook errors
    }
  }
  emitImmediate("drawer");
}

export function setSelectedTaskUpid(upid) {
  state.selectedTaskUpid = upid;
  emitImmediate("drawer");
}

export function setMobileSidebarOpen(open) {
  state.mobileSidebarOpen = Boolean(open);
  emitImmediate("sidebar");
}

export function clearSessionData() {
  sseClusterEpoch += 1;
  cancelScheduledEmit();
  invalidateCache();
  setActiveClusterId(null);
  sseConnectCount = 0;
  state.fleet = {
    activeClusterId: null,
    defaultClusterId: null,
    clusters: [],
    switching: false,
  };
  state.snapshot = {
    seq: 0,
    timestamp_ms: 0,
    connected: false,
    quorate: false,
    standalone: false,
    last_error: null,
    failover: null,
    cluster_status: [],
    resourcesMap: new Map(),
    tasksMap: new Map(),
  };
  snapshotVersion += 1;
  state.checkedIds = new Set();
  state.selectedId = "datacenter";
  state.activeTab = "summary";
  state.selectedTaskUpid = null;
  state.drawerOpen = false;
  state.mobileSidebarOpen = false;
}

function resourceKey(item) {
  if (item?.id) {
    return String(item.id);
  }
  if (item?.type && item?.vmid !== undefined) {
    return `${item.type}/${item.vmid}`;
  }
  if (item?.storage && item?.node) {
    return `storage/${item.node}/${item.storage}`;
  }
  if (item?.node) {
    return `node/${item.node}`;
  }
  return JSON.stringify(item);
}

function applyFullSnapshot(snap) {
  const resMap = new Map();
  for (const item of snap.resources || []) {
    resMap.set(resourceKey(item), item);
  }
  const taskMap = new Map();
  for (const t of snap.tasks || []) {
    if (t?.upid) {
      taskMap.set(t.upid, t);
    }
  }
  state.snapshot = {
    seq: snap.seq || 0,
    timestamp_ms: snap.timestamp_ms || Date.now(),
    connected: Boolean(snap.connected),
    quorate: parseFlexBool(snap.quorate) === true,
    standalone: parseFlexBool(snap.standalone) === true,
    last_error: snap.last_error || null,
    failover: snap.failover || state.snapshot.failover,
    cluster_status: Array.isArray(snap.cluster_status) ? snap.cluster_status : [],
    resourcesMap: resMap,
    tasksMap: taskMap,
  };
  snapshotVersion += 1;
  if (!state.selectedTaskUpid && taskMap.size > 0) {
    const sorted = getTasks();
    state.selectedTaskUpid = sorted[0]?.upid || null;
  }
  scheduleEmit("snapshot");
}

function applyDiff(diff, expectedEpoch = sseClusterEpoch) {
  if (expectedEpoch !== sseClusterEpoch) {
    return;
  }
  if (diff.prev_seq !== state.snapshot.seq && state.snapshot.seq !== 0) {
    // Self-heal sequence gap with an instant full snapshot fetch
    apiGet("/api/cluster/snapshot")
      .then((snap) => {
        if (expectedEpoch === sseClusterEpoch) {
          applyFullSnapshot(snap);
        }
      })
      .catch(() => {});
    return;
  }
  state.snapshot.seq = diff.seq;
  state.snapshot.timestamp_ms = diff.timestamp_ms || Date.now();
  state.snapshot.connected = Boolean(diff.connected);
  if (diff.quorate !== undefined && diff.quorate !== null) {
    state.snapshot.quorate = parseFlexBool(diff.quorate) === true;
  }
  if (diff.standalone !== undefined && diff.standalone !== null) {
    state.snapshot.standalone = parseFlexBool(diff.standalone) === true;
  }
  state.snapshot.last_error = diff.last_error || null;
  if (diff.failover) {
    state.snapshot.failover = diff.failover;
  }
  if (Array.isArray(diff.cluster_status)) {
    state.snapshot.cluster_status = diff.cluster_status;
  }
  for (const item of diff.resources?.upserted || []) {
    state.snapshot.resourcesMap.set(resourceKey(item), item);
  }
  for (const removedId of diff.resources?.removed || []) {
    state.snapshot.resourcesMap.delete(removedId);
    state.checkedIds.delete(removedId);
  }
  for (const t of diff.tasks?.upserted || []) {
    if (t?.upid) {
      state.snapshot.tasksMap.set(t.upid, t);
    }
  }
  for (const removedUpid of diff.tasks?.removed || []) {
    state.snapshot.tasksMap.delete(removedUpid);
  }
  snapshotVersion += 1;
  scheduleEmit("diff");
}

export function connectSse() {
  disconnectSse();
  const myEpoch = sseClusterEpoch;
  sseConnectCount += 1;
  state.sseState = "connecting";
  scheduleEmit("sse");

  const cid = state.fleet.activeClusterId;
  const sseUrl = cid ? `/api/events?cluster=${encodeURIComponent(cid)}` : "/api/events";
  const es = new EventSource(sseUrl);
  eventSource = es;

  es.addEventListener("open", () => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) return;
    state.sseState = "live";
    scheduleEmit("sse");
  });

  es.addEventListener("snapshot", (ev) => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) return;
    try {
      const snap = JSON.parse(ev.data);
      state.sseState = "live";
      applyFullSnapshot(snap);
    } catch (err) {
      console.error("Failed to parse SSE snapshot:", err);
    }
  });

  es.addEventListener("diff", (ev) => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) return;
    try {
      const diff = JSON.parse(ev.data);
      state.sseState = "live";
      applyDiff(diff, myEpoch);
    } catch (err) {
      console.error("Failed to parse SSE diff:", err);
    }
  });

  es.addEventListener("failover", (ev) => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) return;
    try {
      state.snapshot.failover = JSON.parse(ev.data);
      snapshotVersion += 1;
      scheduleEmit("failover");
    } catch (err) {
      console.error("Failed to parse SSE failover:", err);
    }
  });

  es.addEventListener("health", (ev) => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) return;
    try {
      const health = JSON.parse(ev.data);
      state.snapshot.connected = Boolean(health.connected);
      state.snapshot.last_error = health.last_error || null;
      if (health.failover) {
        state.snapshot.failover = health.failover;
      }
      snapshotVersion += 1;
      scheduleEmit("health");
    } catch (err) {
      console.error("Failed to parse SSE health:", err);
    }
  });

  es.addEventListener("error", () => {
    if (eventSource !== es || myEpoch !== sseClusterEpoch) {
      return;
    }
    state.sseState = "reconnecting";
    scheduleEmit("sse");
    if (es.readyState === EventSource.CLOSED && state.auth.authenticated) {
      reconnectTimer = setTimeout(() => {
        if (state.auth.authenticated && myEpoch === sseClusterEpoch) {
          connectSse();
        }
      }, 2000);
    }
  });
}

export function disconnectSse() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  state.sseState = "idle";
}

/**
 * Parses Proxmox VE Perl flex-boolean encodings safely:
 * - true / 1 / "1" / "true" / "yes" / "on" => true
 * - false / 0 / "0" / "false" / "no" / "off" => false
 * - anything else (null, undefined, unrecognized) => null
 * Avoids JS `Boolean("0") === true` bugs on real Proxmox Perl JSON payloads.
 */
export function parseFlexBool(val) {
  if (typeof val === "boolean") return val;
  if (typeof val === "number") {
    if (val === 1) return true;
    if (val === 0) return false;
    return null;
  }
  if (typeof val === "string") {
    const norm = val.trim().toLowerCase();
    if (norm === "1" || norm === "true" || norm === "yes" || norm === "on") return true;
    if (norm === "0" || norm === "false" || norm === "no" || norm === "off") return false;
    return null;
  }
  return null;
}

/**
 * Derives cluster or standalone single-node quorum status from `/cluster/status`
 * and `/cluster/resources`, matching `src/pve/collector.rs::derive_quorum_status`:
 * - When a `type === "cluster"` row exists: strictly use its flex-parsed `quorate` flag.
 * - When no cluster row exists and exactly 1 node exists: standalone mode;
 *   healthy `1/1 Quorate (Standalone)` when online, red `0/1 Offline (Standalone)` when offline.
 * - When no cluster row exists and 0 or >1 nodes exist: not quorate (`variant: "err"`).
 */
export function deriveQuorumStatus(clusterStatus = [], resources = []) {
  const statusRows = Array.isArray(clusterStatus) ? clusterStatus : [];
  const resRows = Array.isArray(resources) ? resources : [];
  const clusterRow = statusRows.find((r) => r && r.type === "cluster") || null;
  const statusNodes = statusRows.filter((r) => r && r.type === "node");
  const resourceNodes = resRows.filter((r) => r && r.type === "node");

  let totalNodes = 0;
  let onlineNodes = 0;
  if (statusNodes.length > 0) {
    totalNodes = statusNodes.length;
    onlineNodes = statusNodes.filter(
      (n) =>
        parseFlexBool(n.online) === true ||
        String(n.status || "").toLowerCase() === "online"
    ).length;
  } else {
    totalNodes = resourceNodes.length;
    onlineNodes = resourceNodes.filter(
      (n) =>
        String(n.status || "").toLowerCase() === "online" ||
        parseFlexBool(n.online) === true
    ).length;
  }

  if (clusterRow) {
    const quorate = parseFlexBool(clusterRow.quorate) === true;
    const name = clusterRow.name ? String(clusterRow.name) : "cluster";
    const variant =
      !quorate || totalNodes === 0 ? "err" : onlineNodes >= totalNodes ? "ok" : "warn";
    const label = quorate
      ? `${onlineNodes}/${totalNodes} Quorate`
      : `${onlineNodes}/${totalNodes} Quorum Degraded`;
    return {
      name,
      standalone: false,
      quorate,
      onlineNodes,
      totalNodes,
      label,
      variant,
    };
  }

  if (totalNodes === 1) {
    const nodeName =
      statusNodes[0]?.name ||
      resourceNodes[0]?.node ||
      resourceNodes[0]?.name ||
      "standalone";
    const quorate = onlineNodes === 1;
    return {
      name: String(nodeName),
      standalone: true,
      quorate,
      onlineNodes,
      totalNodes: 1,
      label: quorate ? "1/1 Quorate (Standalone)" : "0/1 Offline (Standalone)",
      variant: quorate ? "ok" : "err",
    };
  }

  return {
    name: "standalone",
    standalone: false,
    quorate: false,
    onlineNodes,
    totalNodes,
    label: `${onlineNodes}/${totalNodes} Quorum Degraded`,
    variant: "err",
  };
}

// Memoized Selectors (invalidated strictly when snapshotVersion increments)
function ensureSelectorCache() {
  if (selectorCache.version === snapshotVersion) {
    return selectorCache;
  }
  const resources = Array.from(state.snapshot.resourcesMap.values());
  const nodes = [];
  const guests = [];
  const storages = [];
  const pools = [];
  for (const r of resources) {
    if (r.type === "node") nodes.push(r);
    else if (r.type === "qemu" || r.type === "lxc") guests.push(r);
    else if (r.type === "storage") storages.push(r);
    else if (r.type === "pool") pools.push(r);
  }
  nodes.sort((a, b) => String(a.node).localeCompare(String(b.node)));
  guests.sort((a, b) => (Number(a.vmid) || 0) - (Number(b.vmid) || 0));
  storages.sort((a, b) => String(a.id).localeCompare(String(b.id)));
  pools.sort((a, b) => String(a.pool).localeCompare(String(b.pool)));

  const tasks = Array.from(state.snapshot.tasksMap.values()).sort((a, b) => {
    const aRunning = a.endtime === undefined || a.endtime === null;
    const bRunning = b.endtime === undefined || b.endtime === null;
    if (aRunning !== bRunning) {
      return aRunning ? -1 : 1;
    }
    return (Number(b.starttime) || 0) - (Number(a.starttime) || 0);
  });

  const quorum = deriveQuorumStatus(state.snapshot.cluster_status, resources);
  const onlineNodes = nodes.length > 0
    ? nodes.filter((n) => n.status === "online").length
    : quorum.onlineNodes;
  let totalCpuWeighted = 0;
  let totalMaxCpu = 0;
  let totalMem = 0;
  let totalMaxMem = 0;
  for (const n of nodes) {
    const maxcpu = Number(n.maxcpu) || 0;
    totalMaxCpu += maxcpu;
    totalCpuWeighted += (Number(n.cpu) || 0) * maxcpu;
    totalMem += Number(n.mem) || 0;
    totalMaxMem += Number(n.maxmem) || 0;
  }

  const seenShared = new Set();
  let totalDisk = 0;
  let totalMaxDisk = 0;
  for (const s of storages) {
    if (parseFlexBool(s.shared) === true) {
      if (seenShared.has(s.storage)) {
        continue;
      }
      seenShared.add(s.storage);
    }
    totalDisk += Number(s.disk) || 0;
    totalMaxDisk += Number(s.maxdisk) || 0;
  }

  let runningVms = 0;
  let runningCts = 0;
  let totalVms = 0;
  let totalCts = 0;
  for (const g of guests) {
    if (g.type === "qemu") {
      totalVms += 1;
      if (g.status === "running") runningVms += 1;
    } else if (g.type === "lxc") {
      totalCts += 1;
      if (g.status === "running") runningCts += 1;
    }
  }

  selectorCache.version = snapshotVersion;
  selectorCache.resources = resources;
  selectorCache.nodes = nodes;
  selectorCache.guests = guests;
  selectorCache.storages = storages;
  selectorCache.pools = pools;
  selectorCache.tasks = tasks;
  selectorCache.summary = {
    name: quorum.name,
    quorate: quorum.quorate,
    standalone: quorum.standalone,
    quorumLabel: quorum.label,
    quorumVariant: quorum.variant,
    totalNodes: nodes.length > 0 ? nodes.length : quorum.totalNodes,
    onlineNodes,
    cpuRatio: totalMaxCpu > 0 ? totalCpuWeighted / totalMaxCpu : 0,
    totalMaxCpu,
    memUsed: totalMem,
    memTotal: totalMaxMem,
    memRatio: totalMaxMem > 0 ? totalMem / totalMaxMem : 0,
    diskUsed: totalDisk,
    diskTotal: totalMaxDisk,
    diskRatio: totalMaxDisk > 0 ? totalDisk / totalMaxDisk : 0,
    totalGuests: guests.length,
    runningVms,
    runningCts,
    totalVms,
    totalCts,
  };
  return selectorCache;
}

export function getResources() {
  return ensureSelectorCache().resources;
}

export function getResourceById(id) {
  return state.snapshot.resourcesMap.get(id) || null;
}

export function getNodes() {
  return ensureSelectorCache().nodes;
}

export function getGuests() {
  return ensureSelectorCache().guests;
}

export function getStorages() {
  return ensureSelectorCache().storages;
}

export function getPools() {
  return ensureSelectorCache().pools;
}

export function getTasks() {
  return ensureSelectorCache().tasks;
}

export function getClusterSummary() {
  return ensureSelectorCache().summary;
}

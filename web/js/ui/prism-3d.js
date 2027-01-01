/**
 * Wave 3 (W3-1): Basalt-Inspired 3D Prism Datacenter Matrix.
 *
 * Pure zero-dependency HTML5 <canvas> 3D perspective projection engine (no WebGL/library/CDN),
 * zero DOM churn on animation frames, 100% XSS-safe DOM overlays (no innerHTML):
 * - Chiseled polygonal Basalt Island Platforms per Cluster Node
 * - 3D Hexagonal (QEMU VM / Storage) & Octagonal (LXC Container) Basalt Prism Columns
 * - Metric Mode Switcher: Allocated Capacity (RAM/vCPU) | Live CPU Load | Memory Pressure | Disk + Net I/O Heatmap
 * - Spring-interpolated heights + Impulse Luminescence with exponential DECAY = 0.85 & dirty-threshold sleeping
 * - 3D Parabolic Particle Energy Arcs for live migration/replication/vzdump UPID tasks + Demo Pulse in --mock-pve
 * - Orbit camera (360 deg yaw + pitch tilt), wheel/pinch zoom, Fit Scene, Auto-Rotate
 * - Precise 2D-to-3D hit-testing: hover HUD, click Quick Inspector (Start/Stop, Jump, PiP Console),
 *   and 3D Drag-to-Migrate launching Migrate Wizard with U6 What-If capacity bars
 * - Strict RAF/observer/listener lifecycle pause on document.hidden & teardown on destroy()
 */

import {
  badge,
  clear,
  el,
  formatBytes,
  formatPct,
  formatRate,
  statusBadge,
} from "../lib/dom.js";
import {
  getGuests,
  getNodes,
  getState,
  getStorages,
  getTasks,
  selectResource,
  subscribe,
} from "../lib/store.js";
import { openFloatingPipConsole } from "./console-dock.js";
import { showToast } from "./modal.js";
import { runGuestPower } from "../views/guest.js";
import { openMigrateGuestModal } from "../views/wizards.js";

export const DECAY = 0.85;
export const SLEEP_EPSILON = 0.002;
export const DRAG_THRESHOLD_PX = 6;

const MIN_PRISM_HEIGHT = 18;
const MAX_PRISM_HEIGHT = 136;
const MIN_PITCH = 0.22;
const MAX_PITCH = 1.38;
const MIN_ZOOM = 0.42;
const MAX_ZOOM = 2.8;
const HEIGHT_SETTLE_EPS = 0.05;
const DEMO_PULSE_DURATION_MS = 4800;

export const METRIC_MODES = Object.freeze([
  Object.freeze({
    id: "allocated",
    label: "Allocated Capacity (RAM/vCPU)",
    shortLabel: "Allocated",
  }),
  Object.freeze({
    id: "cpu",
    label: "Live CPU Load",
    shortLabel: "Live CPU",
  }),
  Object.freeze({
    id: "memory",
    label: "Memory Pressure",
    shortLabel: "Memory",
  }),
  Object.freeze({
    id: "io",
    label: "Disk + Net I/O Heatmap",
    shortLabel: "Disk + Net I/O",
  }),
]);

const LIGHT_DIR = normalize3({ x: -0.46, y: 0.82, z: 0.34 });

// Module-level active instance registry for lifecycle diagnostics
const mountedInstances = new Set();

function clamp(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function normalize3(v) {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  return { x: v.x / len, y: v.y / len, z: v.z / len };
}

function cross3(a, b) {
  return {
    x: a.y * b.z - a.z * b.y,
    y: a.z * b.x - a.x * b.z,
    z: a.x * b.y - a.y * b.x,
  };
}

function dot3(a, b) {
  return a.x * b.x + a.y * b.y + a.z * b.z;
}

function wrapAngleRad(rad) {
  let a = Number(rad) || 0;
  while (a > Math.PI) a -= Math.PI * 2;
  while (a < -Math.PI) a += Math.PI * 2;
  return a;
}

// =============================================================================
// 1. Pure Exported 3D Projection, Geometry, Metrics, Physics & Hit-Test Math
// =============================================================================

export function createDefaultCamera(overrides = {}) {
  return clampCamera({
    yaw: -0.62,
    pitch: 0.62,
    zoom: 1.0,
    panX: 0,
    panY: 0,
    targetX: 0,
    targetY: 18,
    targetZ: 0,
    distance: 680,
    ...overrides,
  });
}

export function clampCamera(cam) {
  return {
    yaw: wrapAngleRad(cam?.yaw ?? -0.62),
    pitch: clamp(Number(cam?.pitch ?? 0.62), MIN_PITCH, MAX_PITCH),
    zoom: clamp(Number(cam?.zoom ?? 1.0), MIN_ZOOM, MAX_ZOOM),
    panX: Number.isFinite(Number(cam?.panX)) ? Number(cam.panX) : 0,
    panY: Number.isFinite(Number(cam?.panY)) ? Number(cam.panY) : 0,
    targetX: Number.isFinite(Number(cam?.targetX)) ? Number(cam.targetX) : 0,
    targetY: Number.isFinite(Number(cam?.targetY)) ? Number(cam.targetY) : 18,
    targetZ: Number.isFinite(Number(cam?.targetZ)) ? Number(cam.targetZ) : 0,
    distance: clamp(Number(cam?.distance ?? 680), 220, 3200),
  };
}

export function computeCameraBasis(cam) {
  const c = clampCamera(cam);
  const cosP = Math.cos(c.pitch);
  const sinP = Math.sin(c.pitch);
  const sinY = Math.sin(c.yaw);
  const cosY = Math.cos(c.yaw);

  const eye = {
    x: c.targetX + c.distance * cosP * sinY,
    y: c.targetY + c.distance * sinP,
    z: c.targetZ + c.distance * cosP * cosY,
  };
  const fwd = {
    x: -cosP * sinY,
    y: -sinP,
    z: -cosP * cosY,
  };
  const right = {
    x: cosY,
    y: 0,
    z: -sinY,
  };
  const up = cross3(right, fwd);
  const focal = 760 * c.zoom;
  return { eye, fwd, right, up, focal, cam: c };
}

export function projectPoint3D(pt, cam, viewport, basis = null) {
  const b = basis || computeCameraBasis(cam);
  const vw = Math.max(1, Number(viewport?.width) || 800);
  const vh = Math.max(1, Number(viewport?.height) || 500);
  const rel = {
    x: (Number(pt?.x) || 0) - b.eye.x,
    y: (Number(pt?.y) || 0) - b.eye.y,
    z: (Number(pt?.z) || 0) - b.eye.z,
  };
  const zCam = dot3(rel, b.fwd);
  const xCam = dot3(rel, b.right);
  const yCam = dot3(rel, b.up);
  const safeDepth = Math.max(60, zCam);
  const scale = b.focal / safeDepth;
  return {
    x: vw * 0.5 + b.cam.panX + xCam * scale,
    y: vh * 0.54 + b.cam.panY - yCam * scale,
    depth: zCam,
    scale,
    visible: zCam > 40,
  };
}

export function generatePolygonXZ(cx, cz, radius, sides = 6, rotationRad = 0, chisel = false) {
  const count = Math.max(3, Math.floor(Number(sides) || 6));
  const r = Math.max(1, Number(radius) || 10);
  const pts = [];
  for (let i = 0; i < count; i++) {
    const angle = rotationRad + (i * Math.PI * 2) / count;
    // Subtle organic basalt chiseling for node island platforms
    const mod = chisel ? 0.94 + 0.08 * ((i % 2 === 0 ? 1 : -0.45) * 0.5 + 0.5) : 1.0;
    pts.push({
      x: cx + Math.cos(angle) * r * mod,
      z: cz + Math.sin(angle) * r * mod,
    });
  }
  return pts;
}

export function computePrismMetric(entity, mode = "allocated", context = {}) {
  const m = METRIC_MODES.some((item) => item.id === mode) ? mode : "allocated";
  const kind = entity?.type || entity?.kind || "qemu";
  const maxClusterIo = Math.max(10 * 1024 * 1024, Number(context.maxClusterIoBps) || 50 * 1024 * 1024);

  if (kind === "storage") {
    const disk = Math.max(0, Number(entity.disk) || 0);
    const maxdisk = Math.max(1, Number(entity.maxdisk) || 1);
    const diskRatio = clamp(disk / maxdisk, 0, 1);
    const nodeIoBps = Math.max(0, Number(context.nodeIoBps) || 0);

    let normalized = diskRatio;
    let formattedValue = `${formatBytes(disk)} / ${formatBytes(maxdisk)} (${formatPct(diskRatio)})`;
    let subLabel = `${entity.plugintype || "storage"}${entity.shared ? " · shared" : " · local"}`;
    let heatRatio = diskRatio;

    if (m === "cpu") {
      normalized = clamp(0.14 + diskRatio * 0.52, 0.08, 0.85);
      formattedValue = `Pool ${formatPct(diskRatio)} used`;
      heatRatio = diskRatio;
    } else if (m === "io") {
      const ioNorm = clamp(Math.sqrt(nodeIoBps / maxClusterIo) * 0.72 + diskRatio * 0.25, 0.08, 1);
      normalized = ioNorm;
      formattedValue = nodeIoBps > 0 ? `${formatRate(nodeIoBps)} node I/O` : formatPct(diskRatio);
      heatRatio = ioNorm;
    }

    const targetHeight = MIN_PRISM_HEIGHT + normalized * (MAX_PRISM_HEIGHT - MIN_PRISM_HEIGHT) * 0.82;
    return {
      normalized,
      targetHeight,
      formattedValue,
      subLabel,
      heatRatio,
      activitySignal: clamp(diskRatio * 0.35 + (nodeIoBps > 0 ? 0.25 : 0), 0, 1),
      totalIoBps: nodeIoBps,
    };
  }

  // QEMU VM or LXC Container
  const running = String(entity.status || "") === "running" && !entity.template;
  const cpu = running ? clamp(Number(entity.cpu) || 0, 0, 1) : 0;
  const maxcpu = Math.max(1, Number(entity.maxcpu) || 1);
  const mem = running ? Math.max(0, Number(entity.mem) || 0) : 0;
  const maxmem = Math.max(1, Number(entity.maxmem) || 1);
  const memRatio = running ? clamp(mem / maxmem, 0, 1) : 0;
  const diskRead = running ? Math.max(0, Number(entity.diskread) || 0) : 0;
  const diskWrite = running ? Math.max(0, Number(entity.diskwrite) || 0) : 0;
  const netIn = running ? Math.max(0, Number(entity.netin) || 0) : 0;
  const netOut = running ? Math.max(0, Number(entity.netout) || 0) : 0;
  const totalIoBps = diskRead + diskWrite + netIn + netOut;
  const nodeMaxMem = Math.max(maxmem, Number(context.nodeMaxMem) || 64 * 1024 ** 3);
  const nodeMaxCpu = Math.max(maxcpu, Number(context.nodeMaxCpu) || 32);

  let normalized = 0.05;
  let formattedValue = "stopped";
  let subLabel = `${maxcpu} vCPU · ${formatBytes(maxmem)}`;
  let heatRatio = 0;

  if (m === "allocated") {
    const memShare = clamp(maxmem / nodeMaxMem, 0, 1);
    const cpuShare = clamp(maxcpu / nodeMaxCpu, 0, 1);
    normalized = clamp(0.1 + (memShare * 0.7 + cpuShare * 0.3) * 1.45, 0.08, 1);
    formattedValue = `${formatBytes(maxmem)} · ${maxcpu} vCPU`;
    heatRatio = running ? clamp(Math.max(cpu, memRatio), 0, 1) : 0;
  } else if (m === "cpu") {
    normalized = running ? clamp(0.08 + cpu * 0.92, 0.08, 1) : 0.04;
    formattedValue = running ? `${formatPct(cpu)} (${maxcpu} vCPU)` : entity.template ? "template" : "stopped";
    heatRatio = cpu;
  } else if (m === "memory") {
    normalized = running ? clamp(0.08 + memRatio * 0.92, 0.08, 1) : 0.04;
    formattedValue = running
      ? `${formatBytes(mem)} / ${formatBytes(maxmem)} (${formatPct(memRatio)})`
      : entity.template
        ? "template"
        : `0 B / ${formatBytes(maxmem)}`;
    heatRatio = memRatio;
  } else if (m === "io") {
    const ioNorm = running ? clamp(Math.sqrt(totalIoBps / maxClusterIo), 0.06, 1) : 0.03;
    normalized = ioNorm;
    formattedValue = running
      ? `${formatRate(totalIoBps)} (D ${formatRate(diskRead + diskWrite)} · N ${formatRate(netIn + netOut)})`
      : "idle (0 B/s)";
    heatRatio = ioNorm;
  }

  const targetHeight = MIN_PRISM_HEIGHT + normalized * (MAX_PRISM_HEIGHT - MIN_PRISM_HEIGHT);
  const activitySignal = running
    ? clamp(cpu * 0.6 + Math.sqrt(totalIoBps / maxClusterIo) * 0.45, 0, 1)
    : 0;

  return {
    normalized,
    targetHeight,
    formattedValue,
    subLabel,
    heatRatio,
    activitySignal,
    totalIoBps,
    diskIoBps: diskRead + diskWrite,
    netIoBps: netIn + netOut,
  };
}

/**
 * Generates deterministic honeycomb-like local XZ slot positions on a Basalt Island deck.
 */
function generateIslandDeckSlots(count, spacing = 46) {
  if (count <= 0) return [];
  const slots = [];
  if (count === 1) {
    slots.push({ x: 0, z: 0 });
    return slots;
  }
  // Center slot plus concentric hex rings
  slots.push({ x: 0, z: 0 });
  let ring = 1;
  while (slots.length < count) {
    const ringCount = ring * 6;
    const ringRadius = ring * spacing;
    for (let i = 0; i < ringCount && slots.length < count; i++) {
      const a = (i * Math.PI * 2) / ringCount - Math.PI / 6;
      slots.push({
        x: Math.cos(a) * ringRadius,
        z: Math.sin(a) * ringRadius,
      });
    }
    ring += 1;
  }
  return slots;
}

/**
 * Builds the 3D world-space Basalt Matrix scene:
 * - Each Node -> chiseled 8-sided Basalt Island Platform
 * - Each QEMU VM -> 6-sided Hexagonal Basalt Prism Column
 * - Each LXC Container -> 8-sided Octagonal Basalt Prism Column
 * - Each Storage Pool -> 6-sided Wide Basalt Storage Monolith
 */
export function buildBasaltMatrixScene({
  nodes = [],
  guests = [],
  storages = [],
  metricMode = "allocated",
  scopeNode = null,
} = {}) {
  const filteredNodes = (nodes || [])
    .filter((n) => n && n.node && (!scopeNode || n.node === scopeNode))
    .slice()
    .sort((a, b) => String(a.node).localeCompare(String(b.node)));

  // Fallback synthetic island if telemetry hasn't arrived yet
  const effectiveNodes =
    filteredNodes.length > 0
      ? filteredNodes
      : scopeNode
        ? [{ id: `node/${scopeNode}`, type: "node", node: scopeNode, status: "online", maxcpu: 16, maxmem: 32 * 1024 ** 3 }]
        : [];

  let maxClusterIoBps = 10 * 1024 * 1024;
  for (const g of guests || []) {
    if (!g || g.status !== "running") continue;
    const io =
      (Number(g.diskread) || 0) +
      (Number(g.diskwrite) || 0) +
      (Number(g.netin) || 0) +
      (Number(g.netout) || 0);
    if (io > maxClusterIoBps) maxClusterIoBps = io;
  }

  const nodeCount = effectiveNodes.length;
  const cols = nodeCount <= 2 ? nodeCount : Math.ceil(Math.sqrt(nodeCount));
  const rows = nodeCount > 0 ? Math.ceil(nodeCount / Math.max(1, cols)) : 0;

  // Compute each island's local contents and radius first
  const islandDrafts = effectiveNodes.map((nodeObj) => {
    const nodeName = nodeObj.node;
    const nodeGuests = (guests || [])
      .filter((g) => g && g.node === nodeName && (g.type === "qemu" || g.type === "lxc"))
      .slice()
      .sort((a, b) => (Number(a.vmid) || 0) - (Number(b.vmid) || 0));

    const nodeStorages = (storages || [])
      .filter((s) => s && s.node === nodeName)
      .slice()
      .sort((a, b) => String(a.storage).localeCompare(String(b.storage)));

    let nodeIoBps = 0;
    for (const g of nodeGuests) {
      if (g.status === "running") {
        nodeIoBps +=
          (Number(g.diskread) || 0) +
          (Number(g.diskwrite) || 0) +
          (Number(g.netin) || 0) +
          (Number(g.netout) || 0);
      }
    }

    const totalItems = nodeGuests.length + nodeStorages.length;
    const spacing = totalItems > 14 ? 42 : 48;
    const guestSlots = generateIslandDeckSlots(nodeGuests.length, spacing);

    // Place storage monoliths cleanly along an outer back arc so guests sit center-stage
    let maxGuestDist = 0;
    for (const s of guestSlots) {
      const d = Math.hypot(s.x, s.z);
      if (d > maxGuestDist) maxGuestDist = d;
    }

    const storageRingR = Math.max(maxGuestDist + 46, 78);
    const storageSlots = nodeStorages.map((_, idx) => {
      const span = Math.min(Math.PI * 1.15, Math.max(0.5, (nodeStorages.length - 1) * 0.44));
      const startA = -Math.PI * 0.5 - span * 0.5;
      const a =
        nodeStorages.length === 1 ? -Math.PI * 0.5 : startA + (idx * span) / (nodeStorages.length - 1);
      return {
        x: Math.cos(a) * storageRingR,
        z: Math.sin(a) * storageRingR,
      };
    });

    const islandRadius = Math.max(112, storageSlots.length > 0 ? storageRingR + 40 : maxGuestDist + 48);

    return {
      nodeObj,
      nodeName,
      nodeGuests,
      nodeStorages,
      nodeIoBps,
      guestSlots,
      storageSlots,
      islandRadius,
    };
  });

  const maxIslandR = islandDrafts.reduce((acc, d) => Math.max(acc, d.islandRadius), 112);
  const islandPitchX = maxIslandR * 2.38;
  const islandPitchZ = maxIslandR * 2.24;

  const islands = [];
  const prisms = [];
  const islandsByNode = new Map();
  const prismsById = new Map();

  islandDrafts.forEach((draft, idx) => {
    const col = idx % Math.max(1, cols);
    const row = Math.floor(idx / Math.max(1, cols));
    const cx = (col - (cols - 1) * 0.5) * islandPitchX;
    const cz = (row - (rows - 1) * 0.5) * islandPitchZ;

    const deckPoly = generatePolygonXZ(cx, cz, draft.islandRadius, 8, Math.PI / 8, true);
    const bevelPoly = generatePolygonXZ(cx, cz, draft.islandRadius * 1.03, 8, Math.PI / 8, true);
    const basePoly = generatePolygonXZ(cx, cz, draft.islandRadius * 0.87, 8, Math.PI / 8, true);

    const island = {
      id: `island:${draft.nodeName}`,
      node: draft.nodeName,
      entity: draft.nodeObj,
      cx,
      cz,
      radius: draft.islandRadius,
      deckY: 0,
      bevelY: -8,
      baseY: -28,
      deckPoly,
      bevelPoly,
      basePoly,
      guestCount: draft.nodeGuests.length,
      storageCount: draft.nodeStorages.length,
      nodeIoBps: draft.nodeIoBps,
    };
    islands.push(island);
    islandsByNode.set(draft.nodeName, island);

    const nodeContext = {
      maxClusterIoBps,
      nodeMaxMem: Number(draft.nodeObj.maxmem) || 64 * 1024 ** 3,
      nodeMaxCpu: Number(draft.nodeObj.maxcpu) || 32,
      nodeIoBps: draft.nodeIoBps,
    };

    draft.nodeGuests.forEach((g, gi) => {
      const slot = draft.guestSlots[gi] || { x: 0, z: 0 };
      const px = cx + slot.x;
      const pz = cz + slot.z;
      const isLxc = g.type === "lxc";
      const sides = isLxc ? 8 : 6;
      const radius = isLxc ? 15.5 : 17.5;
      const metric = computePrismMetric(g, metricMode, nodeContext);
      const id = g.id || `${g.type}/${g.vmid}`;
      const prism = {
        id,
        kind: g.type,
        node: draft.nodeName,
        vmid: Number(g.vmid),
        name: g.name || id,
        shortLabel: `${isLxc ? "CT" : "VM"} ${g.vmid}`,
        status: g.template ? "template" : g.status || "stopped",
        template: Boolean(g.template),
        draggable: !g.template && effectiveNodes.length >= 2,
        entity: g,
        x: px,
        z: pz,
        radius,
        sides,
        rotationRad: isLxc ? Math.PI / 8 : Math.PI / 6,
        metric,
      };
      prisms.push(prism);
      prismsById.set(id, prism);
    });

    draft.nodeStorages.forEach((st, si) => {
      const slot = draft.storageSlots[si] || { x: 0, z: 0 };
      const px = cx + slot.x;
      const pz = cz + slot.z;
      const metric = computePrismMetric(st, metricMode, nodeContext);
      const id = st.id || `storage/${draft.nodeName}/${st.storage}`;
      const prism = {
        id,
        kind: "storage",
        node: draft.nodeName,
        vmid: null,
        storage: st.storage,
        name: st.storage,
        shortLabel: st.storage,
        status: st.status || "available",
        template: false,
        draggable: false,
        entity: st,
        x: px,
        z: pz,
        radius: 18.5,
        sides: 6,
        rotationRad: 0,
        metric,
      };
      prisms.push(prism);
      prismsById.set(id, prism);
    });
  });

  // Compute recommended fit distance based on scene bounds
  const spanX = Math.max(240, cols * islandPitchX);
  const spanZ = Math.max(240, rows * islandPitchZ);
  const fitDistance = clamp(Math.max(spanX, spanZ) * 1.18 + 180, 420, 1250);

  return {
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos: [],
    maxClusterIoBps,
    fitDistance,
    gridExtent: 520,
    metricMode,
  };
}

const ARCHIPELAGO_ACCENTS = ["#e57000", "#38bdf8", "#a855f7", "#22c55e", "#f59e0b", "#ec4899"];

/**
 * Wave 3 (W3-2): Builds a unified Multi-Cluster Fleet Galaxy 3D scene rendering
 * every Proxmox VE cluster simultaneously as its own distinct Basalt Archipelago
 * with non-overlapping world positions, sea perimeter rings, and cluster badges.
 */
export function buildGalaxyBasaltScene(clusterPayloads = [], { metricMode = "allocated" } = {}) {
  const validClusters = (clusterPayloads || []).filter((c) => c && c.id);
  const subScenes = validClusters.map((c, idx) => {
    const sub = buildBasaltMatrixScene({
      nodes: c.nodes || [],
      guests: c.guests || [],
      storages: c.storages || [],
      metricMode,
    });
    let maxR = 130;
    for (const isl of sub.islands) {
      const dist = Math.hypot(isl.cx, isl.cz) + isl.radius;
      if (dist > maxR) maxR = dist;
    }
    return {
      cluster: c,
      sub,
      boundRadius: maxR + 48,
      accent: ARCHIPELAGO_ACCENTS[idx % ARCHIPELAGO_ACCENTS.length],
    };
  });

  const count = subScenes.length;
  const maxBoundR = subScenes.reduce((acc, s) => Math.max(acc, s.boundRadius), 180);
  const spacingX = maxBoundR * 2.28 + 70;
  const spacingZ = maxBoundR * 2.15 + 70;
  const cols = count <= 3 ? Math.max(1, count) : Math.ceil(Math.sqrt(count));
  const rows = count > 0 ? Math.ceil(count / cols) : 0;

  const islands = [];
  const prisms = [];
  const archipelagos = [];
  const islandsByNode = new Map();
  const prismsById = new Map();
  let maxClusterIoBps = 10 * 1024 * 1024;
  let maxExtent = 520;

  subScenes.forEach((entry, idx) => {
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    const ox = (col - (cols - 1) * 0.5) * spacingX;
    const oz = (row - (rows - 1) * 0.5) * spacingZ;
    const cid = String(entry.cluster.id);
    const cname = String(entry.cluster.name || cid);

    if (entry.sub.maxClusterIoBps > maxClusterIoBps) {
      maxClusterIoBps = entry.sub.maxClusterIoBps;
    }

    const ringPoly = generatePolygonXZ(ox, oz, entry.boundRadius, 12, Math.PI / 12, false);
    const edgeDist = Math.max(Math.abs(ox), Math.abs(oz)) + entry.boundRadius + 80;
    if (edgeDist > maxExtent) maxExtent = edgeDist;

    archipelagos.push({
      clusterId: cid,
      clusterName: cname,
      online: entry.cluster.online !== false,
      quorate: entry.cluster.quorate !== false,
      cx: ox,
      cz: oz,
      radius: entry.boundRadius,
      ringPoly,
      accent: entry.accent,
      nodeCount: entry.sub.islands.length,
      guestCount: (entry.cluster.guests || []).length,
      prismCount: entry.sub.prisms.length,
    });

    for (const isl of entry.sub.islands) {
      const shiftedIsland = {
        ...isl,
        id: `island:${cid}:${isl.node}`,
        clusterId: cid,
        clusterName: cname,
        cx: isl.cx + ox,
        cz: isl.cz + oz,
        deckPoly: isl.deckPoly.map((p) => ({ x: p.x + ox, z: p.z + oz })),
        bevelPoly: isl.bevelPoly.map((p) => ({ x: p.x + ox, z: p.z + oz })),
        basePoly: isl.basePoly.map((p) => ({ x: p.x + ox, z: p.z + oz })),
      };
      islands.push(shiftedIsland);
      islandsByNode.set(`${cid}:${isl.node}`, shiftedIsland);
    }

    for (const p of entry.sub.prisms) {
      const globalId = `${cid}:${p.id}`;
      const shiftedPrism = {
        ...p,
        id: globalId,
        rawId: p.id,
        clusterId: cid,
        clusterName: cname,
        draggable: false,
        x: p.x + ox,
        z: p.z + oz,
      };
      prisms.push(shiftedPrism);
      prismsById.set(globalId, shiftedPrism);
    }
  });

  const spanX = Math.max(360, cols * spacingX);
  const spanZ = Math.max(360, rows * spacingZ);
  const fitDistance = clamp(Math.max(spanX, spanZ) * 1.06 + 240, 560, 2650);

  return {
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos,
    maxClusterIoBps,
    fitDistance,
    gridExtent: Math.min(2200, Math.ceil(maxExtent / 80) * 80),
    metricMode,
  };
}

/**
 * Advances spring-interpolated prism height & DECAY = 0.85 impulse luminescence for one step.
 * Returns `true` while height or luminescence is still actively changing above threshold.
 */
export function stepPrismPhysics(anim, dtFrames = 1) {
  if (!anim) return false;
  const frames = clamp(Number(dtFrames) || 1, 0.25, 3.0);

  const target = Number(anim.targetHeight) || MIN_PRISM_HEIGHT;
  let cur = Number.isFinite(Number(anim.currentHeight)) ? Number(anim.currentHeight) : target;
  let vel = Number.isFinite(Number(anim.velocity)) ? Number(anim.velocity) : 0;

  const diff = target - cur;
  let heightActive = false;
  if (Math.abs(diff) > HEIGHT_SETTLE_EPS || Math.abs(vel) > HEIGHT_SETTLE_EPS) {
    // Critically damped spring step (smooth, zero wild overshoot)
    const stiffness = 0.16;
    const damping = 0.62;
    vel = (vel + diff * stiffness * frames) * Math.pow(damping, frames);
    cur += vel * frames;
    if (Math.abs(target - cur) <= HEIGHT_SETTLE_EPS && Math.abs(vel) <= HEIGHT_SETTLE_EPS) {
      cur = target;
      vel = 0;
    } else {
      heightActive = true;
    }
  } else {
    cur = target;
    vel = 0;
  }

  let glow = clamp(Number(anim.glow) || 0, 0, 1);
  let glowActive = false;
  if (glow > 0) {
    glow = glow * Math.pow(DECAY, frames);
    if (glow < SLEEP_EPSILON) {
      glow = 0;
    } else {
      glowActive = true;
    }
  }

  anim.currentHeight = cur;
  anim.velocity = vel;
  anim.glow = glow;
  return heightActive || glowActive;
}

export function shouldSceneSleep({
  prismsSettled = false,
  activeArcCount = 0,
  autoRotate = false,
  isDragging = false,
  dirty = false,
} = {}) {
  return Boolean(
    prismsSettled && activeArcCount === 0 && !autoRotate && !isDragging && !dirty
  );
}

/**
 * Exact 2D ray-casting point-in-polygon check.
 */
export function pointInPolygon2D(px, py, polygon) {
  if (!Array.isArray(polygon) || polygon.length < 3) return false;
  let inside = false;
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i++) {
    const xi = polygon[i].x;
    const yi = polygon[i].y;
    const xj = polygon[j].x;
    const yj = polygon[j].y;
    const intersect =
      yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi || 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

/**
 * Front-to-back 2D-to-3D prism hit-testing against projected top cap & visible side faces.
 */
export function hitTestPrismAtPoint(px, py, projectedPrisms) {
  if (!Array.isArray(projectedPrisms) || projectedPrisms.length === 0) return null;
  // Sort closest to camera first (smallest depth wins occlusion)
  const ordered = projectedPrisms.slice().sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0));
  for (const item of ordered) {
    if (!item || !item.visible) continue;
    if (item.bbox) {
      if (
        px < item.bbox.minX - 2 ||
        px > item.bbox.maxX + 2 ||
        py < item.bbox.minY - 2 ||
        py > item.bbox.maxY + 2
      ) {
        continue;
      }
    }
    if (item.topPoly && pointInPolygon2D(px, py, item.topPoly)) {
      return item;
    }
    if (Array.isArray(item.sidePolys)) {
      for (const quad of item.sidePolys) {
        if (pointInPolygon2D(px, py, quad)) {
          return item;
        }
      }
    }
  }
  return null;
}

/**
 * Front-to-back 2D-to-3D Node Basalt Island hit-testing for 3D Drag-to-Migrate drop targets.
 */
export function hitTestNodeIslandAtPoint(px, py, projectedIslands) {
  if (!Array.isArray(projectedIslands) || projectedIslands.length === 0) return null;
  const ordered = projectedIslands.slice().sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0));
  for (const isl of ordered) {
    if (!isl || !isl.visible) continue;
    if (isl.deckPoly && pointInPolygon2D(px, py, isl.deckPoly)) {
      return isl;
    }
    if (Array.isArray(isl.skirtPolys)) {
      for (const quad of isl.skirtPolys) {
        if (pointInPolygon2D(px, py, quad)) {
          return isl;
        }
      }
    }
  }
  return null;
}

/**
 * Evaluates a point along a 3D parabolic energy arc from src to dst at t in [0, 1].
 */
export function sampleParabolicArc3D(src, dst, t, apexLift = 96) {
  const u = clamp(Number(t) || 0, 0, 1);
  const sx = Number(src?.x) || 0;
  const sy = Number(src?.y) || 0;
  const sz = Number(src?.z) || 0;
  const dx = Number(dst?.x) || 0;
  const dy = Number(dst?.y) || 0;
  const dz = Number(dst?.z) || 0;
  const lift = 4 * u * (1 - u) * (Number(apexLift) || 0);
  return {
    x: sx + (dx - sx) * u,
    y: sy + (dy - sy) * u + lift,
    z: sz + (dz - sz) * u,
  };
}

/**
 * Extracts active 3D Particle Energy Arcs from Proxmox cluster UPID tasks
 * (live migration, ZFS replication, and vzdump backups).
 */
export function extractTaskEnergyArcs({
  tasks = [],
  prismsById = new Map(),
  islandsByNode = new Map(),
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const arcs = [];
  const allIslands = Array.from(islandsByNode.values());
  const allPrisms = Array.from(prismsById.values());

  const findGuestPrism = (rawId, nodeHint) => {
    const idStr = String(rawId || "").trim();
    const vmidMatch = idStr.match(/^(\d+)/);
    if (vmidMatch) {
      const vmid = vmidMatch[1];
      const q = prismsById.get(`qemu/${vmid}`);
      if (q) return q;
      const l = prismsById.get(`lxc/${vmid}`);
      if (l) return l;
    }
    if (nodeHint) {
      return allPrisms.find((p) => p.node === nodeHint && (p.kind === "qemu" || p.kind === "lxc")) || null;
    }
    return null;
  };

  const findBackupStoragePrism = (nodeName) => {
    return (
      prismsById.get(`storage/${nodeName}/pbs-backup`) ||
      allPrisms.find(
        (p) =>
          p.kind === "storage" &&
          p.node === nodeName &&
          String(p.entity?.content || "").includes("backup")
      ) ||
      allPrisms.find((p) => p.kind === "storage" && p.node === nodeName) ||
      null
    );
  };

  for (const t of tasks || []) {
    if (!t || !t.upid) continue;
    const isRunning = t.endtime === undefined || t.endtime === null || t.status === "running";
    const isFresh = Number(t.starttime) > 0 && nowSec - Number(t.starttime) <= 8;
    if (!isRunning && !isFresh) continue;

    const kind = String(t.type || "").toLowerCase();
    const isMigrate =
      kind === "qmigrate" || kind === "vzmigrate" || kind === "migrateall" || kind === "hamigrate";
    const isReplication = kind === "zfssync" || kind === "replicate";
    const isBackup = kind === "vzdump" || kind === "backup";
    if (!isMigrate && !isReplication && !isBackup) continue;

    const srcPrism = findGuestPrism(t.id, t.node);
    if (!srcPrism) continue;

    if (isBackup) {
      const dstStorage = findBackupStoragePrism(srcPrism.node);
      if (!dstStorage || dstStorage.id === srcPrism.id) continue;
      arcs.push({
        id: `task:${t.upid}`,
        kind: "backup",
        label: `vzdump ${srcPrism.shortLabel} → ${dstStorage.storage}`,
        sourcePrismId: srcPrism.id,
        targetPrismId: dstStorage.id,
        targetNode: dstStorage.node,
        color: "#f59e0b",
        glowColor: "rgba(245, 158, 11, 0.55)",
      });
    } else {
      const otherIsland = allIslands.find((isl) => isl.node !== srcPrism.node) || null;
      if (!otherIsland) continue;
      arcs.push({
        id: `task:${t.upid}`,
        kind: isReplication ? "replication" : "migration",
        label: `${isReplication ? "zfssync" : "migrate"} ${srcPrism.shortLabel} → ${otherIsland.node}`,
        sourcePrismId: srcPrism.id,
        targetPrismId: null,
        targetNode: otherIsland.node,
        color: isReplication ? "#38bdf8" : "#22d3ee",
        glowColor: isReplication ? "rgba(56, 189, 248, 0.55)" : "rgba(34, 211, 238, 0.58)",
      });
    }
  }

  return arcs;
}

// =============================================================================
// 2. Module-Level Diagnostics (For Automated QA & Strict RAF Audits)
// =============================================================================

export function getPrism3dDiagnostics() {
  const instances = [];
  let anyRafActive = false;
  for (const inst of mountedInstances) {
    const diag = inst.getDiagnostics();
    if (diag.rafActive) anyRafActive = true;
    instances.push(diag);
  }
  return {
    activeInstances: mountedInstances.size,
    rafActive: anyRafActive,
    instances,
  };
}

// =============================================================================
// 3. Canvas Color Palette & Shading Helpers (Dark & Light Themes)
// =============================================================================

function readCanvasPalette() {
  const isLight =
    typeof document !== "undefined" &&
    document.documentElement?.dataset?.theme === "light";

  if (isLight) {
    return {
      isLight: true,
      bgTop: "#eef3f9",
      bgBottom: "#dfe8f3",
      gridLine: "rgba(71, 85, 105, 0.14)",
      shadow: "rgba(15, 23, 42, 0.16)",
      islandDeck: "#e2e8f0",
      islandDeckStroke: "rgba(71, 85, 105, 0.42)",
      islandCircuit: "rgba(15, 23, 42, 0.08)",
      islandBevel: "#cbd5e1",
      islandSkirtDark: [148, 163, 184],
      islandSkirtLight: [203, 213, 225],
      prismSideDark: [100, 116, 139],
      prismSideLight: [176, 190, 209],
      stoppedSideDark: [148, 163, 184],
      stoppedSideLight: [203, 213, 225],
      labelBg: "rgba(255, 255, 255, 0.88)",
      labelBorder: "rgba(71, 85, 105, 0.35)",
      labelText: "#0f172a",
      nodeLabelBg: "rgba(255, 255, 255, 0.92)",
      nodeLabelText: "#0f172a",
      nodeSubText: "#475569",
    };
  }

  return {
    isLight: false,
    bgTop: "#0a0f16",
    bgBottom: "#101824",
    gridLine: "rgba(94, 129, 172, 0.12)",
    shadow: "rgba(0, 0, 0, 0.52)",
    islandDeck: "#17212e",
    islandDeckStroke: "rgba(125, 162, 209, 0.34)",
    islandCircuit: "rgba(125, 162, 209, 0.10)",
    islandBevel: "#233143",
    islandSkirtDark: [17, 25, 36],
    islandSkirtLight: [38, 52, 71],
    prismSideDark: [22, 32, 46],
    prismSideLight: [51, 69, 92],
    stoppedSideDark: [24, 31, 41],
    stoppedSideLight: [43, 53, 66],
    labelBg: "rgba(11, 16, 23, 0.82)",
    labelBorder: "rgba(139, 155, 176, 0.32)",
    labelText: "#e6edf3",
    nodeLabelBg: "rgba(13, 20, 29, 0.88)",
    nodeLabelText: "#f0f6fc",
    nodeSubText: "#8b9bb0",
  };
}

function rgbMix(darkRgb, lightRgb, factor) {
  const f = clamp(factor, 0, 1);
  const r = Math.round(darkRgb[0] + (lightRgb[0] - darkRgb[0]) * f);
  const g = Math.round(darkRgb[1] + (lightRgb[1] - darkRgb[1]) * f);
  const b = Math.round(darkRgb[2] + (lightRgb[2] - darkRgb[2]) * f);
  return `rgb(${r}, ${g}, ${b})`;
}

function getPrismAccentColors(prism, metricMode, isLight) {
  if (prism.kind === "storage") {
    const heat = prism.metric?.heatRatio || 0;
    if (heat >= 0.92) {
      return { cap: isLight ? "#dc2626" : "#f85149", rim: "#ff9492", glow: [248, 81, 73] };
    }
    if (heat >= 0.82) {
      return { cap: isLight ? "#d97706" : "#e59a24", rim: "#fde68a", glow: [245, 158, 11] };
    }
    return { cap: isLight ? "#7c3aed" : "#8b5cf6", rim: "#c4b5fd", glow: [139, 92, 246] };
  }

  if (prism.template) {
    return { cap: isLight ? "#64748b" : "#475569", rim: "#94a3b8", glow: [148, 163, 184] };
  }
  if (prism.status !== "running") {
    return { cap: isLight ? "#94a3b8" : "#3a4759", rim: "#64748b", glow: [100, 116, 139] };
  }

  const heat = prism.metric?.heatRatio || 0;
  if (metricMode === "io") {
    if (heat >= 0.78) {
      return { cap: isLight ? "#ea580c" : "#fb923c", rim: "#fed7aa", glow: [251, 146, 60] };
    }
    if (heat >= 0.45) {
      return { cap: isLight ? "#d97706" : "#f59e0b", rim: "#fde68a", glow: [245, 158, 11] };
    }
    return { cap: isLight ? "#0284c7" : "#38bdf8", rim: "#bae6fd", glow: [56, 189, 248] };
  }

  if (heat >= 0.9) {
    return { cap: isLight ? "#dc2626" : "#f85149", rim: "#fca5a5", glow: [248, 81, 73] };
  }
  if (heat >= 0.7) {
    return { cap: isLight ? "#d97706" : "#eab308", rim: "#fef08a", glow: [234, 179, 8] };
  }

  if (prism.kind === "lxc") {
    return { cap: isLight ? "#0d9488" : "#14b8a6", rim: "#99f6e4", glow: [20, 184, 166] };
  }
  return { cap: isLight ? "#16a34a" : "#22c55e", rim: "#86efac", glow: [34, 197, 94] };
}

function drawPolygonPath(ctx, pts) {
  if (!pts || pts.length < 3) return;
  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    ctx.lineTo(pts[i].x, pts[i].y);
  }
  ctx.closePath();
}

function signedArea2D(pts) {
  if (!pts || pts.length < 3) return 0;
  let sum = 0;
  for (let i = 0; i < pts.length; i++) {
    const a = pts[i];
    const b = pts[(i + 1) % pts.length];
    sum += a.x * b.y - b.x * a.y;
  }
  return sum * 0.5;
}

// =============================================================================
// 4. Interactive Basalt 3D Matrix View Component
// =============================================================================

export function createPrism3dView({
  scope = "cluster",
  nodeName = null,
  compact = false,
  galaxyClusters = null,
  onJumpToClusterResource = null,
} = {}) {
  let destroyed = false;
  let currentNodeScope = scope === "node" ? nodeName : null;
  let currentGalaxyClusters = Array.isArray(galaxyClusters) ? galaxyClusters : [];
  let metricMode = "allocated";
  let autoRotate = false;
  let particlesEnabled = true;
  let rafId = null;
  let lastFrameTimeMs = 0;
  let frameCount = 0;
  let sleeping = false;
  let hiddenPaused = false;
  let dirty = true;
  let particlePhase = 0;
  let demoPulseUntilMs = 0;
  let demoPulseArcs = [];

  let viewportW = 800;
  let viewportH = compact ? 340 : 520;
  let palette = readCanvasPalette();

  let scene = null;
  let camera = createDefaultCamera(compact ? { zoom: 1.12, distance: 560 } : {});
  const animStates = new Map(); // prismId -> { currentHeight, velocity, targetHeight, glow, prevCpu, prevIoBps }

  // Latest projected screen-space geometry for exact hit-testing & QA diagnostics
  let lastProjectedPrisms = [];
  let lastProjectedIslands = [];
  let lastActiveArcs = [];

  let hoveredPrismId = null;
  let selectedPrismId = null;
  let lastHudSig = "";
  let lastInspectorSig = "";

  // Pointer & Drag-to-Migrate state
  const activePointers = new Map();
  let pinchStartDist = 0;
  let pinchStartZoom = 1;
  let orbitState = null; // { pointerId, lastX, lastY }
  let prismDragCandidate = null; // { pointerId, prism, startX, startY, curX, curY, active, hoverTargetNode }

  // ---------------------------------------------------------------------------
  // DOM Shell (XSS-Safe, Zero innerHTML, Persistent HUD & Inspector)
  // ---------------------------------------------------------------------------

  const modeButtons = new Map();
  const modeGroup = el("div", {
    className: "prism-mode-group",
    role: "radiogroup",
    "aria-label": "3D Prism Metric Mode",
  });
  for (const m of METRIC_MODES) {
    const btn = el("button", {
      type: "button",
      role: "radio",
      className: `btn btn-sm ${m.id === metricMode ? "btn-primary" : "btn-secondary"} prism-mode-btn`,
      dataset: { prismMetric: m.id },
      "aria-checked": String(m.id === metricMode),
      title: m.label,
      text: compact ? m.shortLabel : m.label,
      onClick: () => setMetricMode(m.id),
    });
    modeButtons.set(m.id, btn);
    modeGroup.appendChild(btn);
  }

  const fitBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { prismAction: "fit" },
    text: "Fit Scene",
    onClick: () => fitScene(),
  });

  const autoRotateBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { prismAction: "autorotate" },
    "aria-pressed": "false",
    text: "Auto-Rotate",
    onClick: () => {
      autoRotate = !autoRotate;
      autoRotateBtn.setAttribute("aria-pressed", String(autoRotate));
      autoRotateBtn.className = `btn btn-sm ${autoRotate ? "btn-primary" : "btn-secondary"}`;
      wakeLoop();
    },
  });

  const particlesBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { prismAction: "particles" },
    "aria-pressed": "true",
    title: "Toggle 3D UPID Particle Energy Arcs",
    text: "Energy Arcs",
    onClick: () => {
      particlesEnabled = !particlesEnabled;
      particlesBtn.setAttribute("aria-pressed", String(particlesEnabled));
      particlesBtn.className = `btn btn-sm ${particlesEnabled ? "btn-primary" : "btn-secondary"}`;
      if (!particlesEnabled) {
        demoPulseUntilMs = 0;
        demoPulseArcs = [];
      }
      wakeLoop();
    },
  });

  const isMockMode = Boolean(getState().meta?.mock_pve);
  const demoPulseBtn = isMockMode
    ? el("button", {
        type: "button",
        className: "btn btn-sm btn-warn prism-demo-btn",
        dataset: { prismAction: "demo-pulse" },
        title: "Simulate glowing 3D Migration, Replication & vzdump Backup particle arcs",
        text: "⚡ Trigger Demo Migration/Backup Pulse",
        onClick: () => triggerDemoPulse(),
      })
    : null;

  const statusPillEl = el("span", {
    className: "badge prism-status-pill mono",
    dataset: { prismStatus: "1" },
    text: "Ready",
  });

  const toolbarEl = el(
    "div",
    { className: "prism-toolbar" },
    modeGroup,
    el(
      "div",
      { className: "prism-controls-group" },
      fitBtn,
      autoRotateBtn,
      particlesBtn,
      demoPulseBtn,
      statusPillEl
    )
  );

  // Canvas element — intentionally NO tabindex so Ctrl+K in main.js always works!
  const canvas = el("canvas", {
    className: "prism-canvas",
    "aria-label": "Basalt 3D Prism Datacenter Matrix",
  });
  const ctx = canvas.getContext("2d");

  // Persistent Floating Hover HUD (Zero DOM churn)
  const hudTitleEl = el("strong", { className: "prism-hud-title" });
  const hudBadgeEl = el("span", { className: "badge" });
  const hudNodeEl = el("span", { className: "muted mono prism-hud-node" });
  const hudMetricEl = el("div", { className: "prism-hud-metric mono" });
  const hudStatsEl = el("div", { className: "prism-hud-stats mono muted" });
  const hudIoEl = el("div", { className: "prism-hud-io mono muted" });
  const hudHintEl = el("div", { className: "prism-hud-hint muted" });

  const hudEl = el(
    "div",
    { className: "prism-hud", dataset: { prismHud: "1" }, hidden: true },
    el("div", { className: "prism-hud-head" }, hudTitleEl, hudBadgeEl),
    hudNodeEl,
    hudMetricEl,
    hudStatsEl,
    hudIoEl,
    hudHintEl
  );

  // Persistent Drag-to-Migrate Banner
  const dragBannerEl = el("div", {
    className: "prism-drag-banner",
    dataset: { prismDragBanner: "1" },
    hidden: true,
  });

  // Persistent Click Quick Inspector Card
  const inspectorEl = el("aside", {
    className: "prism-inspector",
    dataset: { prismInspector: "1" },
    "aria-label": "3D Prism Quick Inspector",
    hidden: true,
  });

  const stageEl = el(
    "div",
    { className: `prism-stage${compact ? " is-compact" : ""}` },
    canvas,
    hudEl,
    dragBannerEl,
    inspectorEl
  );

  const legendBarEl = el(
    "div",
    { className: "prism-legend-bar muted" },
    el("span", { className: "prism-legend-item", text: "⬡ Hex Prism: QEMU VM" }),
    el("span", { className: "prism-legend-item", text: "⯃ Oct Prism: LXC Container" }),
    el("span", { className: "prism-legend-item", text: "◈ Monolith: Storage Pool" }),
    el("span", {
      className: "prism-legend-item",
      text:
        scope === "galaxy"
          ? "Each ring represents an independent Proxmox VE Cluster Archipelago · Orbit drag background · Click any prism to inspect or jump across clusters"
          : scope === "cluster"
            ? "Drag any guest prism onto another Node Island to open Migrate Wizard · Orbit drag background · Scroll to zoom"
            : "Orbit drag background · Scroll to zoom · Click any prism to inspect or launch PiP Console",
    })
  );

  const rootEl = el(
    "div",
    {
      className: `prism-matrix-root${compact ? " is-compact" : ""}`,
      dataset: { prismScope: scope, prismNode: currentNodeScope || "" },
    },
    toolbarEl,
    stageEl,
    legendBarEl
  );

  // ---------------------------------------------------------------------------
  // Scene Sync, Telemetry Impulses & Demo Pulse
  // ---------------------------------------------------------------------------

  function syncSceneFromStore({ injectImpulse = true, initialFit = false } = {}) {
    const nextScene =
      scope === "galaxy"
        ? buildGalaxyBasaltScene(currentGalaxyClusters, { metricMode })
        : buildBasaltMatrixScene({
            nodes: getNodes(),
            guests: getGuests(),
            storages: getStorages(),
            metricMode,
            scopeNode: currentNodeScope,
          });

    const activeIds = new Set();
    for (const p of nextScene.prisms) {
      activeIds.add(p.id);
      const prev = animStates.get(p.id);
      const cpuNow = Number(p.entity?.cpu) || 0;
      const ioNow = Number(p.metric?.totalIoBps) || 0;

      if (!prev) {
        animStates.set(p.id, {
          currentHeight: Math.max(MIN_PRISM_HEIGHT, p.metric.targetHeight * 0.45),
          velocity: 0,
          targetHeight: p.metric.targetHeight,
          glow: injectImpulse ? Math.max(0.25, p.metric.activitySignal * 0.85) : 0,
          prevCpu: cpuNow,
          prevIoBps: ioNow,
        });
      } else {
        prev.targetHeight = p.metric.targetHeight;
        if (injectImpulse) {
          const cpuDelta = Math.abs(cpuNow - prev.prevCpu);
          const ioDelta = Math.abs(ioNow - prev.prevIoBps);
          const spike =
            cpuDelta > 0.004 || ioDelta > 50_000
              ? clamp(0.28 + cpuDelta * 4.5 + p.metric.activitySignal * 0.55, 0.2, 1.0)
              : 0;
          if (spike > prev.glow) {
            prev.glow = spike;
          }
        }
        prev.prevCpu = cpuNow;
        prev.prevIoBps = ioNow;
      }
    }

    for (const key of Array.from(animStates.keys())) {
      if (!activeIds.has(key)) {
        animStates.delete(key);
      }
    }

    scene = nextScene;
    if (initialFit) {
      camera = createDefaultCamera({
        distance: nextScene.fitDistance,
        zoom: compact ? 1.12 : 1.0,
      });
    }

    if (selectedPrismId && !scene.prismsById.has(selectedPrismId)) {
      selectedPrismId = null;
      inspectorEl.hidden = true;
    } else if (selectedPrismId) {
      renderInspector(scene.prismsById.get(selectedPrismId));
    }

    dirty = true;
    wakeLoop();
  }

  function setMetricMode(nextMode) {
    if (!METRIC_MODES.some((m) => m.id === nextMode)) return;
    metricMode = nextMode;
    for (const [id, btn] of modeButtons.entries()) {
      const act = id === metricMode;
      btn.className = `btn btn-sm ${act ? "btn-primary" : "btn-secondary"} prism-mode-btn`;
      btn.setAttribute("aria-checked", String(act));
    }
    syncSceneFromStore({ injectImpulse: false });
    // Trigger crisp visual luminescence ripple on mode switch
    for (const anim of animStates.values()) {
      anim.glow = Math.max(anim.glow, 0.65);
    }
    dirty = true;
    wakeLoop();
  }

  function fitScene() {
    const dist = scene?.fitDistance || (compact ? 560 : 680);
    camera = createDefaultCamera({
      distance: dist,
      zoom: compact ? 1.12 : 1.0,
    });
    dirty = true;
    wakeLoop();
  }

  function triggerDemoPulse() {
    if (!scene || scene.prisms.length === 0) return;
    if (!particlesEnabled) {
      particlesEnabled = true;
      particlesBtn.setAttribute("aria-pressed", "true");
      particlesBtn.className = "btn btn-sm btn-primary";
    }

    const arcs = [];
    const guestPrisms = scene.prisms.filter((p) => p.kind === "qemu" || p.kind === "lxc");
    const islands = scene.islands;

    if (islands.length >= 2 && guestPrisms.length > 0) {
      const vm100 =
        scene.prismsById.get("qemu/100") ||
        guestPrisms.find((p) => p.node === islands[0].node) ||
        guestPrisms[0];
      const targetIsl = islands.find((i) => i.node !== vm100.node) || islands[1];
      if (vm100 && targetIsl) {
        arcs.push({
          id: "demo:migrate",
          kind: "migration",
          label: `qmigrate ${vm100.shortLabel} → ${targetIsl.node}`,
          sourcePrismId: vm100.id,
          targetPrismId: null,
          targetNode: targetIsl.node,
          color: "#22d3ee",
          glowColor: "rgba(34, 211, 238, 0.65)",
        });
      }

      const ct200 =
        scene.prismsById.get("lxc/200") ||
        guestPrisms.find((p) => p.id !== vm100?.id && p.node === islands[0].node) ||
        guestPrisms[1];
      if (ct200) {
        const replTarget = islands.find((i) => i.node !== ct200.node);
        if (replTarget) {
          arcs.push({
            id: "demo:replication",
            kind: "replication",
            label: `zfssync ${ct200.shortLabel} → ${replTarget.node}`,
            sourcePrismId: ct200.id,
            targetPrismId: null,
            targetNode: replTarget.node,
            color: "#38bdf8",
            glowColor: "rgba(56, 189, 248, 0.65)",
          });
        }
      }
    }

    // Also include a glowing vzdump backup arc to storage
    const backupGuest =
      scene.prismsById.get("qemu/101") ||
      guestPrisms.find((p) => p.status === "running") ||
      guestPrisms[0];
    if (backupGuest) {
      const stTarget =
        scene.prismsById.get(`storage/${backupGuest.node}/pbs-backup`) ||
        scene.prisms.find(
          (p) =>
            p.kind === "storage" &&
            p.node === backupGuest.node &&
            String(p.entity?.content || "").includes("backup")
        ) ||
        scene.prisms.find((p) => p.kind === "storage" && p.node === backupGuest.node);
      if (stTarget) {
        arcs.push({
          id: "demo:backup",
          kind: "backup",
          label: `vzdump ${backupGuest.shortLabel} → ${stTarget.storage}`,
          sourcePrismId: backupGuest.id,
          targetPrismId: stTarget.id,
          targetNode: stTarget.node,
          color: "#f59e0b",
          glowColor: "rgba(245, 158, 11, 0.65)",
        });
      }
    }

    demoPulseArcs = arcs;
    const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
    demoPulseUntilMs = nowMs + DEMO_PULSE_DURATION_MS;

    // Ignite luminescence impulse across scene prisms
    for (const [id, anim] of animStates.entries()) {
      const involved = arcs.some((a) => a.sourcePrismId === id || a.targetPrismId === id);
      anim.glow = involved ? 1.0 : Math.max(anim.glow, 0.55);
    }

    dirty = true;
    wakeLoop();
    showToast(`Triggered ${arcs.length} 3D Migration / Replication / Backup energy arc(s)`, "info");
  }

  // ---------------------------------------------------------------------------
  // Floating HUD & Click Quick Inspector (Zero DOM Churn, XSS-Safe)
  // ---------------------------------------------------------------------------

  function updateHoverHud(prism, clientLocalX, clientLocalY) {
    if (!prism) {
      if (!hudEl.hidden) hudEl.hidden = true;
      lastHudSig = "";
      return;
    }

    const anim = animStates.get(prism.id);
    const glowPct = Math.round((anim?.glow || 0) * 100);
    const sig = `${prism.id}|${metricMode}|${prism.status}|${prism.metric?.formattedValue}|${glowPct}`;
    if (sig !== lastHudSig) {
      lastHudSig = sig;
      hudTitleEl.textContent =
        prism.kind === "storage"
          ? `Storage ${prism.storage}`
          : `${prism.shortLabel} · ${prism.name}`;
      hudBadgeEl.textContent = prism.template ? "template" : prism.status;
      hudBadgeEl.className =
        prism.status === "running" || prism.status === "available"
          ? "badge badge-ok"
          : prism.template
            ? "badge badge-muted"
            : "badge";
      hudNodeEl.textContent = `${
        prism.clusterName ? `Cluster: ${prism.clusterName} · ` : ""
      }Island: ${prism.node} · ${
        prism.kind === "lxc"
          ? "Octagonal LXC Prism"
          : prism.kind === "storage"
            ? "Basalt Storage Monolith"
            : "Hexagonal QEMU Prism"
      }`;
      hudMetricEl.textContent = `${METRIC_MODES.find((m) => m.id === metricMode)?.shortLabel || "Metric"}: ${prism.metric?.formattedValue || "—"}`;
      if (prism.kind === "storage") {
        hudStatsEl.textContent = `Plugin: ${prism.entity?.plugintype || "dir"} · ${prism.entity?.shared ? "Shared" : "Local"}`;
        hudIoEl.textContent = `Luminescence impulse: ${glowPct}%`;
        hudHintEl.textContent = "Click prism to inspect or browse content";
      } else {
        const g = prism.entity || {};
        hudStatsEl.textContent = `CPU ${g.status === "running" ? formatPct(g.cpu) : "—"} (${g.maxcpu || 0} vCPU) · RAM ${formatBytes(g.mem)} / ${formatBytes(g.maxmem)}`;
        hudIoEl.textContent = `I/O ${formatRate(prism.metric?.totalIoBps || 0)} · Glow ${glowPct}%`;
        hudHintEl.textContent = prism.draggable
          ? "Click to inspect · Drag onto another Node Island to Migrate"
          : "Click prism to inspect";
      }
    }

    hudEl.hidden = false;
    const hudW = Math.min(280, Math.max(190, hudEl.offsetWidth || 240));
    const hudH = Math.max(96, hudEl.offsetHeight || 124);
    const pad = 12;
    let x = clientLocalX + 16;
    let y = clientLocalY - hudH * 0.4;
    if (x + hudW + pad > viewportW) {
      x = Math.max(pad, clientLocalX - hudW - 16);
    }
    y = clamp(y, pad, Math.max(pad, viewportH - hudH - pad));
    hudEl.style.transform = `translate3d(${Math.round(x)}px, ${Math.round(y)}px, 0)`;
  }

  function renderInspector(prism) {
    if (!prism) {
      inspectorEl.hidden = true;
      lastInspectorSig = "";
      return;
    }

    const sig = `${prism.id}|${prism.status}|${prism.node}|${prism.metric?.formattedValue}`;
    if (sig === lastInspectorSig && !inspectorEl.hidden) {
      return;
    }
    lastInspectorSig = sig;
    clear(inspectorEl);

    const closeBtn = el("button", {
      type: "button",
      className: "icon-btn",
      "aria-label": "Close 3D inspector",
      text: "✕",
      onClick: () => {
        selectedPrismId = null;
        inspectorEl.hidden = true;
        dirty = true;
        wakeLoop();
      },
    });

    if (prism.kind === "storage") {
      const st = prism.entity || {};
      const pct = st.maxdisk ? st.disk / st.maxdisk : 0;
      const targetId = prism.rawId || prism.id;
      const jumpStorage = (tab) => {
        if (prism.clusterId && typeof onJumpToClusterResource === "function") {
          onJumpToClusterResource(prism.clusterId, targetId, tab);
        } else {
          selectResource(targetId, tab);
        }
      };
      inspectorEl.append(
        el(
          "div",
          { className: "prism-inspector-head" },
          el(
            "div",
            { className: "prism-inspector-title-wrap" },
            el("strong", { text: `Storage ${st.storage}` }),
            prism.clusterName ? badge(prism.clusterName, "warn") : null,
            badge(st.plugintype || "dir", "info"),
            st.shared ? badge("Shared", "ok") : badge("Local")
          ),
          closeBtn
        ),
        el("div", {
          className: "prism-inspector-meta mono muted",
          text: `Node ${st.node} · ${formatBytes(st.disk)} / ${formatBytes(st.maxdisk)} (${formatPct(pct)})`,
        }),
        el(
          "div",
          { className: "prism-inspector-actions" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            dataset: { prismInspectorAction: "jump" },
            text: prism.clusterId ? "Switch & Browse" : "Browse Content",
            onClick: () => jumpStorage("content"),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Storage Summary",
            onClick: () => jumpStorage("summary"),
          })
        )
      );
      inspectorEl.hidden = false;
      return;
    }

    const g = prism.entity || {};
    const isRunning = g.status === "running" && !g.template;
    const isTemplate = Boolean(g.template);
    const isGalaxyForeign = Boolean(prism.clusterId && scope === "galaxy");

    const powerBtn = isGalaxyForeign
      ? null
      : el("button", {
          type: "button",
          className: `btn btn-sm ${isRunning ? "btn-danger" : "btn-primary"}`,
          dataset: { prismInspectorAction: "power" },
          disabled: isTemplate,
          text: isRunning ? "Stop" : "Start",
          onClick: async () => {
            powerBtn.disabled = true;
            try {
              await runGuestPower(g, isRunning ? "stop" : "start");
            } finally {
              powerBtn.disabled = isTemplate;
            }
          },
        });

    const jumpBtn = el("button", {
      type: "button",
      className: `btn btn-sm ${isGalaxyForeign ? "btn-primary" : "btn-secondary"}`,
      dataset: { prismInspectorAction: "jump" },
      text: isGalaxyForeign ? `Switch to ${prism.clusterId} & Inspect` : "Jump to Guest",
      onClick: () => {
        const targetId = prism.rawId || g.id;
        if (prism.clusterId && typeof onJumpToClusterResource === "function") {
          onJumpToClusterResource(prism.clusterId, targetId, "summary");
        } else {
          selectResource(targetId, "summary");
        }
      },
    });

    const pipBtn = isGalaxyForeign
      ? null
      : el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          dataset: { prismInspectorAction: "pip" },
          disabled: isTemplate,
          title: "Launch Floating Picture-in-Picture Console over the 3D Matrix",
          text: "⧉ Open Floating PiP Console",
          onClick: () => {
            openFloatingPipConsole(g);
          },
        });

    const migrateBtn =
      !isGalaxyForeign && scene && scene.islands.length >= 2
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { prismInspectorAction: "migrate" },
            text: "Migrate...",
            onClick: () => openMigrateGuestModal(g),
          })
        : null;

    inspectorEl.append(
      el(
        "div",
        { className: "prism-inspector-head" },
        el(
          "div",
          { className: "prism-inspector-title-wrap" },
          el("strong", { text: `${prism.shortLabel} (${prism.name})` }),
          prism.clusterName ? badge(prism.clusterName, "warn") : null,
          statusBadge(g.status, { template: isTemplate }),
          badge(g.node, "info")
        ),
        closeBtn
      ),
      el("div", {
        className: "prism-inspector-meta mono muted",
        text: `CPU ${isRunning ? formatPct(g.cpu) : "—"} (${g.maxcpu || 0} vCPU) · RAM ${formatBytes(g.mem)} / ${formatBytes(g.maxmem)}`,
      }),
      el("div", {
        className: "prism-inspector-meta mono muted",
        text: `Live I/O: ${formatRate(prism.metric?.totalIoBps || 0)} · Active: ${prism.metric?.formattedValue || "—"}`,
      }),
      el("div", { className: "prism-inspector-actions" }, powerBtn, jumpBtn, pipBtn, migrateBtn)
    );
    inspectorEl.hidden = false;
  }

  // ---------------------------------------------------------------------------
  // Canvas Rendering Engine (60 FPS, Painter's Depth Sort, HiDPI)
  // ---------------------------------------------------------------------------

  function resizeCanvas() {
    if (destroyed) return;
    const rect = stageEl.getBoundingClientRect();
    const w = Math.max(240, Math.floor(rect.width || stageEl.clientWidth || 800));
    const h = Math.max(220, Math.floor(rect.height || stageEl.clientHeight || (compact ? 340 : 520)));
    const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);
    viewportW = w;
    viewportH = h;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    if (ctx) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    dirty = true;
    wakeLoop();
  }

  function renderFrame(nowMs) {
    if (!ctx || !scene) return;

    const w = viewportW;
    const h = viewportH;
    const vp = { width: w, height: h };
    const basis = computeCameraBasis(camera);

    // 1. Atmospheric basalt background gradient
    const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
    bgGrad.addColorStop(0, palette.bgTop);
    bgGrad.addColorStop(1, palette.bgBottom);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, w, h);

    // 2. Subtle perspective floor grid on basalt sea plane (y = -32)
    ctx.save();
    ctx.strokeStyle = palette.gridLine;
    ctx.lineWidth = 1;
    const gridExtent = scene.gridExtent || 520;
    const gridStep = gridExtent > 800 ? 120 : 80;
    for (let g = -gridExtent; g <= gridExtent; g += gridStep) {
      const a = projectPoint3D({ x: g, y: -32, z: -gridExtent }, camera, vp, basis);
      const b = projectPoint3D({ x: g, y: -32, z: gridExtent }, camera, vp, basis);
      if (a.visible && b.visible) {
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      const c = projectPoint3D({ x: -gridExtent, y: -32, z: g }, camera, vp, basis);
      const d = projectPoint3D({ x: gridExtent, y: -32, z: g }, camera, vp, basis);
      if (c.visible && d.visible) {
        ctx.beginPath();
        ctx.moveTo(c.x, c.y);
        ctx.lineTo(d.x, d.y);
        ctx.stroke();
      }
    }

    // 2b. Galaxy Mode: Distinct Archipelago Sea Perimeter Rings per Cluster
    if (Array.isArray(scene.archipelagos) && scene.archipelagos.length > 0) {
      for (const arch of scene.archipelagos) {
        const ring2d = arch.ringPoly.map((p) =>
          projectPoint3D({ x: p.x, y: -30, z: p.z }, camera, vp, basis)
        );
        if (ring2d.some((pt) => !pt.visible)) continue;
        drawPolygonPath(ctx, ring2d);
        ctx.fillStyle = palette.isLight ? "rgba(56, 189, 248, 0.05)" : "rgba(56, 189, 248, 0.04)";
        ctx.fill();
        ctx.setLineDash([8, 6]);
        ctx.strokeStyle = arch.accent || "#38bdf8";
        ctx.lineWidth = 1.6;
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }
    ctx.restore();

    // 3. Project and depth-sort Node Basalt Island Platforms (back-to-front)
    const projectedIslands = [];
    for (const isl of scene.islands) {
      const centerP = projectPoint3D({ x: isl.cx, y: isl.deckY, z: isl.cz }, camera, vp, basis);
      const deckProj = isl.deckPoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.deckY, z: p.z }, camera, vp, basis)
      );
      const bevelProj = isl.bevelPoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.bevelY, z: p.z }, camera, vp, basis)
      );
      const baseProj = isl.basePoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.baseY, z: p.z }, camera, vp, basis)
      );
      const shadowProj = isl.bevelPoly.map((p) =>
        projectPoint3D({ x: p.x + 10, y: -32, z: p.z + 12 }, camera, vp, basis)
      );

      const skirtPolys = [];
      for (let i = 0; i < deckProj.length; i++) {
        const next = (i + 1) % deckProj.length;
        const quad = [bevelProj[i], bevelProj[next], baseProj[next], baseProj[i]];
        if (signedArea2D(quad) > 0) {
          skirtPolys.push(quad);
        }
      }

      projectedIslands.push({
        island: isl,
        node: isl.node,
        depth: centerP.depth,
        visible: centerP.visible,
        screenX: centerP.x,
        screenY: centerP.y,
        deckPoly: deckProj,
        bevelPoly: bevelProj,
        basePoly: baseProj,
        shadowPoly: shadowProj,
        skirtPolys,
      });
    }

    lastProjectedIslands = projectedIslands;

    // Sort back-to-front (largest depth drawn first)
    const islandsBackToFront = projectedIslands.slice().sort((a, b) => b.depth - a.depth);
    const draggingMigrate = Boolean(prismDragCandidate && prismDragCandidate.active);

    for (const pi of islandsBackToFront) {
      if (!pi.visible) continue;
      const isl = pi.island;

      // Ambient shadow polygon
      drawPolygonPath(ctx, pi.shadowPoly);
      ctx.fillStyle = palette.shadow;
      ctx.fill();

      // Chiseled basalt cliff skirt facets (front-facing quads shaded by directional normal)
      const nVerts = isl.deckPoly.length;
      const skirtFaces = [];
      for (let i = 0; i < nVerts; i++) {
        const next = (i + 1) % nVerts;
        const quad = [pi.bevelPoly[i], pi.bevelPoly[next], pi.basePoly[next], pi.basePoly[i]];
        const area = signedArea2D(quad);
        if (area <= 0) continue;
        const v0 = isl.bevelPoly[i];
        const v1 = isl.bevelPoly[next];
        const ex = v1.x - v0.x;
        const ez = v1.z - v0.z;
        const faceN = normalize3({ x: ez, y: -0.22, z: -ex });
        const shade = clamp(dot3(faceN, LIGHT_DIR) * 0.55 + 0.45, 0.12, 1);
        const faceDepth =
          (pi.bevelPoly[i].depth + pi.bevelPoly[next].depth + pi.basePoly[i].depth + pi.basePoly[next].depth) *
          0.25;
        skirtFaces.push({ quad, shade, faceDepth });
      }
      skirtFaces.sort((a, b) => b.faceDepth - a.faceDepth);
      for (const f of skirtFaces) {
        drawPolygonPath(ctx, f.quad);
        ctx.fillStyle = rgbMix(palette.islandSkirtDark, palette.islandSkirtLight, f.shade);
        ctx.fill();
        ctx.strokeStyle = "rgba(0, 0, 0, 0.22)";
        ctx.lineWidth = 0.8;
        ctx.stroke();
      }

      // Upper chiseled bevel band
      for (let i = 0; i < nVerts; i++) {
        const next = (i + 1) % nVerts;
        const quad = [pi.deckPoly[i], pi.deckPoly[next], pi.bevelPoly[next], pi.bevelPoly[i]];
        if (signedArea2D(quad) <= 0) continue;
        drawPolygonPath(ctx, quad);
        ctx.fillStyle = palette.islandBevel;
        ctx.fill();
      }

      // Island top deck
      drawPolygonPath(ctx, pi.deckPoly);
      ctx.fillStyle = palette.islandDeck;
      ctx.fill();

      // Highlight valid 3D Drag-to-Migrate target island
      const isValidDropTarget =
        draggingMigrate && isl.node !== prismDragCandidate.prism.node;
      const isHoveredDropTarget =
        isValidDropTarget && prismDragCandidate.hoverTargetNode === isl.node;

      ctx.strokeStyle = isHoveredDropTarget
        ? "#22c55e"
        : isValidDropTarget
          ? "rgba(56, 189, 248, 0.88)"
          : palette.islandDeckStroke;
      ctx.lineWidth = isHoveredDropTarget ? 3.2 : isValidDropTarget ? 2.2 : 1.3;
      ctx.stroke();

      if (isHoveredDropTarget) {
        ctx.fillStyle = "rgba(34, 197, 94, 0.14)";
        ctx.fill();
      }

      // Subtle inner basalt circuit ring on deck
      const innerRing = generatePolygonXZ(isl.cx, isl.cz, isl.radius * 0.68, 8, Math.PI / 8, true).map(
        (p) => projectPoint3D({ x: p.x, y: isl.deckY + 0.5, z: p.z }, camera, vp, basis)
      );
      drawPolygonPath(ctx, innerRing);
      ctx.strokeStyle = palette.islandCircuit;
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    // 4. Project and depth-sort ALL 3D Basalt Prism Columns back-to-front
    const projectedPrisms = [];
    for (const p of scene.prisms) {
      const anim = animStates.get(p.id);
      const height = anim ? anim.currentHeight : p.metric.targetHeight;
      const glow = anim ? anim.glow : 0;

      const baseXZ = generatePolygonXZ(p.x, p.z, p.radius, p.sides, p.rotationRad, false);
      const topXZ = generatePolygonXZ(p.x, p.z, p.radius * 0.92, p.sides, p.rotationRad, false);
      const baseProj = baseXZ.map((pt) => projectPoint3D({ x: pt.x, y: 0, z: pt.z }, camera, vp, basis));
      const topProj = topXZ.map((pt) =>
        projectPoint3D({ x: pt.x, y: height, z: pt.z }, camera, vp, basis)
      );
      const centerP = projectPoint3D({ x: p.x, y: height * 0.5, z: p.z }, camera, vp, basis);
      const topCenterP = projectPoint3D({ x: p.x, y: height, z: p.z }, camera, vp, basis);

      let minX = Infinity;
      let minY = Infinity;
      let maxX = -Infinity;
      let maxY = -Infinity;
      for (const pt of baseProj) {
        if (pt.x < minX) minX = pt.x;
        if (pt.y < minY) minY = pt.y;
        if (pt.x > maxX) maxX = pt.x;
        if (pt.y > maxY) maxY = pt.y;
      }
      for (const pt of topProj) {
        if (pt.x < minX) minX = pt.x;
        if (pt.y < minY) minY = pt.y;
        if (pt.x > maxX) maxX = pt.x;
        if (pt.y > maxY) maxY = pt.y;
      }

      const sidePolys = [];
      const sideFaceMeta = [];
      for (let i = 0; i < p.sides; i++) {
        const next = (i + 1) % p.sides;
        const quad = [topProj[i], topProj[next], baseProj[next], baseProj[i]];
        if (signedArea2D(quad) <= 0) continue;
        const v0 = baseXZ[i];
        const v1 = baseXZ[next];
        const ex = v1.x - v0.x;
        const ez = v1.z - v0.z;
        const n3 = normalize3({ x: ez, y: 0.16, z: -ex });
        const shade = clamp(dot3(n3, LIGHT_DIR) * 0.58 + 0.42, 0.1, 1);
        sidePolys.push(quad);
        sideFaceMeta.push({ quad, shade });
      }

      projectedPrisms.push({
        id: p.id,
        prism: p,
        kind: p.kind,
        node: p.node,
        vmid: p.vmid,
        depth: centerP.depth,
        visible: centerP.visible,
        height,
        glow,
        screenX: centerP.x,
        screenY: centerP.y,
        topCenterX: topCenterP.x,
        topCenterY: topCenterP.y,
        scale: topCenterP.scale,
        basePoly: baseProj,
        topPoly: topProj,
        sidePolys,
        sideFaceMeta,
        bbox: { minX, minY, maxX, maxY },
      });
    }

    lastProjectedPrisms = projectedPrisms;

    // Painter's sort back-to-front (largest depth first)
    const prismsBackToFront = projectedPrisms.slice().sort((a, b) => b.depth - a.depth);
    for (const pp of prismsBackToFront) {
      if (!pp.visible) continue;
      const p = pp.prism;
      const accent = getPrismAccentColors(p, metricMode, palette.isLight);
      const isHovered = hoveredPrismId === p.id;
      const isSelected = selectedPrismId === p.id;
      const isDragged = draggingMigrate && prismDragCandidate.prism.id === p.id;
      const isActive = p.kind === "storage" || (p.status === "running" && !p.template);
      const sideDark = isActive ? palette.prismSideDark : palette.stoppedSideDark;
      const sideLight = isActive ? palette.prismSideLight : palette.stoppedSideLight;

      // Subtle base pedestal shadow/ring
      drawPolygonPath(ctx, pp.basePoly);
      ctx.fillStyle = "rgba(0, 0, 0, 0.28)";
      ctx.fill();
      if (isSelected || isHovered || isDragged) {
        ctx.strokeStyle = isDragged ? "#f59e0b" : accent.rim;
        ctx.lineWidth = isSelected || isDragged ? 2.2 : 1.4;
        ctx.stroke();
      }

      // Extruded Basalt side faces
      for (const face of pp.sideFaceMeta) {
        drawPolygonPath(ctx, face.quad);
        ctx.fillStyle = rgbMix(sideDark, sideLight, face.shade);
        ctx.fill();

        // Subtle luminescence wash creeping down upper bevel walls when glowing
        if (pp.glow > 0.04 && isActive) {
          const [gr, gg, gb] = accent.glow;
          ctx.fillStyle = `rgba(${gr}, ${gg}, ${gb}, ${(pp.glow * 0.22).toFixed(3)})`;
          ctx.fill();
        }

        ctx.strokeStyle = palette.isLight ? "rgba(15, 23, 42, 0.16)" : "rgba(0, 0, 0, 0.34)";
        ctx.lineWidth = 0.75;
        ctx.stroke();
      }

      // Impulse Luminescence radial halo around glowing top-cap (fast software/GPU safe)
      const visualGlow = Math.max(pp.glow, isHovered || isSelected ? 0.45 : 0);
      if (visualGlow > 0.03 && isActive) {
        const [gr, gg, gb] = accent.glow;
        const haloR = Math.max(14, p.radius * pp.scale * (1.45 + visualGlow * 1.15));
        const grad = ctx.createRadialGradient(
          pp.topCenterX,
          pp.topCenterY,
          2,
          pp.topCenterX,
          pp.topCenterY,
          haloR
        );
        grad.addColorStop(0, `rgba(${gr}, ${gg}, ${gb}, ${(visualGlow * 0.52).toFixed(3)})`);
        grad.addColorStop(0.6, `rgba(${gr}, ${gg}, ${gb}, ${(visualGlow * 0.18).toFixed(3)})`);
        grad.addColorStop(1, `rgba(${gr}, ${gg}, ${gb}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(pp.topCenterX, pp.topCenterY, haloR, 0, Math.PI * 2);
        ctx.fill();
      }

      // Glowing Top-Cap Polygon
      drawPolygonPath(ctx, pp.topPoly);
      ctx.fillStyle = accent.cap;
      ctx.fill();
      if (visualGlow > 0.05) {
        const [gr, gg, gb] = accent.glow;
        ctx.strokeStyle = `rgba(${gr}, ${gg}, ${gb}, ${clamp(0.45 + visualGlow * 0.55, 0, 1).toFixed(3)})`;
        ctx.lineWidth = isSelected || isHovered ? 2.4 : 1.7;
      } else {
        ctx.strokeStyle = accent.rim;
        ctx.lineWidth = 1.0;
      }
      ctx.stroke();

      // Compact crisp canvas label pill above prism cap
      if (pp.scale >= 0.48) {
        const text = p.kind === "storage" ? p.storage : String(p.vmid);
        ctx.font = `600 ${Math.round(clamp(10 * pp.scale + 2, 9, 12))}px ui-monospace, SFMono-Regular, Menlo, monospace`;
        const tw = ctx.measureText(text).width;
        const padX = 5;
        const bh = 15;
        const bx = pp.topCenterX - tw * 0.5 - padX;
        const by = pp.topCenterY - bh - 5;

        ctx.fillStyle = palette.labelBg;
        ctx.strokeStyle = isSelected || isHovered ? accent.rim : palette.labelBorder;
        ctx.lineWidth = isSelected || isHovered ? 1.3 : 0.8;
        ctx.beginPath();
        ctx.roundRect?.(bx, by, tw + padX * 2, bh, 4);
        if (!ctx.roundRect) {
          ctx.rect(bx, by, tw + padX * 2, bh);
        }
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = palette.labelText;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(text, pp.topCenterX, by + bh * 0.5 + 0.5);
      }
    }

    // 5. Node Basalt Island Nameplates (drawn crisp over front deck edge)
    for (const pi of islandsBackToFront) {
      if (!pi.visible) continue;
      const isl = pi.island;
      const nObj = isl.entity || {};
      const frontPt = projectPoint3D(
        { x: isl.cx, y: isl.baseY - 4, z: isl.cz + isl.radius * 0.96 },
        camera,
        vp,
        basis
      );
      if (!frontPt.visible) continue;

      const memRatio = nObj.maxmem ? (Number(nObj.mem) || 0) / Number(nObj.maxmem) : 0;
      const title = isl.node;
      const sub = `${nObj.status || "online"} · CPU ${formatPct(nObj.cpu)} · RAM ${formatPct(memRatio)}`;

      ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
      const titleW = ctx.measureText(title).width;
      ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      const subW = ctx.measureText(sub).width;
      const boxW = Math.max(titleW + 24, subW + 18);
      const boxH = 34;
      const bx = clamp(frontPt.x - boxW * 0.5, 8, Math.max(8, w - boxW - 8));
      const by = clamp(frontPt.y - 6, 8, Math.max(8, h - boxH - 8));

      ctx.fillStyle = palette.nodeLabelBg;
      ctx.strokeStyle =
        draggingMigrate && prismDragCandidate.hoverTargetNode === isl.node
          ? "#22c55e"
          : palette.islandDeckStroke;
      ctx.lineWidth = draggingMigrate && prismDragCandidate.hoverTargetNode === isl.node ? 2 : 1;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(bx, by, boxW, boxH, 6);
      else ctx.rect(bx, by, boxW, boxH);
      ctx.fill();
      ctx.stroke();

      // Status dot
      ctx.fillStyle = nObj.status === "online" ? "#22c55e" : "#f85149";
      ctx.beginPath();
      ctx.arc(bx + 11, by + 11, 3.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = palette.nodeLabelText;
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
      ctx.fillText(title, bx + 19, by + 11.5);

      ctx.fillStyle = palette.nodeSubText;
      ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillText(sub, bx + 9, by + 25);
    }

    // 5b. Galaxy Mode: Floating Cluster Archipelago Header Badges
    if (Array.isArray(scene.archipelagos) && scene.archipelagos.length > 0) {
      for (const arch of scene.archipelagos) {
        const anchor = projectPoint3D(
          { x: arch.cx, y: 126, z: arch.cz - arch.radius * 0.42 },
          camera,
          vp,
          basis
        );
        if (!anchor.visible) continue;
        const badgeTitle = `${arch.clusterName} (${arch.clusterId})`;
        const badgeSub = `${arch.nodeCount}N · ${arch.guestCount}G · ${
          arch.online ? (arch.quorate ? "Quorate" : "Degraded") : "Offline"
        }`;
        ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
        const tw = ctx.measureText(badgeTitle).width;
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        const sw = ctx.measureText(badgeSub).width;
        const bw = Math.max(tw + 28, sw + 22);
        const bh = 36;
        const bx = clamp(anchor.x - bw * 0.5, 8, Math.max(8, w - bw - 8));
        const by = clamp(anchor.y - bh * 0.5, 8, Math.max(8, h - bh - 8));

        ctx.fillStyle = palette.nodeLabelBg;
        ctx.strokeStyle = arch.accent || "#38bdf8";
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(bx, by, bw, bh, 7);
        else ctx.rect(bx, by, bw, bh);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = arch.online ? (arch.quorate ? "#22c55e" : "#f59e0b") : "#f85149";
        ctx.beginPath();
        ctx.arc(bx + 12, by + 12, 4, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = palette.nodeLabelText;
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
        ctx.fillText(badgeTitle, bx + 22, by + 12.5);

        ctx.fillStyle = palette.nodeSubText;
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillText(badgeSub, bx + 10, by + 26.5);
      }
    }

    // 6. 3D Parabolic Particle Energy Arcs (Live UPID Tasks + Demo Pulse)
    const activeArcs = collectActiveArcs(nowMs);
    lastActiveArcs = activeArcs;

    if (particlesEnabled && activeArcs.length > 0) {
      for (let arcIdx = 0; arcIdx < activeArcs.length; arcIdx++) {
        const arc = activeArcs[arcIdx];
        const srcPrism = scene.prismsById.get(arc.sourcePrismId);
        if (!srcPrism) continue;
        const srcAnim = animStates.get(srcPrism.id);
        const srcY = (srcAnim ? srcAnim.currentHeight : srcPrism.metric.targetHeight) + 4;
        const srcPt = { x: srcPrism.x, y: srcY, z: srcPrism.z };

        let dstPt = null;
        if (arc.targetPrismId && scene.prismsById.has(arc.targetPrismId)) {
          const dp = scene.prismsById.get(arc.targetPrismId);
          const dAnim = animStates.get(dp.id);
          dstPt = { x: dp.x, y: (dAnim ? dAnim.currentHeight : dp.metric.targetHeight) + 4, z: dp.z };
        } else if (arc.targetNode && scene.islandsByNode.has(arc.targetNode)) {
          const ti = scene.islandsByNode.get(arc.targetNode);
          dstPt = { x: ti.cx, y: 18, z: ti.cz };
        }
        if (!dstPt) continue;

        const distXZ = Math.hypot(dstPt.x - srcPt.x, dstPt.z - srcPt.z);
        const apexLift = clamp(54 + distXZ * 0.34, 62, 165);
        const segments = 24;

        // Parabolic glowing ribbon
        ctx.save();
        ctx.beginPath();
        let started = false;
        for (let s = 0; s <= segments; s++) {
          const pt3 = sampleParabolicArc3D(srcPt, dstPt, s / segments, apexLift);
          const p2 = projectPoint3D(pt3, camera, vp, basis);
          if (!p2.visible) continue;
          if (!started) {
            ctx.moveTo(p2.x, p2.y);
            started = true;
          } else {
            ctx.lineTo(p2.x, p2.y);
          }
        }
        ctx.strokeStyle = arc.glowColor || "rgba(34, 211, 238, 0.45)";
        ctx.lineWidth = 4.5;
        ctx.stroke();
        ctx.strokeStyle = arc.color || "#22d3ee";
        ctx.lineWidth = 1.6;
        ctx.stroke();

        // Streaming energy particles along the parabolic arc
        const particleCount = 10;
        for (let k = 0; k < particleCount; k++) {
          const t = (particlePhase * 0.45 + k / particleCount + arcIdx * 0.17) % 1;
          const pt3 = sampleParabolicArc3D(srcPt, dstPt, t, apexLift);
          const p2 = projectPoint3D(pt3, camera, vp, basis);
          if (!p2.visible) continue;
          const r = clamp(2.4 + Math.sin(t * Math.PI) * 2.2, 2, 5);
          ctx.fillStyle = arc.glowColor || "rgba(34, 211, 238, 0.5)";
          ctx.beginPath();
          ctx.arc(p2.x, p2.y, r * 2.1, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = "#ffffff";
          ctx.beginPath();
          ctx.arc(p2.x, p2.y, r * 0.8, 0, Math.PI * 2);
          ctx.fill();
        }

        // Mid-arc label pill
        const mid3 = sampleParabolicArc3D(srcPt, dstPt, 0.5, apexLift);
        const mid2 = projectPoint3D(mid3, camera, vp, basis);
        if (mid2.visible) {
          ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
          const lw = ctx.measureText(arc.label).width + 12;
          const lh = 17;
          const lx = clamp(mid2.x - lw * 0.5, 6, Math.max(6, w - lw - 6));
          const ly = clamp(mid2.y - lh - 4, 6, Math.max(6, h - lh - 6));
          ctx.fillStyle = palette.labelBg;
          ctx.strokeStyle = arc.color || "#22d3ee";
          ctx.lineWidth = 1.1;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(lx, ly, lw, lh, 4);
          else ctx.rect(lx, ly, lw, lh);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = palette.labelText;
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(arc.label, lx + lw * 0.5, ly + lh * 0.5 + 0.5);
        }
        ctx.restore();
      }
    }

    // 7. Interactive 3D Drag-to-Migrate Tether Arc
    if (draggingMigrate && prismDragCandidate) {
      const srcProj = projectedPrisms.find((pp) => pp.id === prismDragCandidate.prism.id);
      if (srcProj) {
        const sx = srcProj.topCenterX;
        const sy = srcProj.topCenterY;
        const ex = prismDragCandidate.curX;
        const ey = prismDragCandidate.curY;
        const cxMid = (sx + ex) * 0.5;
        const cyMid = Math.min(sy, ey) - 64;
        const isReady = Boolean(prismDragCandidate.hoverTargetNode);

        ctx.save();
        ctx.setLineDash([6, 5]);
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.quadraticCurveTo(cxMid, cyMid, ex, ey);
        ctx.strokeStyle = isReady ? "#22c55e" : "#f59e0b";
        ctx.lineWidth = 2.6;
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = isReady ? "#22c55e" : "#f59e0b";
        ctx.beginPath();
        ctx.arc(ex, ey, 6, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }
    }

    // Update lightweight status badge only when text changes
    const archPrefix =
      scene.archipelagos && scene.archipelagos.length > 0
        ? `${scene.archipelagos.length}C · `
        : "";
    const nextStatus =
      activeArcs.length > 0 && particlesEnabled
        ? `${archPrefix}${scene.islands.length}N · ${scene.prisms.length}P · ⚡ ${activeArcs.length} Arc${activeArcs.length === 1 ? "" : "s"}`
        : `${archPrefix}${scene.islands.length}N · ${scene.prisms.length}P`;
    if (statusPillEl.textContent !== nextStatus) {
      statusPillEl.textContent = nextStatus;
    }
  }

  function collectActiveArcs(nowMs) {
    if (!particlesEnabled || !scene) return [];
    const nowSec = Math.floor(Date.now() / 1000);
    const liveTaskArcs =
      scope === "galaxy"
        ? []
        : extractTaskEnergyArcs({
            tasks: getTasks(),
            prismsById: scene.prismsById,
            islandsByNode: scene.islandsByNode,
            nowSec,
          });
    if (demoPulseUntilMs > 0 && nowMs < demoPulseUntilMs && demoPulseArcs.length > 0) {
      return [...demoPulseArcs, ...liveTaskArcs];
    }
    if (demoPulseUntilMs > 0 && nowMs >= demoPulseUntilMs) {
      demoPulseUntilMs = 0;
      demoPulseArcs = [];
    }
    return liveTaskArcs;
  }

  // ---------------------------------------------------------------------------
  // Strict RAF Loop, Dirty-Threshold Sleeping & Visibility Pause
  // ---------------------------------------------------------------------------

  function stopRaf() {
    if (rafId !== null && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(rafId);
    }
    rafId = null;
  }

  function wakeLoop() {
    if (destroyed) return;
    if (typeof document !== "undefined" && document.hidden) {
      hiddenPaused = true;
      stopRaf();
      return;
    }
    sleeping = false;
    if (rafId === null && typeof requestAnimationFrame === "function") {
      lastFrameTimeMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      rafId = requestAnimationFrame(tickFrame);
    }
  }

  function tickFrame(nowMs) {
    rafId = null;
    if (destroyed || (typeof document !== "undefined" && document.hidden) || canvas.isConnected === false) {
      hiddenPaused = Boolean(typeof document !== "undefined" && document.hidden);
      stopRaf();
      return;
    }

    const dtMs = Math.max(4, Math.min(64, nowMs - (lastFrameTimeMs || nowMs)));
    lastFrameTimeMs = nowMs;
    const dtFrames = dtMs / 16.6667;

    if (autoRotate && !orbitState && !(prismDragCandidate && prismDragCandidate.active)) {
      camera = clampCamera({ ...camera, yaw: camera.yaw + 0.0032 * dtFrames });
      dirty = true;
    }

    let anyPrismMoving = false;
    for (const anim of animStates.values()) {
      if (stepPrismPhysics(anim, dtFrames)) {
        anyPrismMoving = true;
      }
    }

    const activeArcs = collectActiveArcs(nowMs);
    if (particlesEnabled && activeArcs.length > 0) {
      particlePhase = (particlePhase + dtMs * 0.001) % 1000;
    }

    renderFrame(nowMs);
    frameCount += 1;
    dirty = false;

    const isDragging = Boolean(orbitState || prismDragCandidate);
    const sleepNow = shouldSceneSleep({
      prismsSettled: !anyPrismMoving,
      activeArcCount: particlesEnabled ? activeArcs.length : 0,
      autoRotate,
      isDragging,
      dirty,
    });

    if (sleepNow) {
      sleeping = true;
      stopRaf();
      return;
    }

    sleeping = false;
    rafId = requestAnimationFrame(tickFrame);
  }

  // ---------------------------------------------------------------------------
  // Pointer, Touch Pinch-Zoom, Orbit Camera, Click & 3D Drag-to-Migrate Events
  // ---------------------------------------------------------------------------

  function getCanvasLocalPoint(ev) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: ev.clientX - rect.left,
      y: ev.clientY - rect.top,
    };
  }

  function updateDragBanner() {
    if (!prismDragCandidate || !prismDragCandidate.active) {
      dragBannerEl.hidden = true;
      return;
    }
    const g = prismDragCandidate.prism;
    if (prismDragCandidate.hoverTargetNode) {
      dragBannerEl.textContent = `Drop to Migrate ${g.shortLabel} (${g.name}): ${g.node} → ${prismDragCandidate.hoverTargetNode}`;
      dragBannerEl.className = "prism-drag-banner is-ready";
    } else {
      dragBannerEl.textContent = `Dragging ${g.shortLabel} from ${g.node} — drop onto another Node Basalt Island to open Migrate Wizard`;
      dragBannerEl.className = "prism-drag-banner";
    }
    dragBannerEl.hidden = false;
  }

  function onPointerDown(ev) {
    if (destroyed) return;
    if (ev.pointerType === "mouse" && ev.button !== 0) return;

    const pt = getCanvasLocalPoint(ev);
    activePointers.set(ev.pointerId, pt);
    try {
      canvas.setPointerCapture?.(ev.pointerId);
    } catch {
      // Ignore synthetic/expired pointer capture errors
    }

    // 2-finger touch pinch-zoom
    if (activePointers.size === 2) {
      orbitState = null;
      prismDragCandidate = null;
      updateDragBanner();
      const [a, b] = Array.from(activePointers.values());
      pinchStartDist = Math.max(10, Math.hypot(b.x - a.x, b.y - a.y));
      pinchStartZoom = camera.zoom;
      return;
    }

    const hit = hitTestPrismAtPoint(pt.x, pt.y, lastProjectedPrisms);
    if (hit) {
      prismDragCandidate = {
        pointerId: ev.pointerId,
        prism: hit.prism,
        startX: pt.x,
        startY: pt.y,
        curX: pt.x,
        curY: pt.y,
        active: false,
        hoverTargetNode: null,
      };
      orbitState = null;
    } else {
      orbitState = {
        pointerId: ev.pointerId,
        lastX: pt.x,
        lastY: pt.y,
        moved: false,
      };
      prismDragCandidate = null;
    }
    wakeLoop();
  }

  function onPointerMove(ev) {
    if (destroyed) return;
    const pt = getCanvasLocalPoint(ev);
    if (activePointers.has(ev.pointerId)) {
      activePointers.set(ev.pointerId, pt);
    }

    // 2-finger pinch zoom
    if (activePointers.size === 2 && pinchStartDist > 0) {
      const [a, b] = Array.from(activePointers.values());
      const curDist = Math.max(10, Math.hypot(b.x - a.x, b.y - a.y));
      camera = clampCamera({ ...camera, zoom: pinchStartZoom * (curDist / pinchStartDist) });
      dirty = true;
      wakeLoop();
      return;
    }

    // Prism click vs 3D Drag-to-Migrate
    if (prismDragCandidate && prismDragCandidate.pointerId === ev.pointerId) {
      prismDragCandidate.curX = pt.x;
      prismDragCandidate.curY = pt.y;
      const dist = Math.hypot(pt.x - prismDragCandidate.startX, pt.y - prismDragCandidate.startY);
      if (dist >= DRAG_THRESHOLD_PX) {
        if (prismDragCandidate.prism.draggable) {
          prismDragCandidate.active = true;
          const targetIsl = hitTestNodeIslandAtPoint(pt.x, pt.y, lastProjectedIslands);
          prismDragCandidate.hoverTargetNode =
            targetIsl && targetIsl.node !== prismDragCandidate.prism.node ? targetIsl.node : null;
          hudEl.hidden = true;
          updateDragBanner();
          dirty = true;
          wakeLoop();
        } else {
          // Non-draggable prism (storage/template/single-node): convert drag into smooth camera orbit
          const dx = pt.x - prismDragCandidate.startX;
          const dy = pt.y - prismDragCandidate.startY;
          prismDragCandidate = null;
          orbitState = { pointerId: ev.pointerId, lastX: pt.x, lastY: pt.y, moved: true };
          camera = clampCamera({
            ...camera,
            yaw: camera.yaw - dx * 0.008,
            pitch: camera.pitch + dy * 0.006,
          });
          dirty = true;
          wakeLoop();
        }
      }
      return;
    }

    // Orbit camera drag
    if (orbitState && orbitState.pointerId === ev.pointerId) {
      const dx = pt.x - orbitState.lastX;
      const dy = pt.y - orbitState.lastY;
      orbitState.lastX = pt.x;
      orbitState.lastY = pt.y;
      if (Math.hypot(dx, dy) > 1) {
        orbitState.moved = true;
      }
      camera = clampCamera({
        ...camera,
        yaw: camera.yaw - dx * 0.008,
        pitch: camera.pitch + dy * 0.006,
      });
      hudEl.hidden = true;
      dirty = true;
      wakeLoop();
      return;
    }

    // Passive hover hit-test
    const hit = hitTestPrismAtPoint(pt.x, pt.y, lastProjectedPrisms);
    const nextHoverId = hit ? hit.id : null;
    if (nextHoverId !== hoveredPrismId) {
      hoveredPrismId = nextHoverId;
      canvas.style.cursor = hit ? (hit.prism.draggable ? "grab" : "pointer") : "move";
      dirty = true;
      wakeLoop();
    }
    updateHoverHud(hit ? hit.prism : null, pt.x, pt.y);
  }

  function finishPointer(ev, cancelled = false) {
    activePointers.delete(ev.pointerId);
    if (activePointers.size < 2) {
      pinchStartDist = 0;
    }

    if (prismDragCandidate && prismDragCandidate.pointerId === ev.pointerId) {
      const cand = prismDragCandidate;
      prismDragCandidate = null;
      updateDragBanner();

      if (!cancelled) {
        const pt = getCanvasLocalPoint(ev);
        if (cand.active && cand.prism.draggable) {
          const dropIsl = hitTestNodeIslandAtPoint(pt.x, pt.y, lastProjectedIslands);
          if (dropIsl && dropIsl.node !== cand.prism.node) {
            openMigrateGuestModal(cand.prism.entity, { defaultTargetNode: dropIsl.node });
          } else {
            showToast(
              `Drop ${cand.prism.shortLabel} onto another Node Basalt Island to migrate`,
              "info"
            );
          }
        } else {
          // Click (< DRAG_THRESHOLD_PX): open Quick Inspector
          selectedPrismId = cand.prism.id;
          renderInspector(cand.prism);
        }
      }
      dirty = true;
      wakeLoop();
      return;
    }

    if (orbitState && orbitState.pointerId === ev.pointerId) {
      const wasClick = !cancelled && !orbitState.moved;
      orbitState = null;
      if (wasClick && selectedPrismId) {
        selectedPrismId = null;
        inspectorEl.hidden = true;
        dirty = true;
        wakeLoop();
      }
    }
  }

  function onPointerUp(ev) {
    finishPointer(ev, false);
  }

  function onPointerCancel(ev) {
    finishPointer(ev, true);
  }

  function onPointerLeave() {
    if (!orbitState && !prismDragCandidate) {
      if (hoveredPrismId !== null) {
        hoveredPrismId = null;
        dirty = true;
        wakeLoop();
      }
      hudEl.hidden = true;
    }
  }

  function onWheel(ev) {
    if (destroyed) return;
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.1 : 0.91;
    camera = clampCamera({ ...camera, zoom: camera.zoom * factor });
    dirty = true;
    wakeLoop();
  }

  function onVisibilityChange() {
    if (destroyed) return;
    if (typeof document !== "undefined" && document.hidden) {
      hiddenPaused = true;
      stopRaf();
    } else {
      hiddenPaused = false;
      dirty = true;
      wakeLoop();
    }
  }

  function onThemeChange() {
    if (destroyed) return;
    palette = readCanvasPalette();
    dirty = true;
    wakeLoop();
  }

  function onWindowBlur() {
    if (destroyed) return;
    hoveredPrismId = null;
    hudEl.hidden = true;
    if (orbitState || prismDragCandidate) {
      orbitState = null;
      prismDragCandidate = null;
      activePointers.clear();
      updateDragBanner();
    }
  }

  canvas.addEventListener("pointerdown", onPointerDown);
  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerup", onPointerUp);
  canvas.addEventListener("pointercancel", onPointerCancel);
  canvas.addEventListener("pointerleave", onPointerLeave);
  canvas.addEventListener("wheel", onWheel, { passive: false });

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onVisibilityChange);
  }
  if (typeof window !== "undefined") {
    window.addEventListener("pve-theme-change", onThemeChange);
    window.addEventListener("blur", onWindowBlur);
  }

  let ro = null;
  if (typeof ResizeObserver === "function") {
    ro = new ResizeObserver(() => resizeCanvas());
    ro.observe(stageEl);
  }

  const unsubStore = subscribe((_st, reason) => {
    if (destroyed) return;
    if (scope === "galaxy") {
      if (reason === "theme") {
        palette = readCanvasPalette();
        dirty = true;
        wakeLoop();
      }
      return;
    }
    if (reason === "snapshot" || reason === "diff" || reason === "theme") {
      if (reason === "theme") {
        palette = readCanvasPalette();
      }
      syncSceneFromStore({ injectImpulse: reason !== "theme" });
    }
  });

  // Public controller instance
  const instance = {
    element: rootEl,
    setMetricMode,
    fitScene,
    triggerDemoPulse,
    setGalaxyClusters(nextClusters = []) {
      if (scope !== "galaxy" || destroyed) return;
      currentGalaxyClusters = Array.isArray(nextClusters) ? nextClusters : [];
      syncSceneFromStore({ injectImpulse: true, initialFit: true });
    },
    setNode(nextNodeName) {
      if (scope !== "node" || !nextNodeName || nextNodeName === currentNodeScope) return;
      currentNodeScope = nextNodeName;
      rootEl.dataset.prismNode = nextNodeName;
      syncSceneFromStore({ injectImpulse: false, initialFit: true });
    },
    pause() {
      stopRaf();
    },
    resume() {
      dirty = true;
      wakeLoop();
    },
    update() {
      if (!destroyed && scope !== "galaxy") {
        syncSceneFromStore({ injectImpulse: true });
      }
    },
    getDiagnostics() {
      return {
        scope,
        nodeScope: currentNodeScope,
        destroyed,
        rafActive: rafId !== null,
        sleeping,
        hiddenPaused,
        metricMode,
        autoRotate,
        particlesEnabled,
        frameCount,
        archipelagoCount: scene?.archipelagos?.length || 0,
        archipelagos: (scene?.archipelagos || []).map((a) => ({
          clusterId: a.clusterId,
          clusterName: a.clusterName,
          nodeCount: a.nodeCount,
          guestCount: a.guestCount,
          prismCount: a.prismCount,
        })),
        nodeCount: scene ? scene.islands.length : 0,
        prismCount: scene ? scene.prisms.length : 0,
        activeArcCount: lastActiveArcs.length,
        hoveredPrismId,
        selectedPrismId,
        projectedPrisms: lastProjectedPrisms.map((pp) => ({
          id: pp.id,
          kind: pp.kind,
          node: pp.node,
          vmid: pp.vmid,
          screenX: Math.round(pp.screenX),
          screenY: Math.round(pp.screenY),
          topCenterX: Math.round(pp.topCenterX),
          topCenterY: Math.round(pp.topCenterY),
          height: Number(pp.height.toFixed(1)),
          glow: Number(pp.glow.toFixed(4)),
        })),
        projectedIslands: lastProjectedIslands.map((pi) => ({
          node: pi.node,
          screenX: Math.round(pi.screenX),
          screenY: Math.round(pi.screenY),
        })),
      };
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      stopRaf();
      demoPulseUntilMs = 0;
      demoPulseArcs = [];
      activePointers.clear();
      orbitState = null;
      prismDragCandidate = null;

      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", onPointerUp);
      canvas.removeEventListener("pointercancel", onPointerCancel);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      canvas.removeEventListener("wheel", onWheel);

      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("pve-theme-change", onThemeChange);
        window.removeEventListener("blur", onWindowBlur);
      }
      if (ro) {
        ro.disconnect();
        ro = null;
      }
      unsubStore();
      mountedInstances.delete(instance);
    },
  };

  mountedInstances.add(instance);
  syncSceneFromStore({ injectImpulse: true, initialFit: true });
  resizeCanvas();
  // Render initial frame immediately so hit-test coordinates & visuals are ready on mount
  renderFrame(typeof performance !== "undefined" ? performance.now() : Date.now());
  wakeLoop();

  return instance;
}

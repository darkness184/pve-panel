/**
 * v0.2.0 — Living Stellar Cosmos 3D Engine (with Basalt Cyber-Grid Lens).
 *
 * Pure zero-dependency WebGL2 HDR-style accelerated renderer with full High-FX
 * HTML5 Canvas2D fallback (zero npm/library/CDN, zero DOM churn on animation
 * frames, 100% XSS-safe DOM overlays with zero innerHTML):
 *
 * - Default Lens: Living Stellar Cosmos (`cosmos`) + Basalt Cyber-Grid (`basalt`) switcher
 * - Deep-space spectral starfield, FBM volumetric nebula clouds, and galactic cluster rings
 * - Node Reactor Suns driven by live CPU load + thermal °C / wattage host sensors
 * - Orbiting QEMU VM starships & LXC container satellites on Keplerian rings
 * - VM Snapshot Moonlets orbiting guests with snapshots
 * - Stopped guests rendered as tumbling outer-belt silicate Asteroids
 * - Storage Capacity Arcs around each Node Sun + Storage Relay nodes
 * - Live Disk+Net I/O plasma beams + UPID/Demo Migration/Replication/Backup hyper-beams
 * - Inertial Orbit, Right/Middle/Shift+Left/2-Finger-Touch Pan, Wheel Zoom-to-Cursor
 * - Context menu suppressed ONLY on right-drag; stationary right-click opens Radial Actions Menu
 * - Double-click / Enter Fly-To Target Lock with live Target Lock HUD & Esc/Reset unlock
 * - Native Fullscreen with automatic CSS Theater Fullscreen fallback & `H` HUD toggle
 * - Strict RAF, WebGL2 GPU buffer/shader/VAO, ResizeObserver & listener cleanup on unmount & visibilitychange
 */

import { getAdvisorGuestDetails } from "../lib/advisor.js";
import {
  badge,
  clear,
  el,
  formatBytes,
  formatPct,
  formatRate,
  statusBadge,
} from "../lib/dom.js";
import { subscribeLocale, t } from "../lib/i18n.js";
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
import { isEditableTarget } from "./palette.js";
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
const CAMERA_INERTIA_DAMPING = 0.86;
const CAMERA_SETTLE_EPS = 1e-4;
const DEMO_PULSE_DURATION_MS = 4800;

export const LENS_MODES = Object.freeze([
  Object.freeze({
    id: "cosmos",
    labelKey: "prism.lensCosmos",
    fallbackLabel: "✦ Stellar Cosmos",
  }),
  Object.freeze({
    id: "basalt",
    labelKey: "prism.lensBasalt",
    fallbackLabel: "⬡ Basalt Cyber-Grid",
  }),
]);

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
const ARCHIPELAGO_ACCENTS = ["#e57000", "#38bdf8", "#a855f7", "#22c55e", "#f59e0b", "#ec4899"];
const DEFAULT_GALAXY_PARTICLE_COUNT = 10400;
const SPIRAL_GALAXY_CACHE = new Map();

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

function hashSeed(str) {
  let h = 2166136261 >>> 0;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h;
}

function seededRand(seed) {
  let s = (Number(seed) || 1) >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let tVal = Math.imul(s ^ (s >>> 15), 1 | s);
    tVal = (tVal + Math.imul(tVal ^ (tVal >>> 7), 61 | tVal)) ^ tVal;
    return ((tVal ^ (tVal >>> 14)) >>> 0) / 4294967296;
  };
}

function safeT(key, fallback) {
  try {
    const val = t(key);
    return val && val !== key ? val : fallback;
  } catch {
    return fallback;
  }
}

// =============================================================================
// 1. Pure Exported 3D Projection, Camera Physics, Geometry & Cosmos Scene Math
// =============================================================================

export function createDefaultCamera(overrides = {}) {
  return clampCamera({
    yaw: -0.62,
    pitch: 0.58,
    zoom: 1.0,
    panX: 0,
    panY: 0,
    targetX: 0,
    targetY: 16,
    targetZ: 0,
    distance: 680,
    ...overrides,
  });
}

export function clampCamera(cam) {
  return {
    yaw: wrapAngleRad(cam?.yaw ?? -0.62),
    pitch: clamp(Number(cam?.pitch ?? 0.58), MIN_PITCH, MAX_PITCH),
    zoom: clamp(Number(cam?.zoom ?? 1.0), MIN_ZOOM, MAX_ZOOM),
    panX: clamp(Number.isFinite(Number(cam?.panX)) ? Number(cam.panX) : 0, -2400, 2400),
    panY: clamp(Number.isFinite(Number(cam?.panY)) ? Number(cam.panY) : 0, -1800, 1800),
    targetX: clamp(Number.isFinite(Number(cam?.targetX)) ? Number(cam.targetX) : 0, -4000, 4000),
    targetY: clamp(Number.isFinite(Number(cam?.targetY)) ? Number(cam.targetY) : 16, -800, 1200),
    targetZ: clamp(Number.isFinite(Number(cam?.targetZ)) ? Number(cam.targetZ) : 0, -4000, 4000),
    distance: clamp(Number(cam?.distance ?? 680), 180, 3400),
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

/**
 * Anchors the 2D screen point under `cursorPt` while zooming `cam.zoom` by `zoomFactor`.
 */
export function zoomCameraAtPoint(cam, viewport, cursorPt, zoomFactor) {
  const c = clampCamera(cam);
  const vw = Math.max(1, Number(viewport?.width) || 800);
  const vh = Math.max(1, Number(viewport?.height) || 500);
  const cx = Number.isFinite(Number(cursorPt?.x)) ? Number(cursorPt.x) : vw * 0.5;
  const cy = Number.isFinite(Number(cursorPt?.y)) ? Number(cursorPt.y) : vh * 0.54;
  const factor = Number.isFinite(Number(zoomFactor)) && Number(zoomFactor) > 0 ? Number(zoomFactor) : 1;
  const nextZoom = clamp(c.zoom * factor, MIN_ZOOM, MAX_ZOOM);
  const ratio = nextZoom / c.zoom;
  const originX = vw * 0.5 + c.panX;
  const originY = vh * 0.54 + c.panY;
  const dx = cx - originX;
  const dy = cy - originY;
  return clampCamera({
    ...c,
    zoom: nextZoom,
    panX: c.panX + dx * (1 - ratio),
    panY: c.panY + dy * (1 - ratio),
  });
}

/**
 * Translates the 3D camera target along the camera right/up plane matching screen drag `(dxPx, dyPx)`.
 */
export function panCameraByScreenDelta(cam, _viewport, dxPx, dyPx) {
  const b = computeCameraBasis(cam);
  const worldPerPx = b.cam.distance / Math.max(120, b.focal);
  const dx = (Number(dxPx) || 0) * worldPerPx;
  const dy = (Number(dyPx) || 0) * worldPerPx;
  return clampCamera({
    ...b.cam,
    targetX: b.cam.targetX - b.right.x * dx + b.up.x * dy,
    targetY: b.cam.targetY - b.right.y * dx + b.up.y * dy,
    targetZ: b.cam.targetZ - b.right.z * dx + b.up.z * dy,
  });
}

/**
 * Advances inertial orbit/pan velocity damping OR smoothly flies & locks onto `lockTargetWorldPt`.
 * Mutates `camState` (`{ camera, velYaw, velPitch, velTargetX, velTargetY, velTargetZ, flyDistance }`)
 * and returns `true` while camera is actively moving.
 */
export function stepCameraPhysics(camState, dtFrames = 1, lockTargetWorldPt = null) {
  if (!camState || !camState.camera) return false;
  const frames = clamp(Number(dtFrames) || 1, 0.25, 3.0);
  let moving = false;

  if (lockTargetWorldPt && Number.isFinite(Number(lockTargetWorldPt.x))) {
    const ease = 1 - Math.pow(0.8, frames);
    const c = camState.camera;
    const tx = Number(lockTargetWorldPt.x) || 0;
    const ty = Number(lockTargetWorldPt.y) || 16;
    const tz = Number(lockTargetWorldPt.z) || 0;
    const targetDist = clamp(Number(camState.flyDistance) || 340, 210, 900);
    const nextX = c.targetX + (tx - c.targetX) * ease;
    const nextY = c.targetY + (ty - c.targetY) * ease;
    const nextZ = c.targetZ + (tz - c.targetZ) * ease;
    const nextPanX = c.panX * (1 - ease);
    const nextPanY = c.panY * (1 - ease);
    const nextDist = c.distance + (targetDist - c.distance) * ease;

    const delta =
      Math.abs(tx - c.targetX) +
      Math.abs(ty - c.targetY) +
      Math.abs(tz - c.targetZ) +
      Math.abs(c.panX) +
      Math.abs(c.panY) +
      Math.abs(targetDist - c.distance);

    camState.camera = clampCamera({
      ...c,
      targetX: delta < 0.25 ? tx : nextX,
      targetY: delta < 0.25 ? ty : nextY,
      targetZ: delta < 0.25 ? tz : nextZ,
      panX: Math.abs(nextPanX) < 0.2 ? 0 : nextPanX,
      panY: Math.abs(nextPanY) < 0.2 ? 0 : nextPanY,
      distance: Math.abs(targetDist - nextDist) < 0.5 ? targetDist : nextDist,
    });
    if (delta >= 0.25) {
      moving = true;
    }
  }

  const damp = Math.pow(CAMERA_INERTIA_DAMPING, frames);
  let velYaw = Number(camState.velYaw) || 0;
  let velPitch = Number(camState.velPitch) || 0;
  let velTX = Number(camState.velTargetX) || 0;
  let velTY = Number(camState.velTargetY) || 0;
  let velTZ = Number(camState.velTargetZ) || 0;

  if (
    Math.abs(velYaw) > CAMERA_SETTLE_EPS ||
    Math.abs(velPitch) > CAMERA_SETTLE_EPS ||
    Math.abs(velTX) > 0.02 ||
    Math.abs(velTY) > 0.02 ||
    Math.abs(velTZ) > 0.02
  ) {
    camState.camera = clampCamera({
      ...camState.camera,
      yaw: camState.camera.yaw + velYaw * frames,
      pitch: camState.camera.pitch + velPitch * frames,
      targetX: lockTargetWorldPt ? camState.camera.targetX : camState.camera.targetX + velTX * frames,
      targetY: lockTargetWorldPt ? camState.camera.targetY : camState.camera.targetY + velTY * frames,
      targetZ: lockTargetWorldPt ? camState.camera.targetZ : camState.camera.targetZ + velTZ * frames,
    });
    velYaw *= damp;
    velPitch *= damp;
    velTX *= damp;
    velTY *= damp;
    velTZ *= damp;
    if (Math.abs(velYaw) <= CAMERA_SETTLE_EPS) velYaw = 0;
    if (Math.abs(velPitch) <= CAMERA_SETTLE_EPS) velPitch = 0;
    if (Math.abs(velTX) <= 0.02) velTX = 0;
    if (Math.abs(velTY) <= 0.02) velTY = 0;
    if (Math.abs(velTZ) <= 0.02) velTZ = 0;
    moving =
      moving ||
      velYaw !== 0 ||
      velPitch !== 0 ||
      velTX !== 0 ||
      velTY !== 0 ||
      velTZ !== 0;
  } else {
    velYaw = 0;
    velPitch = 0;
    velTX = 0;
    velTY = 0;
    velTZ = 0;
  }

  camState.velYaw = velYaw;
  camState.velPitch = velPitch;
  camState.velTargetX = velTX;
  camState.velTargetY = velTY;
  camState.velTargetZ = velTZ;
  return moving;
}

/**
 * Pure policy check: browser context menu is suppressed without opening radial actions
 * ONLY when the right mouse button was dragged past DRAG_THRESHOLD_PX.
 */
export function shouldSuppressContextMenu({ rightButtonDownMoved = false } = {}) {
  return Boolean(rightButtonDownMoved);
}

/**
 * Computes Node Reactor Sun plasma colors & corona pulse parameters from CPU load
 * and Wave 7 Linux sysfs thermal (°C) / wattage (W) sensors.
 */
export function computeReactorSunAppearance(nodeEntity, isLight = false) {
  const cpu = clamp(Number(nodeEntity?.cpu) || 0, 0, 1);
  const sensors = nodeEntity?.sensors && nodeEntity.sensors.available ? nodeEntity.sensors : null;
  const thermalTempC =
    sensors && Number.isFinite(Number(sensors.hottest_celsius))
      ? Number(sensors.hottest_celsius)
      : null;
  const powerWatts =
    sensors && Number.isFinite(Number(sensors.power_watts))
      ? Number(sensors.power_watts)
      : null;

  // Map thermal °C (<70 ok cool star, 70-84 warn amber flare, >=85 critical superheated)
  // or fallback to CPU utilization curve when sensors are absent.
  const effectiveHeat =
    thermalTempC !== null
      ? clamp((thermalTempC - 35) / 55, 0, 1)
      : clamp(cpu * 1.15, 0, 1);

  let heatLevel = "ok";
  let coreRgb = isLight ? [234, 158, 36] : [255, 224, 145];
  let coronaRgb = isLight ? [14, 165, 233] : [56, 189, 248];
  let rimHex = "#7dd3fc";

  if ((thermalTempC !== null && thermalTempC >= 85) || (thermalTempC === null && cpu >= 0.85)) {
    heatLevel = "err";
    coreRgb = [255, 232, 220];
    coronaRgb = [248, 81, 73];
    rimHex = "#fca5a5";
  } else if (
    (thermalTempC !== null && thermalTempC >= 70) ||
    (thermalTempC === null && cpu >= 0.65)
  ) {
    heatLevel = "warn";
    coreRgb = [255, 238, 178];
    coronaRgb = [245, 158, 11];
    rimHex = "#fde68a";
  }

  const coronaScale = 1.25 + effectiveHeat * 0.6 + cpu * 0.25;
  const pulseHz = 0.65 + effectiveHeat * 1.25 + (powerWatts ? clamp(powerWatts / 400, 0, 0.8) : 0);

  return {
    coreRgb,
    coronaRgb,
    rimHex,
    thermalTempC,
    powerWatts,
    effectiveHeat,
    coronaScale,
    pulseHz,
    heatLevel,
  };
}

export function generatePolygonXZ(cx, cz, radius, sides = 6, rotationRad = 0, chisel = false) {
  const count = Math.max(3, Math.floor(Number(sides) || 6));
  const r = Math.max(1, Number(radius) || 10);
  const pts = [];
  for (let i = 0; i < count; i++) {
    const angle = rotationRad + (i * Math.PI * 2) / count;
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

function generateIslandDeckSlots(count, spacing = 46) {
  if (count <= 0) return [];
  const slots = [];
  if (count === 1) {
    slots.push({ x: 0, z: 0 });
    return slots;
  }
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
 * Builds the classic 3D world-space Basalt Matrix scene (`basalt` lens).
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
        y: 0,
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
        y: 0,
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

  const spanX = Math.max(240, cols * islandPitchX);
  const spanZ = Math.max(240, rows * islandPitchZ);
  const fitDistance = clamp(Math.max(spanX, spanZ) * 1.18 + 180, 420, 1250);

  return {
    lens: "basalt",
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos: [],
    reactorSuns: [],
    orbitRings: [],
    storageArcs: [],
    moonlets: [],
    ioBeams: [],
    stars: [],
    nebulae: [],
    maxClusterIoBps,
    fitDistance,
    gridExtent: 520,
    metricMode,
  };
}

/**
 * Multi-Cluster Fleet Galaxy 3D Basalt scene.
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
    lens: "basalt",
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos,
    reactorSuns: [],
    orbitRings: [],
    storageArcs: [],
    moonlets: [],
    ioBeams: [],
    stars: [],
    nebulae: [],
    maxClusterIoBps,
    fitDistance,
    gridExtent: Math.min(2200, Math.ceil(maxExtent / 80) * 80),
    metricMode,
  };
}

function generateCosmicBackground(seedKey = "cosmos") {
  const rng = seededRand(hashSeed(seedKey));
  const spectral = [
    [186, 226, 255],
    [255, 245, 222],
    [255, 214, 165],
    [196, 181, 253],
    [165, 243, 252],
  ];
  const stars = [];
  for (let i = 0; i < 150; i++) {
    stars.push({
      nx: rng(),
      ny: rng(),
      size: 0.65 + rng() * 1.75,
      twinkleSpeed: 0.5 + rng() * 1.8,
      twinklePhase: rng() * Math.PI * 2,
      parallax: 0.15 + rng() * 0.65,
      rgb: spectral[Math.floor(rng() * spectral.length)],
      alpha: 0.35 + rng() * 0.6,
    });
  }
  const nebulae = [
    { nx: 0.22, ny: 0.28, r: 0.42, rgb: [56, 189, 248], alpha: 0.13 },
    { nx: 0.78, ny: 0.34, r: 0.46, rgb: [139, 92, 246], alpha: 0.12 },
    { nx: 0.52, ny: 0.74, r: 0.44, rgb: [245, 158, 11], alpha: 0.08 },
  ];
  return { stars, nebulae };
}

/**
 * Generates a deterministic 3D volumetric logarithmic spiral galaxy particle field
 * (8,000–15,000 particles, default 10,400) in real 3D world coordinates with Gaussian
 * disc thickness, warm luminous core -> cyan/indigo/violet spiral arms, dark dust
 * lanes, outer stellar halo, and differential Keplerian angular velocity (`keplerOmega`).
 *
 * Results are cached by `(seedKey, count, radius)` so per-frame scene rebuilds cost O(1).
 */
export function generateSpiralGalaxyField(
  seedKey = "cosmos",
  { count = DEFAULT_GALAXY_PARTICLE_COUNT, radius = 1280, canvas2dStride = 8 } = {}
) {
  const safeCount = clamp(Math.floor(Number(count) || DEFAULT_GALAXY_PARTICLE_COUNT), 1000, 20000);
  const safeRadius = clamp(Number(radius) || 1280, 420, 3600);
  const stride = clamp(Math.floor(Number(canvas2dStride) || 8), 1, 32);
  const cacheKey = `${seedKey}|${safeCount}|${Math.round(safeRadius)}|${stride}`;
  const cached = SPIRAL_GALAXY_CACHE.get(cacheKey);
  if (cached) {
    return cached;
  }

  const rng = seededRand(hashSeed(`spiral:${cacheKey}`));
  const gauss = () => {
    const u1 = Math.max(1e-6, rng());
    const u2 = rng();
    return Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(Math.PI * 2.0 * u2);
  };

  // Packed per-particle GPU buffer (11 floats per vertex):
  // [0] baseAngle, [1] radialDist, [2] baseY, [3] keplerOmega,
  // [4] r, [5] g, [6] b, [7] alpha,
  // [8] size, [9] isDust (0 or 1), [10] twinklePhase
  const FLOATS_PER_PARTICLE = 11;
  const packed = new Float32Array(safeCount * FLOATS_PER_PARTICLE);

  const coreCutoff = Math.floor(safeCount * 0.18);
  const armCutoff = Math.floor(safeCount * 0.82);
  const dustCutoff = Math.floor(safeCount * 0.92);
  const armCount = 3;
  const yCenterOffset = -28; // slightly below ecliptic plane so Node Reactor Suns float in the heart

  let minY = Infinity;
  let maxY = -Infinity;
  let dustCount = 0;

  for (let i = 0; i < safeCount; i++) {
    const o = i * FLOATS_PER_PARTICLE;
    let baseAngle = 0;
    let radialDist = 0;
    let baseY = yCenterOffset;
    let keplerOmega = 0.03;
    let r = 1.0;
    let g = 0.94;
    let b = 0.82;
    let alpha = 0.65;
    let size = 2.2;
    let isDust = 0;
    const twinklePhase = rng() * Math.PI * 2;

    if (i < coreCutoff) {
      // Warm luminous galactic bulge (18%)
      const u = Math.pow(rng(), 1.85);
      radialDist = u * safeRadius * 0.24;
      baseAngle = rng() * Math.PI * 2;
      const thickness = (1.0 - u * 0.55) * 46;
      baseY = yCenterOffset + clamp(gauss() * thickness, -120, 120);
      keplerOmega = 0.048 / (0.35 + Math.sqrt(Math.max(0.02, radialDist / safeRadius)));

      // Warm ivory -> amber gold transition
      const tCore = clamp(u * 1.15, 0, 1);
      r = 1.0;
      g = 0.95 - tCore * 0.28;
      b = 0.84 - tCore * 0.44;
      alpha = 0.42 + (1 - u) * 0.5;
      size = 1.8 + (1 - u) * 2.8 + rng() * 1.4;
    } else if (i < armCutoff) {
      // 3 Logarithmic Spiral Arms (64%): core gold -> cyan -> indigo -> violet
      const armIdx = i % armCount;
      const u = Math.pow(rng(), 0.78);
      const normR = 0.08 + u * 0.92;
      radialDist = normR * safeRadius;
      const spiralTwist = Math.log(1.0 + normR * 7.8) * 1.92;
      const armSpread = gauss() * (0.14 + normR * 0.26);
      baseAngle = (armIdx * Math.PI * 2) / armCount + spiralTwist + armSpread;
      const discSigma = 36 * Math.exp(-normR * 1.35) + 12;
      baseY = yCenterOffset + clamp(gauss() * discSigma, -140, 140);
      keplerOmega = 0.036 / (0.28 + Math.sqrt(normR));

      // Smooth radial spectral palette: warm gold -> cyan -> indigo -> violet
      if (normR < 0.34) {
        const k = clamp((normR - 0.08) / 0.26, 0, 1);
        r = 1.0 * (1 - k) + 0.28 * k;
        g = 0.82 * (1 - k) + 0.80 * k;
        b = 0.56 * (1 - k) + 0.98 * k;
      } else if (normR < 0.68) {
        const k = clamp((normR - 0.34) / 0.34, 0, 1);
        r = 0.28 * (1 - k) + 0.44 * k;
        g = 0.80 * (1 - k) + 0.46 * k;
        b = 0.98 * (1 - k) + 0.97 * k;
      } else {
        const k = clamp((normR - 0.68) / 0.32, 0, 1);
        r = 0.44 * (1 - k) + 0.68 * k;
        g = 0.46 * (1 - k) + 0.35 * k;
        b = 0.97 * (1 - k) + 0.96 * k;
      }
      // Occasional bright OB blue-white star knots inside spiral arms
      if (rng() > 0.94) {
        r = Math.min(1, r + 0.35);
        g = Math.min(1, g + 0.32);
        b = 1.0;
        size = 3.2 + rng() * 2.4;
        alpha = 0.72 + rng() * 0.26;
      } else {
        size = 1.2 + rng() * 2.3;
        alpha = 0.28 + (1 - normR * 0.48) * 0.46;
      }
    } else if (i < dustCutoff) {
      // Subtle Dark Dust Lanes nestled along inner spiral arm edges (10%)
      const armIdx = i % armCount;
      const u = Math.pow(rng(), 0.88);
      const normR = 0.14 + u * 0.74;
      radialDist = normR * safeRadius;
      const spiralTwist = Math.log(1.0 + normR * 7.8) * 1.92 - 0.15;
      baseAngle = (armIdx * Math.PI * 2) / armCount + spiralTwist + gauss() * (0.09 + normR * 0.12);
      baseY = yCenterOffset + clamp(gauss() * 14, -42, 42);
      keplerOmega = 0.036 / (0.28 + Math.sqrt(normR));
      r = 0.03;
      g = 0.045;
      b = 0.095;
      alpha = 0.32 + rng() * 0.22;
      size = 7.5 + rng() * 8.5;
      isDust = 1;
      dustCount += 1;
    } else {
      // Outer 3D Stellar Halo for deep vertical parallax when pitching/orbiting (8%)
      const normR = 0.35 + Math.pow(rng(), 0.7) * 0.92;
      radialDist = normR * safeRadius;
      baseAngle = rng() * Math.PI * 2;
      baseY = yCenterOffset + clamp(gauss() * 185, -420, 420);
      keplerOmega = 0.014 / (0.45 + Math.sqrt(normR));
      const warmHalo = rng() > 0.62;
      r = warmHalo ? 0.98 : 0.74;
      g = warmHalo ? 0.88 : 0.87;
      b = warmHalo ? 0.72 : 1.0;
      alpha = 0.26 + rng() * 0.45;
      size = 1.1 + rng() * 1.9;
    }

    if (baseY < minY) minY = baseY;
    if (baseY > maxY) maxY = baseY;

    packed[o] = baseAngle;
    packed[o + 1] = radialDist;
    packed[o + 2] = baseY;
    packed[o + 3] = keplerOmega;
    packed[o + 4] = r;
    packed[o + 5] = g;
    packed[o + 6] = b;
    packed[o + 7] = alpha;
    packed[o + 8] = size;
    packed[o + 9] = isDust;
    packed[o + 10] = twinklePhase;
  }

  const field = {
    seedKey: cacheKey,
    count: safeCount,
    dustCount,
    radius: safeRadius,
    canvas2dStride: stride,
    floatsPerParticle: FLOATS_PER_PARTICLE,
    packed,
    yRange: { min: minY, max: maxY },
  };

  if (SPIRAL_GALAXY_CACHE.size >= 12) {
    const oldest = SPIRAL_GALAXY_CACHE.keys().next().value;
    if (oldest !== undefined) SPIRAL_GALAXY_CACHE.delete(oldest);
  }
  SPIRAL_GALAXY_CACHE.set(cacheKey, field);
  return field;
}

/**
 * Builds the default Living Stellar Cosmos 3D scene (`cosmos` lens):
 * - Node Reactor Suns driven by CPU load & thermal °C / power W sensors
 * - Running QEMU/LXC guests on Keplerian orbital rings
 * - VM Snapshot Moonlets orbiting guests with snapshots
 * - Stopped guests as outer-belt silicate Asteroids
 * - Storage Capacity Arcs + anchored Storage Relays
 * - Live I/O plasma beams between active guests and their Node Reactor Sun
 */
export function buildStellarCosmosScene({
  nodes = [],
  guests = [],
  storages = [],
  metricMode = "allocated",
  scopeNode = null,
  snapshotCountsByGuestId = null,
  orbitPhaseRad = 0,
  isLight = false,
} = {}) {
  const filteredNodes = (nodes || [])
    .filter((n) => n && n.node && (!scopeNode || n.node === scopeNode))
    .slice()
    .sort((a, b) => String(a.node).localeCompare(String(b.node)));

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

  const snapMap =
    snapshotCountsByGuestId instanceof Map
      ? snapshotCountsByGuestId
      : snapshotCountsByGuestId && typeof snapshotCountsByGuestId === "object"
        ? new Map(Object.entries(snapshotCountsByGuestId))
        : new Map();

  const nodeCount = effectiveNodes.length;
  const cols = nodeCount <= 2 ? nodeCount : Math.ceil(Math.sqrt(nodeCount));
  const rows = nodeCount > 0 ? Math.ceil(nodeCount / Math.max(1, cols)) : 0;

  const systemDrafts = effectiveNodes.map((nodeObj) => {
    const nodeName = nodeObj.node;
    const nodeGuests = (guests || [])
      .filter((g) => g && g.node === nodeName && (g.type === "qemu" || g.type === "lxc"))
      .slice()
      .sort((a, b) => (Number(a.vmid) || 0) - (Number(b.vmid) || 0));

    const nodeStorages = (storages || [])
      .filter((s) => s && s.node === nodeName)
      .slice()
      .sort((a, b) => String(a.storage).localeCompare(String(b.storage)));

    const runningGuests = nodeGuests.filter((g) => g.status === "running" && !g.template);
    const stoppedGuests = nodeGuests.filter((g) => g.status !== "running" && !g.template);
    const templateGuests = nodeGuests.filter((g) => Boolean(g.template));

    let nodeIoBps = 0;
    for (const g of runningGuests) {
      nodeIoBps +=
        (Number(g.diskread) || 0) +
        (Number(g.diskwrite) || 0) +
        (Number(g.netin) || 0) +
        (Number(g.netout) || 0);
    }

    const innerOrbitR = 72;
    const outerOrbitR = runningGuests.length > 4 ? 116 : 94;
    const storageArcR = outerOrbitR + 30;
    const asteroidBeltR = storageArcR + 28;
    const systemRadius = Math.max(150, asteroidBeltR + 22);

    return {
      nodeObj,
      nodeName,
      nodeGuests,
      runningGuests,
      stoppedGuests,
      templateGuests,
      nodeStorages,
      nodeIoBps,
      innerOrbitR,
      outerOrbitR,
      storageArcR,
      asteroidBeltR,
      systemRadius,
    };
  });

  const maxSystemR = systemDrafts.reduce((acc, d) => Math.max(acc, d.systemRadius), 150);
  const pitchX = maxSystemR * 2.34;
  const pitchZ = maxSystemR * 2.18;

  const islands = [];
  const prisms = [];
  const reactorSuns = [];
  const orbitRings = [];
  const storageArcs = [];
  const moonlets = [];
  const ioBeams = [];
  const islandsByNode = new Map();
  const prismsById = new Map();

  systemDrafts.forEach((draft, idx) => {
    const col = idx % Math.max(1, cols);
    const row = Math.floor(idx / Math.max(1, cols));
    const cx = (col - (cols - 1) * 0.5) * pitchX;
    const cz = (row - (rows - 1) * 0.5) * pitchZ;
    const sunAppear = computeReactorSunAppearance(draft.nodeObj, isLight);
    const sunRadius = 26 + clamp(Number(draft.nodeObj.cpu) || 0, 0, 1) * 8;

    const deckPoly = generatePolygonXZ(cx, cz, draft.systemRadius * 0.94, 16, 0, false);
    const bevelPoly = generatePolygonXZ(cx, cz, draft.systemRadius * 0.96, 16, 0, false);
    const basePoly = generatePolygonXZ(cx, cz, draft.systemRadius * 0.88, 16, 0, false);

    const island = {
      id: `island:${draft.nodeName}`,
      node: draft.nodeName,
      entity: draft.nodeObj,
      cx,
      cz,
      radius: draft.systemRadius * 0.94,
      deckY: 0,
      bevelY: -4,
      baseY: -12,
      deckPoly,
      bevelPoly,
      basePoly,
      guestCount: draft.nodeGuests.length,
      storageCount: draft.nodeStorages.length,
      nodeIoBps: draft.nodeIoBps,
      sunRadius,
      sunAppearance: sunAppear,
    };
    islands.push(island);
    islandsByNode.set(draft.nodeName, island);

    reactorSuns.push({
      id: `sun:${draft.nodeName}`,
      node: draft.nodeName,
      entity: draft.nodeObj,
      x: cx,
      y: 26,
      z: cz,
      radius: sunRadius,
      appearance: sunAppear,
    });

    orbitRings.push(
      { node: draft.nodeName, cx, cz, y: 18, radius: draft.innerOrbitR, kind: "inner" },
      { node: draft.nodeName, cx, cz, y: 18, radius: draft.outerOrbitR, kind: "outer" },
      { node: draft.nodeName, cx, cz, y: 12, radius: draft.asteroidBeltR, kind: "asteroid" }
    );

    const nodeContext = {
      maxClusterIoBps,
      nodeMaxMem: Number(draft.nodeObj.maxmem) || 64 * 1024 ** 3,
      nodeMaxCpu: Number(draft.nodeObj.maxcpu) || 32,
      nodeIoBps: draft.nodeIoBps,
    };

    // Orbiting running guests (LXC on inner ring, QEMU on outer/mid rings)
    draft.runningGuests.forEach((g, gi) => {
      const isLxc = g.type === "lxc";
      const id = g.id || `${g.type}/${g.vmid}`;
      const orbitR = isLxc
        ? draft.innerOrbitR + (gi % 2) * 14
        : draft.outerOrbitR - (gi % 2) * 16;
      const baseAngle =
        ((gi * Math.PI * 2) / Math.max(1, draft.runningGuests.length)) +
        ((hashSeed(id) % 100) / 100) * 0.45;
      const orbitSpeed = isLxc ? 0.34 : 0.22;
      const angle = baseAngle + orbitPhaseRad * orbitSpeed;
      const elevY = 22 + Math.sin(angle * 2 + gi) * 10;
      const px = cx + Math.cos(angle) * orbitR;
      const pz = cz + Math.sin(angle) * orbitR;
      const metric = computePrismMetric(g, metricMode, nodeContext);
      const bodyRadius = clamp(10 + metric.normalized * 8.5, 10, 19);

      const rawSnapCount =
        Number(g.snapshot_count) ||
        (Array.isArray(g.snapshots) ? g.snapshots.length : 0) ||
        Number(snapMap.get(id)) ||
        0;
      const snapCount = Math.max(0, Math.min(8, Math.trunc(rawSnapCount)));

      const prism = {
        id,
        kind: g.type,
        node: draft.nodeName,
        vmid: Number(g.vmid),
        name: g.name || id,
        shortLabel: `${isLxc ? "CT" : "VM"} ${g.vmid}`,
        status: "running",
        template: false,
        isAsteroid: false,
        snapshotCount: snapCount,
        draggable: effectiveNodes.length >= 2,
        entity: g,
        x: px,
        y: elevY,
        z: pz,
        orbitCx: cx,
        orbitCz: cz,
        orbitRadius: orbitR,
        orbitAngle: angle,
        orbitSpeed,
        radius: bodyRadius,
        sides: isLxc ? 8 : 6,
        rotationRad: angle,
        metric,
      };
      prisms.push(prism);
      prismsById.set(id, prism);

      // VM Snapshot Moonlets orbiting this guest
      const visibleMoons = Math.min(6, snapCount);
      for (let m = 0; m < visibleMoons; m++) {
        const mAngle = (m * Math.PI * 2) / visibleMoons + orbitPhaseRad * (1.35 + m * 0.14);
        const mDist = bodyRadius + 10 + (m % 2) * 4;
        moonlets.push({
          id: `moon:${id}:${m}`,
          parentId: id,
          node: draft.nodeName,
          x: px + Math.cos(mAngle) * mDist,
          y: elevY + Math.sin(mAngle * 1.5) * 6,
          z: pz + Math.sin(mAngle) * mDist,
          radius: 3.0,
        });
      }

      // Live Disk + Net I/O Plasma Beam back to host Reactor Sun
      if (metric.totalIoBps > 0) {
        const intensity = clamp(Math.sqrt(metric.totalIoBps / maxClusterIoBps), 0.18, 1.0);
        ioBeams.push({
          id: `io:${id}`,
          sourceId: id,
          node: draft.nodeName,
          src: { x: px, y: elevY, z: pz },
          dst: { x: cx, y: 26, z: cz },
          intensity,
          bps: metric.totalIoBps,
          color: isLxc ? "#14b8a6" : "#38bdf8",
        });
      }
    });

    // Stopped non-template guests -> Outer Asteroid Belt (craggy silicate rocks)
    draft.stoppedGuests.forEach((g, si) => {
      const isLxc = g.type === "lxc";
      const id = g.id || `${g.type}/${g.vmid}`;
      const baseAngle =
        Math.PI * 0.25 +
        (si * Math.PI * 2) / Math.max(1, draft.stoppedGuests.length + draft.templateGuests.length);
      const angle = baseAngle + orbitPhaseRad * 0.06;
      const orbitR = draft.asteroidBeltR + (si % 2) * 10;
      const px = cx + Math.cos(angle) * orbitR;
      const pz = cz + Math.sin(angle) * orbitR;
      const metric = computePrismMetric(g, metricMode, nodeContext);
      const snapCount = Math.max(
        0,
        Math.min(8, Math.trunc(Number(g.snapshot_count) || Number(snapMap.get(id)) || 0))
      );

      const prism = {
        id,
        kind: g.type,
        node: draft.nodeName,
        vmid: Number(g.vmid),
        name: g.name || id,
        shortLabel: `${isLxc ? "CT" : "VM"} ${g.vmid}`,
        status: g.status || "stopped",
        template: false,
        isAsteroid: true,
        snapshotCount: snapCount,
        draggable: effectiveNodes.length >= 2,
        entity: g,
        x: px,
        y: 12 + (si % 3) * 4,
        z: pz,
        orbitCx: cx,
        orbitCz: cz,
        orbitRadius: orbitR,
        orbitAngle: angle,
        orbitSpeed: 0.06,
        radius: 11.5,
        sides: 7,
        rotationRad: angle * 1.4,
        metric,
      };
      prisms.push(prism);
      prismsById.set(id, prism);
    });

    // Dormant Template Relics
    draft.templateGuests.forEach((g, ti) => {
      const id = g.id || `${g.type}/${g.vmid}`;
      const baseAngle =
        Math.PI * 1.25 +
        ((draft.stoppedGuests.length + ti) * Math.PI * 2) /
          Math.max(1, draft.stoppedGuests.length + draft.templateGuests.length);
      const orbitR = draft.asteroidBeltR + 12;
      const px = cx + Math.cos(baseAngle) * orbitR;
      const pz = cz + Math.sin(baseAngle) * orbitR;
      const metric = computePrismMetric(g, metricMode, nodeContext);
      const prism = {
        id,
        kind: g.type,
        node: draft.nodeName,
        vmid: Number(g.vmid),
        name: g.name || id,
        shortLabel: `${g.type === "lxc" ? "CT" : "VM"} ${g.vmid}`,
        status: "template",
        template: true,
        isAsteroid: false,
        snapshotCount: 0,
        draggable: false,
        entity: g,
        x: px,
        y: 34,
        z: pz,
        orbitCx: cx,
        orbitCz: cz,
        orbitRadius: orbitR,
        orbitAngle: baseAngle,
        orbitSpeed: 0,
        radius: 10.5,
        sides: 6,
        rotationRad: baseAngle,
        metric,
      };
      prisms.push(prism);
      prismsById.set(id, prism);
    });

    // Storage Capacity Arcs + anchored Storage Relay nodes
    const stCount = draft.nodeStorages.length;
    if (stCount > 0) {
      const gap = 0.14;
      const sectorSpan = (Math.PI * 2) / stCount - gap;
      draft.nodeStorages.forEach((st, si) => {
        const startA = -Math.PI * 0.5 + si * ((Math.PI * 2) / stCount) + gap * 0.5;
        const endA = startA + Math.max(0.18, sectorSpan);
        const ratio = st.maxdisk ? clamp((Number(st.disk) || 0) / Number(st.maxdisk), 0, 1) : 0;
        const midA = (startA + endA) * 0.5;
        const arcR = draft.storageArcR;
        const metric = computePrismMetric(st, metricMode, nodeContext);
        const id = st.id || `storage/${draft.nodeName}/${st.storage}`;

        storageArcs.push({
          id: `arc:${id}`,
          prismId: id,
          node: draft.nodeName,
          storage: st.storage,
          cx,
          cz,
          y: 6,
          radius: arcR,
          startAngle: startA,
          endAngle: endA,
          fillEndAngle: startA + (endA - startA) * Math.max(0.06, ratio),
          ratio,
          color: ratio >= 0.92 ? "#f85149" : ratio >= 0.82 ? "#f59e0b" : "#a78bfa",
        });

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
          isAsteroid: false,
          snapshotCount: 0,
          draggable: false,
          entity: st,
          x: cx + Math.cos(midA) * arcR,
          y: 10,
          z: cz + Math.sin(midA) * arcR,
          radius: 12,
          sides: 6,
          rotationRad: midA,
          metric,
        };
        prisms.push(prism);
        prismsById.set(id, prism);
      });
    }
  });

  const seedName = effectiveNodes.map((n) => n.node).join("|") || "cosmos-empty";
  const bg = generateCosmicBackground(seedName);
  const spanX = Math.max(280, cols * pitchX);
  const spanZ = Math.max(280, rows * pitchZ);
  let boundingRadius = 180;
  for (const isl of islands) {
    const r = Math.hypot(isl.cx, isl.cz) + isl.radius;
    if (r > boundingRadius) boundingRadius = r;
  }
  const galaxyField = generateSpiralGalaxyField(`cluster:${seedName}`, {
    count: DEFAULT_GALAXY_PARTICLE_COUNT,
    radius: Math.max(920, boundingRadius * 2.45),
    canvas2dStride: 8,
  });
  const fitDistance = clamp(Math.max(spanX, spanZ) * 1.15 + 190, 440, 1400);

  return {
    lens: "cosmos",
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos: [],
    reactorSuns,
    orbitRings,
    storageArcs,
    moonlets,
    ioBeams,
    stars: bg.stars,
    nebulae: bg.nebulae,
    galaxyField,
    boundingRadius,
    maxClusterIoBps,
    fitDistance,
    gridExtent: 560,
    metricMode,
  };
}

/**
 * Multi-Cluster Fleet Galaxy in Living Stellar Cosmos lens.
 */
export function buildGalaxyStellarScene(
  clusterPayloads = [],
  { metricMode = "allocated", snapshotCountsByGuestId = null, orbitPhaseRad = 0, isLight = false } = {}
) {
  const validClusters = (clusterPayloads || []).filter((c) => c && c.id);
  const subScenes = validClusters.map((c, idx) => {
    const sub = buildStellarCosmosScene({
      nodes: c.nodes || [],
      guests: c.guests || [],
      storages: c.storages || [],
      metricMode,
      snapshotCountsByGuestId,
      orbitPhaseRad,
      isLight,
    });
    let maxR = 160;
    for (const isl of sub.islands) {
      const dist = Math.hypot(isl.cx, isl.cz) + isl.radius;
      if (dist > maxR) maxR = dist;
    }
    return {
      cluster: c,
      sub,
      boundRadius: maxR + 52,
      accent: ARCHIPELAGO_ACCENTS[idx % ARCHIPELAGO_ACCENTS.length],
    };
  });

  const count = subScenes.length;
  const maxBoundR = subScenes.reduce((acc, s) => Math.max(acc, s.boundRadius), 190);
  const spacingX = maxBoundR * 2.26 + 76;
  const spacingZ = maxBoundR * 2.14 + 76;
  const cols = count <= 3 ? Math.max(1, count) : Math.ceil(Math.sqrt(count));
  const rows = count > 0 ? Math.ceil(count / cols) : 0;

  const islands = [];
  const prisms = [];
  const archipelagos = [];
  const reactorSuns = [];
  const orbitRings = [];
  const storageArcs = [];
  const moonlets = [];
  const ioBeams = [];
  const islandsByNode = new Map();
  const prismsById = new Map();
  let maxClusterIoBps = 10 * 1024 * 1024;
  let maxExtent = 560;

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

    const ringPoly = generatePolygonXZ(ox, oz, entry.boundRadius, 24, 0, false);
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
      const shifted = {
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
      islands.push(shifted);
      islandsByNode.set(`${cid}:${isl.node}`, shifted);
    }

    for (const sun of entry.sub.reactorSuns) {
      reactorSuns.push({
        ...sun,
        id: `sun:${cid}:${sun.node}`,
        clusterId: cid,
        x: sun.x + ox,
        z: sun.z + oz,
      });
    }
    for (const ring of entry.sub.orbitRings) {
      orbitRings.push({ ...ring, cx: ring.cx + ox, cz: ring.cz + oz });
    }
    for (const arc of entry.sub.storageArcs) {
      storageArcs.push({
        ...arc,
        id: `arc:${cid}:${arc.prismId}`,
        prismId: `${cid}:${arc.prismId}`,
        cx: arc.cx + ox,
        cz: arc.cz + oz,
      });
    }
    for (const m of entry.sub.moonlets) {
      moonlets.push({
        ...m,
        id: `moon:${cid}:${m.id}`,
        parentId: `${cid}:${m.parentId}`,
        x: m.x + ox,
        z: m.z + oz,
      });
    }
    for (const beam of entry.sub.ioBeams) {
      ioBeams.push({
        ...beam,
        id: `io:${cid}:${beam.sourceId}`,
        src: { x: beam.src.x + ox, y: beam.src.y, z: beam.src.z + oz },
        dst: { x: beam.dst.x + ox, y: beam.dst.y, z: beam.dst.z + oz },
      });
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

  const bg = generateCosmicBackground("galaxy-cosmos");
  const spanX = Math.max(380, cols * spacingX);
  const spanZ = Math.max(380, rows * spacingZ);
  let boundingRadius = 260;
  for (const arch of archipelagos) {
    const r = Math.hypot(arch.cx, arch.cz) + arch.radius;
    if (r > boundingRadius) boundingRadius = r;
  }
  const galaxyField = generateSpiralGalaxyField("galaxy-cosmos", {
    count: DEFAULT_GALAXY_PARTICLE_COUNT,
    radius: Math.max(1280, boundingRadius * 1.85),
    canvas2dStride: 8,
  });
  const fitDistance = clamp(Math.max(spanX, spanZ) * 1.06 + 250, 560, 2700);

  return {
    lens: "cosmos",
    islands,
    prisms,
    islandsByNode,
    prismsById,
    archipelagos,
    reactorSuns,
    orbitRings,
    storageArcs,
    moonlets,
    ioBeams,
    stars: bg.stars,
    nebulae: bg.nebulae,
    galaxyField,
    boundingRadius,
    maxClusterIoBps,
    fitDistance,
    gridExtent: Math.min(2200, Math.ceil(maxExtent / 80) * 80),
    metricMode,
  };
}

export function stepPrismPhysics(anim, dtFrames = 1) {
  if (!anim) return false;
  const frames = clamp(Number(dtFrames) || 1, 0.25, 3.0);

  const target = Number(anim.targetHeight) || MIN_PRISM_HEIGHT;
  let cur = Number.isFinite(Number(anim.currentHeight)) ? Number(anim.currentHeight) : target;
  let vel = Number.isFinite(Number(anim.velocity)) ? Number(anim.velocity) : 0;

  const diff = target - cur;
  let heightActive = false;
  if (Math.abs(diff) > HEIGHT_SETTLE_EPS || Math.abs(vel) > HEIGHT_SETTLE_EPS) {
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
  cameraMoving = false,
  cosmosAlive = false,
} = {}) {
  return Boolean(
    prismsSettled &&
      activeArcCount === 0 &&
      !autoRotate &&
      !isDragging &&
      !dirty &&
      !cameraMoving &&
      !cosmosAlive
  );
}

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

export function hitTestPrismAtPoint(px, py, projectedPrisms) {
  if (!Array.isArray(projectedPrisms) || projectedPrisms.length === 0) return null;
  const ordered = projectedPrisms.slice().sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0));
  for (const item of ordered) {
    if (!item || !item.visible) continue;
    if (item.bbox) {
      if (
        px < item.bbox.minX - 4 ||
        px > item.bbox.maxX + 4 ||
        py < item.bbox.minY - 4 ||
        py > item.bbox.maxY + 4
      ) {
        continue;
      }
    }
    if (item.hitRadius && Number.isFinite(item.topCenterX) && Number.isFinite(item.topCenterY)) {
      if (Math.hypot(px - item.topCenterX, py - item.topCenterY) <= item.hitRadius) {
        return item;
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

export function hitTestNodeIslandAtPoint(px, py, projectedIslands) {
  if (!Array.isArray(projectedIslands) || projectedIslands.length === 0) return null;
  const ordered = projectedIslands.slice().sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0));
  for (const isl of ordered) {
    if (!isl || !isl.visible) continue;
    if (isl.sunHitRadius && Math.hypot(px - isl.screenX, py - isl.screenY) <= isl.sunHitRadius) {
      return isl;
    }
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

  for (const tObj of tasks || []) {
    if (!tObj || !tObj.upid) continue;
    const isRunning = tObj.endtime === undefined || tObj.endtime === null || tObj.status === "running";
    const isFresh = Number(tObj.starttime) > 0 && nowSec - Number(tObj.starttime) <= 8;
    if (!isRunning && !isFresh) continue;

    const kind = String(tObj.type || "").toLowerCase();
    const isMigrate =
      kind === "qmigrate" || kind === "vzmigrate" || kind === "migrateall" || kind === "hamigrate";
    const isReplication = kind === "zfssync" || kind === "replicate";
    const isBackup = kind === "vzdump" || kind === "backup";
    if (!isMigrate && !isReplication && !isBackup) continue;

    const srcPrism = findGuestPrism(tObj.id, tObj.node);
    if (!srcPrism) continue;

    if (isBackup) {
      const dstStorage = findBackupStoragePrism(srcPrism.node);
      if (!dstStorage || dstStorage.id === srcPrism.id) continue;
      arcs.push({
        id: `task:${tObj.upid}`,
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
        id: `task:${tObj.upid}`,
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
// 2. Module-Level Diagnostics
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
// 3. Zero-Dependency WebGL2 HDR-Style Accelerated Renderer (ACES Tone-Mapped)
// =============================================================================

const GL_BG_VERT = `#version 300 es
precision highp float;
in vec2 aPos;
out vec2 vUv;
void main() {
  vUv = aPos * 0.5 + 0.5;
  gl_Position = vec4(aPos, 0.999, 1.0);
}`;

const GL_BG_FRAG = `#version 300 es
precision highp float;
in vec2 vUv;
uniform float uTime;
uniform float uYaw;
uniform float uPitch;
uniform float uIsLight;
uniform float uIsCosmos;
out vec4 fragColor;

float hash21(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}

float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  float a = hash21(i);
  float b = hash21(i + vec2(1.0, 0.0));
  float c = hash21(i + vec2(0.0, 1.0));
  float d = hash21(i + vec2(1.0, 1.0));
  return mix(mix(a, b, f.x), mix(c, d, f.x), f.y);
}

float fbm(vec2 p) {
  float v = 0.0;
  float amp = 0.5;
  for (int i = 0; i < 4; i++) {
    v += amp * noise(p);
    p = p * 2.03 + vec2(1.7, 9.2);
    amp *= 0.5;
  }
  return v;
}

vec3 acesToneMap(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}

void main() {
  if (uIsCosmos < 0.5) {
    vec3 topC = uIsLight > 0.5 ? vec3(0.93, 0.95, 0.98) : vec3(0.039, 0.059, 0.086);
    vec3 botC = uIsLight > 0.5 ? vec3(0.87, 0.91, 0.95) : vec3(0.063, 0.094, 0.141);
    fragColor = vec4(mix(botC, topC, vUv.y), 1.0);
    return;
  }

  vec2 shift = vec2(uYaw * 0.12, uPitch * 0.08);
  vec3 baseCol = uIsLight > 0.5
    ? mix(vec3(0.07, 0.11, 0.18), vec3(0.11, 0.16, 0.26), vUv.y)
    : mix(vec3(0.012, 0.018, 0.042), vec3(0.025, 0.042, 0.088), vUv.y);

  float n1 = fbm((vUv + shift) * 3.1 + vec2(uTime * 0.012, 0.0));
  float n2 = fbm((vUv - shift * 0.6) * 5.2 + vec2(0.0, uTime * 0.008));
  vec3 nebCyan = vec3(0.16, 0.68, 0.96) * smoothstep(0.42, 0.85, n1) * 0.32;
  vec3 nebViolet = vec3(0.55, 0.32, 0.95) * smoothstep(0.46, 0.88, n2) * 0.28;
  vec3 nebAmber = vec3(0.95, 0.58, 0.12) * smoothstep(0.58, 0.92, n1 * n2 * 1.45) * 0.18;

  // Procedural multi-scale spectral starfield
  vec2 sg = floor((vUv + shift * 0.5) * 140.0);
  vec2 sf = fract((vUv + shift * 0.5) * 140.0) - 0.5;
  float r = hash21(sg);
  float star = 0.0;
  if (r > 0.986) {
    float d = length(sf);
    float twinkle = 0.68 + 0.32 * sin(uTime * (2.0 + fract(r * 73.1) * 3.0) + r * 90.0);
    star = smoothstep(0.32, 0.02, d) * twinkle * 1.4;
  }
  vec3 starTint = mix(vec3(0.75, 0.9, 1.0), vec3(1.0, 0.88, 0.72), fract(r * 31.7));

  vec3 hdr = baseCol + nebCyan + nebViolet + nebAmber + starTint * star;
  fragColor = vec4(acesToneMap(hdr), 1.0);
}`;

const GL_SPRITE_VERT = `#version 300 es
precision highp float;
in vec2 aPos;
in vec4 aColor;
in float aSize;
uniform vec2 uViewport;
out vec4 vColor;
void main() {
  vec2 ndc = vec2(
    (aPos.x / max(1.0, uViewport.x)) * 2.0 - 1.0,
    1.0 - (aPos.y / max(1.0, uViewport.y)) * 2.0
  );
  gl_Position = vec4(ndc, 0.0, 1.0);
  gl_PointSize = aSize;
  vColor = aColor;
}`;

const GL_SPRITE_FRAG = `#version 300 es
precision highp float;
in vec4 vColor;
out vec4 fragColor;
vec3 acesToneMap(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}
void main() {
  vec2 d = gl_PointCoord - 0.5;
  float dist = length(d) * 2.0;
  if (dist > 1.0) discard;
  float core = exp(-dist * dist * 4.5);
  float halo = pow(max(0.0, 1.0 - dist), 2.2);
  vec3 hdr = vColor.rgb * (core * 2.2 + halo * 0.85);
  fragColor = vec4(acesToneMap(hdr), vColor.a * halo);
}`;

const GL_GALAXY_VERT = `#version 300 es
precision highp float;
in vec4 aOrbit;   // baseAngle, radialDist, baseY, keplerOmega
in vec4 aColor;   // r, g, b, alpha
in vec3 aExtra;   // size, isDust, twinklePhase
uniform vec3 uEye;
uniform vec3 uFwd;
uniform vec3 uRight;
uniform vec3 uUp;
uniform vec2 uViewport;
uniform vec2 uPan;
uniform float uFocal;
uniform float uDpr;
uniform float uTime;
uniform float uPassDust;
out vec4 vColor;
out float vIsDust;
void main() {
  float matchPass = abs(aExtra.y - uPassDust);
  if (matchPass > 0.25) {
    gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
    gl_PointSize = 0.0;
    vColor = vec4(0.0);
    vIsDust = aExtra.y;
    return;
  }
  float angle = aOrbit.x + uTime * aOrbit.w;
  float wx = cos(angle) * aOrbit.y;
  float wz = sin(angle) * aOrbit.y;
  float wy = aOrbit.z + sin(uTime * 0.55 + aExtra.z) * 3.0;

  vec3 rel = vec3(wx, wy, wz) - uEye;
  float zCam = dot(rel, uFwd);
  if (zCam <= 42.0) {
    gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
    gl_PointSize = 0.0;
    vColor = vec4(0.0);
    vIsDust = aExtra.y;
    return;
  }
  float xCam = dot(rel, uRight);
  float yCam = dot(rel, uUp);
  float scale = uFocal / max(60.0, zCam);
  float sx = uViewport.x * 0.5 + uPan.x + xCam * scale;
  float sy = uViewport.y * 0.54 + uPan.y - yCam * scale;
  vec2 ndc = vec2(
    (sx / max(1.0, uViewport.x)) * 2.0 - 1.0,
    1.0 - (sy / max(1.0, uViewport.y)) * 2.0
  );
  gl_Position = vec4(ndc, 0.0, 1.0);
  float twinkle = aExtra.y > 0.5 ? 1.0 : (0.76 + 0.24 * sin(uTime * 1.9 + aExtra.z));
  float depthFade = clamp(1.25 - zCam / 4200.0, 0.16, 1.0);
  float ptSize = clamp(aExtra.x * scale * 1.65 * uDpr, aExtra.y > 0.5 ? 4.0 : 1.4, aExtra.y > 0.5 ? 42.0 : 18.0);
  gl_PointSize = ptSize;
  vColor = vec4(aColor.rgb, aColor.a * twinkle * depthFade);
  vIsDust = aExtra.y;
}`;

const GL_GALAXY_FRAG = `#version 300 es
precision highp float;
in vec4 vColor;
in float vIsDust;
out vec4 fragColor;
vec3 acesToneMap(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}
void main() {
  if (vColor.a <= 0.002) discard;
  vec2 d = gl_PointCoord - 0.5;
  float dist = length(d) * 2.0;
  if (dist > 1.0) discard;
  if (vIsDust > 0.5) {
    float soft = pow(max(0.0, 1.0 - dist), 1.8);
    fragColor = vec4(vColor.rgb, vColor.a * soft);
    return;
  }
  float core = exp(-dist * dist * 5.2);
  float halo = pow(max(0.0, 1.0 - dist), 2.1);
  vec3 hdr = vColor.rgb * (core * 2.1 + halo * 0.72);
  fragColor = vec4(acesToneMap(hdr), vColor.a * halo);
}`;

function compileGlShader(gl, type, src) {
  const sh = gl.createShader(type);
  if (!sh) return null;
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
    gl.deleteShader(sh);
    return null;
  }
  return sh;
}

function linkGlProgram(gl, vertSrc, fragSrc) {
  const vs = compileGlShader(gl, gl.VERTEX_SHADER, vertSrc);
  const fs = compileGlShader(gl, gl.FRAGMENT_SHADER, fragSrc);
  if (!vs || !fs) {
    if (vs) gl.deleteShader(vs);
    if (fs) gl.deleteShader(fs);
    return null;
  }
  const prog = gl.createProgram();
  if (!prog) {
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    return null;
  }
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    gl.deleteProgram(prog);
    return null;
  }
  return prog;
}

const glBackdropPool = [];

function createWebGl2Backdrop(glCanvas, { allowSoftware = false } = {}) {
  let gl = null;
  try {
    gl = glCanvas.getContext("webgl2", {
      alpha: false,
      antialias: true,
      depth: false,
      premultipliedAlpha: false,
      powerPreference: "high-performance",
      failIfMajorPerformanceCaveat: !allowSoftware,
    });
  } catch {
    gl = null;
  }
  if (!gl || typeof gl.createProgram !== "function") {
    return null;
  }

  const bgProg = linkGlProgram(gl, GL_BG_VERT, GL_BG_FRAG);
  const spProg = linkGlProgram(gl, GL_SPRITE_VERT, GL_SPRITE_FRAG);
  const galProg = linkGlProgram(gl, GL_GALAXY_VERT, GL_GALAXY_FRAG);
  if (!bgProg || !spProg || !galProg) {
    if (bgProg) gl.deleteProgram(bgProg);
    if (spProg) gl.deleteProgram(spProg);
    if (galProg) gl.deleteProgram(galProg);
    return null;
  }

  const bgVao = gl.createVertexArray ? gl.createVertexArray() : null;
  const bgBuf = gl.createBuffer();
  if (bgVao) gl.bindVertexArray(bgVao);
  gl.bindBuffer(gl.ARRAY_BUFFER, bgBuf);
  gl.bufferData(
    gl.ARRAY_BUFFER,
    new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
    gl.STATIC_DRAW
  );
  const bgPosLoc = gl.getAttribLocation(bgProg, "aPos");
  gl.enableVertexAttribArray(bgPosLoc);
  gl.vertexAttribPointer(bgPosLoc, 2, gl.FLOAT, false, 0, 0);

  const spVao = gl.createVertexArray ? gl.createVertexArray() : null;
  const spBuf = gl.createBuffer();
  if (spVao) gl.bindVertexArray(spVao);
  gl.bindBuffer(gl.ARRAY_BUFFER, spBuf);
  const spPosLoc = gl.getAttribLocation(spProg, "aPos");
  const spColLoc = gl.getAttribLocation(spProg, "aColor");
  const spSizeLoc = gl.getAttribLocation(spProg, "aSize");
  const stride = 7 * 4;
  gl.enableVertexAttribArray(spPosLoc);
  gl.vertexAttribPointer(spPosLoc, 2, gl.FLOAT, false, stride, 0);
  gl.enableVertexAttribArray(spColLoc);
  gl.vertexAttribPointer(spColLoc, 4, gl.FLOAT, false, stride, 2 * 4);
  gl.enableVertexAttribArray(spSizeLoc);
  gl.vertexAttribPointer(spSizeLoc, 1, gl.FLOAT, false, stride, 6 * 4);

  const galVao = gl.createVertexArray ? gl.createVertexArray() : null;
  const galBuf = gl.createBuffer();
  if (galVao) gl.bindVertexArray(galVao);
  gl.bindBuffer(gl.ARRAY_BUFFER, galBuf);
  const galOrbitLoc = gl.getAttribLocation(galProg, "aOrbit");
  const galColLoc = gl.getAttribLocation(galProg, "aColor");
  const galExtraLoc = gl.getAttribLocation(galProg, "aExtra");
  const galStride = 11 * 4;
  gl.enableVertexAttribArray(galOrbitLoc);
  gl.vertexAttribPointer(galOrbitLoc, 4, gl.FLOAT, false, galStride, 0);
  gl.enableVertexAttribArray(galColLoc);
  gl.vertexAttribPointer(galColLoc, 4, gl.FLOAT, false, galStride, 4 * 4);
  gl.enableVertexAttribArray(galExtraLoc);
  gl.vertexAttribPointer(galExtraLoc, 3, gl.FLOAT, false, galStride, 8 * 4);
  if (galVao) gl.bindVertexArray(null);

  const uTime = gl.getUniformLocation(bgProg, "uTime");
  const uYaw = gl.getUniformLocation(bgProg, "uYaw");
  const uPitch = gl.getUniformLocation(bgProg, "uPitch");
  const uIsLight = gl.getUniformLocation(bgProg, "uIsLight");
  const uIsCosmos = gl.getUniformLocation(bgProg, "uIsCosmos");
  const uViewport = gl.getUniformLocation(spProg, "uViewport");

  const uGalEye = gl.getUniformLocation(galProg, "uEye");
  const uGalFwd = gl.getUniformLocation(galProg, "uFwd");
  const uGalRight = gl.getUniformLocation(galProg, "uRight");
  const uGalUp = gl.getUniformLocation(galProg, "uUp");
  const uGalViewport = gl.getUniformLocation(galProg, "uViewport");
  const uGalPan = gl.getUniformLocation(galProg, "uPan");
  const uGalFocal = gl.getUniformLocation(galProg, "uFocal");
  const uGalDpr = gl.getUniformLocation(galProg, "uDpr");
  const uGalTime = gl.getUniformLocation(galProg, "uTime");
  const uGalPassDust = gl.getUniformLocation(galProg, "uPassDust");

  let cachedGalaxySeedKey = "";
  let cachedGalaxyCount = 0;
  let disposed = false;

  return {
    gl,
    render({ width, height, dpr, timeSec, yaw, pitch, isLight, isCosmos, sprites, galaxyField, basis }) {
      if (disposed) return;
      gl.viewport(0, 0, Math.round(width * dpr), Math.round(height * dpr));
      gl.disable(gl.BLEND);
      gl.useProgram(bgProg);
      if (bgVao) gl.bindVertexArray(bgVao);
      else {
        gl.bindBuffer(gl.ARRAY_BUFFER, bgBuf);
        gl.vertexAttribPointer(bgPosLoc, 2, gl.FLOAT, false, 0, 0);
      }
      gl.uniform1f(uTime, timeSec);
      gl.uniform1f(uYaw, yaw);
      gl.uniform1f(uPitch, pitch);
      gl.uniform1f(uIsLight, isLight ? 1.0 : 0.0);
      gl.uniform1f(uIsCosmos, isCosmos ? 1.0 : 0.0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

      // 3D Volumetric Logarithmic Spiral Galaxy VBO Pass (8,000–15,000 particles)
      if (isCosmos && galaxyField && galaxyField.packed && basis) {
        if (cachedGalaxySeedKey !== galaxyField.seedKey) {
          gl.bindBuffer(gl.ARRAY_BUFFER, galBuf);
          gl.bufferData(gl.ARRAY_BUFFER, galaxyField.packed, gl.STATIC_DRAW);
          cachedGalaxySeedKey = galaxyField.seedKey;
          cachedGalaxyCount = galaxyField.count;
        }
        if (cachedGalaxyCount > 0) {
          gl.useProgram(galProg);
          if (galVao) gl.bindVertexArray(galVao);
          else {
            gl.bindBuffer(gl.ARRAY_BUFFER, galBuf);
            gl.vertexAttribPointer(galOrbitLoc, 4, gl.FLOAT, false, galStride, 0);
            gl.vertexAttribPointer(galColLoc, 4, gl.FLOAT, false, galStride, 4 * 4);
            gl.vertexAttribPointer(galExtraLoc, 3, gl.FLOAT, false, galStride, 8 * 4);
          }
          gl.uniform3f(uGalEye, basis.eye.x, basis.eye.y, basis.eye.z);
          gl.uniform3f(uGalFwd, basis.fwd.x, basis.fwd.y, basis.fwd.z);
          gl.uniform3f(uGalRight, basis.right.x, basis.right.y, basis.right.z);
          gl.uniform3f(uGalUp, basis.up.x, basis.up.y, basis.up.z);
          gl.uniform2f(uGalViewport, width, height);
          gl.uniform2f(uGalPan, basis.cam.panX || 0, basis.cam.panY || 0);
          gl.uniform1f(uGalFocal, basis.focal);
          gl.uniform1f(uGalDpr, dpr);
          gl.uniform1f(uGalTime, timeSec);

          gl.enable(gl.BLEND);
          // Pass 1: subtle dark dust lanes (normal alpha blend)
          gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
          gl.uniform1f(uGalPassDust, 1.0);
          gl.drawArrays(gl.POINTS, 0, cachedGalaxyCount);

          // Pass 2: additive luminous spiral arms, core bulge & outer halo
          gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
          gl.uniform1f(uGalPassDust, 0.0);
          gl.drawArrays(gl.POINTS, 0, cachedGalaxyCount);
          gl.disable(gl.BLEND);
        }
      }

      if (sprites && sprites.length > 0) {
        const data = new Float32Array(sprites.length * 7);
        for (let i = 0; i < sprites.length; i++) {
          const s = sprites[i];
          const o = i * 7;
          data[o] = s.x;
          data[o + 1] = s.y;
          data[o + 2] = s.r;
          data[o + 3] = s.g;
          data[o + 4] = s.b;
          data[o + 5] = s.a;
          data[o + 6] = clamp(s.size * dpr, 4, 240);
        }
        gl.enable(gl.BLEND);
        gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
        gl.useProgram(spProg);
        if (spVao) gl.bindVertexArray(spVao);
        gl.bindBuffer(gl.ARRAY_BUFFER, spBuf);
        gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
        if (!spVao) {
          gl.vertexAttribPointer(spPosLoc, 2, gl.FLOAT, false, stride, 0);
          gl.vertexAttribPointer(spColLoc, 4, gl.FLOAT, false, stride, 2 * 4);
          gl.vertexAttribPointer(spSizeLoc, 1, gl.FLOAT, false, stride, 6 * 4);
        }
        gl.uniform2f(uViewport, width, height);
        gl.drawArrays(gl.POINTS, 0, sprites.length);
        gl.disable(gl.BLEND);
      }
      if (bgVao) gl.bindVertexArray(null);
    },
    destroy() {
      if (disposed) return;
      disposed = true;
      try {
        if (bgVao && gl.deleteVertexArray) gl.deleteVertexArray(bgVao);
        if (spVao && gl.deleteVertexArray) gl.deleteVertexArray(spVao);
        if (galVao && gl.deleteVertexArray) gl.deleteVertexArray(galVao);
        if (bgBuf) gl.deleteBuffer(bgBuf);
        if (spBuf) gl.deleteBuffer(spBuf);
        if (galBuf) gl.deleteBuffer(galBuf);
        if (bgProg) gl.deleteProgram(bgProg);
        if (spProg) gl.deleteProgram(spProg);
        if (galProg) gl.deleteProgram(galProg);
        // Never invoke WEBGL_lose_context.loseContext() — Chromium logs a console warning.
        glCanvas.width = 1;
        glCanvas.height = 1;
      } catch {
        // ignore WebGL cleanup errors on lost context
      }
    },
  };
}

// =============================================================================
// 4. Canvas Color Palette & Shading Helpers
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
      cosmosTop: "#0e1726",
      cosmosBottom: "#172540",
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
      cosmosLabelBg: "rgba(10, 16, 30, 0.82)",
      cosmosLabelBorder: "rgba(125, 211, 252, 0.42)",
      cosmosLabelText: "#f0f9ff",
      nodeLabelBg: "rgba(255, 255, 255, 0.92)",
      nodeLabelText: "#0f172a",
      nodeSubText: "#475569",
    };
  }

  return {
    isLight: false,
    bgTop: "#0a0f16",
    bgBottom: "#101824",
    cosmosTop: "#040712",
    cosmosBottom: "#0a1328",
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
    cosmosLabelBg: "rgba(7, 12, 24, 0.82)",
    cosmosLabelBorder: "rgba(125, 211, 252, 0.36)",
    cosmosLabelText: "#f0f9ff",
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
    return { cap: isLight ? "#94a3b8" : "#475569", rim: "#94a3b8", glow: [100, 116, 139] };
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

function collectSnapshotCountMap() {
  const map = new Map();
  const details = getAdvisorGuestDetails();
  if (Array.isArray(details) && details.length > 0) {
    for (const d of details) {
      if (!d || !d.vmid || !d.type) continue;
      const snaps = Array.isArray(d.snapshots)
        ? d.snapshots.filter((s) => s && s.name && s.name !== "current")
        : [];
      if (snaps.length > 0) {
        map.set(`${d.type}/${d.vmid}`, snaps.length);
      }
    }
  }
  // Seeded --mock-pve guests (qemu/100 & lxc/200) have snapshots immediately on first frame
  if (map.size === 0 && Boolean(getState().meta?.mock_pve)) {
    map.set("qemu/100", 3);
    map.set("lxc/200", 2);
  }
  return map;
}

// =============================================================================
// 5. Interactive Living Stellar Cosmos / Basalt 3D View Component
// =============================================================================

export function createPrism3dView({
  scope = "cluster",
  nodeName = null,
  compact = false,
  overlayToolbar = false,
  galaxyClusters = null,
  onJumpToClusterResource = null,
  initialLens = "cosmos",
  forceRenderer = null,
} = {}) {
  let destroyed = false;
  let currentNodeScope = scope === "node" ? nodeName : null;
  let currentGalaxyClusters = Array.isArray(galaxyClusters) ? galaxyClusters : [];
  let lens = initialLens === "basalt" ? "basalt" : "cosmos";
  let metricMode = "allocated";
  let autoRotate = false;
  let particlesEnabled = true;
  let hudVisible = true;
  let userAdjustedCamera = false;
  let fullscreenMode = "none"; // none | native | theater
  let rafId = null;
  let lastFrameTimeMs = 0;
  let frameCount = 0;
  let sleeping = false;
  let hiddenPaused = false;
  let dirty = true;
  let particlePhase = 0;
  let orbitPhaseRad = 0;
  let demoPulseUntilMs = 0;
  let demoPulseArcs = [];

  let viewportW = 800;
  let viewportH = compact ? 340 : 520;
  let palette = readCanvasPalette();

  let scene = null;
  const camState = {
    camera: createDefaultCamera(compact ? { zoom: 1.12, distance: 560 } : {}),
    velYaw: 0,
    velPitch: 0,
    velTargetX: 0,
    velTargetY: 0,
    velTargetZ: 0,
    flyDistance: 340,
  };
  let flyToTargetId = null; // prism id OR "island:<node>"
  let inertiaActive = false;
  const animStates = new Map();

  let lastProjectedPrisms = [];
  let lastProjectedIslands = [];
  let lastActiveArcs = [];

  let hoveredPrismId = null;
  let selectedPrismId = null;
  let lastHudSig = "";
  let lastInspectorSig = "";
  let lastLockHudSig = "";

  // Pointer, Touch Pinch/Pan, Right-Drag & Radial Actions Menu state
  const activePointers = new Map();
  let pinchStartDist = 0;
  let pinchStartZoom = 1;
  let touchMidPrev = null;
  let orbitState = null; // { pointerId, lastX, lastY, moved }
  let panState = null; // { pointerId, button, startX, startY, lastX, lastY, moved }
  let prismDragCandidate = null;
  let lastRightDragMoved = false;
  let lastRightUpMs = 0;
  let radialMenuTarget = null; // { kind: "prism"|"island"|"scene", item, x, y }

  // ---------------------------------------------------------------------------
  // DOM Shell (XSS-Safe, Zero innerHTML, Persistent HUDs)
  // ---------------------------------------------------------------------------

  const lensButtons = new Map();
  const lensGroup = el("div", {
    className: "prism-lens-group",
    role: "radiogroup",
    "aria-label": "3D Engine Lens",
  });
  for (const lm of LENS_MODES) {
    const btn = el("button", {
      type: "button",
      role: "radio",
      className: `btn btn-sm ${lm.id === lens ? "btn-primary" : "btn-secondary"} prism-lens-btn`,
      dataset: { prismLens: lm.id },
      "aria-checked": String(lm.id === lens),
      text: safeT(lm.labelKey, lm.fallbackLabel),
      onClick: () => setLens(lm.id),
    });
    lensButtons.set(lm.id, btn);
    lensGroup.appendChild(btn);
  }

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
      text: compact ? m.shortLabel : m.shortLabel,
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
    title: "Toggle Living Cosmos Orbits & 3D Energy Beams",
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

  const hudToggleBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { prismAction: "toggle-hud" },
    "aria-pressed": "true",
    title: "Toggle 3D Labels & HUD Overlays (Shortcut: H)",
    text: safeT("prism.hudToggle", "HUD (H)"),
    onClick: () => toggleHud(),
  });

  const fullscreenBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { prismAction: "fullscreen" },
    "aria-pressed": "false",
    title: "Toggle Fullscreen / Theater Mode",
    text: safeT("prism.fullscreen", "⛶ Fullscreen"),
    onClick: () => toggleFullscreen(),
  });

  const isMockMode = Boolean(getState().meta?.mock_pve);
  const demoPulseBtn = isMockMode
    ? el("button", {
        type: "button",
        className: "btn btn-sm btn-warn prism-demo-btn",
        dataset: { prismAction: "demo-pulse" },
        title: "Simulate glowing 3D Migration, Replication & vzdump Backup particle beams",
        text: "⚡ Demo Pulse",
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
    lensGroup,
    modeGroup,
    el(
      "div",
      { className: "prism-controls-group" },
      fitBtn,
      autoRotateBtn,
      particlesBtn,
      hudToggleBtn,
      fullscreenBtn,
      demoPulseBtn,
      statusPillEl
    )
  );

  // Underlying WebGL2 HDR backdrop canvas (pointer-events: none, pooled across mounts) + top Canvas2D canvas
  const allowSoftwareGl = forceRenderer === "webgl2";
  let glCanvas = null;
  let glRenderer = null;
  if (forceRenderer !== "canvas2d" && !allowSoftwareGl && glBackdropPool.length > 0) {
    const pooled = glBackdropPool.pop();
    if (pooled?.canvas && pooled?.renderer) {
      glCanvas = pooled.canvas;
      glCanvas.className = "prism-gl-canvas";
      glCanvas.setAttribute("aria-hidden", "true");
      glRenderer = pooled.renderer;
    }
  }
  if (!glCanvas) {
    glCanvas = el("canvas", {
      className: "prism-gl-canvas",
      "aria-hidden": "true",
    });
    if (forceRenderer !== "canvas2d") {
      glRenderer = createWebGl2Backdrop(glCanvas, { allowSoftware: allowSoftwareGl });
    }
  }
  let rendererBackend = glRenderer ? "webgl2" : "canvas2d";
  let webglContextLost = false;
  glCanvas.hidden = !glRenderer;

  // Interactive Canvas — intentionally NO tabindex so global Ctrl+K always works!
  const canvas = el("canvas", {
    className: "prism-canvas",
    "aria-label": "Living Stellar Cosmos 3D Datacenter Engine",
  });
  const ctx = canvas.getContext("2d");

  // Persistent Floating Hover HUD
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

  // Persistent Fly-To Target Lock HUD
  const lockHudTitleEl = el("strong", { className: "prism-lock-title" });
  const lockHudMetaEl = el("span", { className: "mono muted prism-lock-meta" });
  const lockUnlockBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { prismAction: "unlock" },
    text: safeT("prism.unlockEsc", "Unlock (Esc)"),
    onClick: () => unlockFlyTo({ reset: false }),
  });
  const lockHudEl = el(
    "div",
    { className: "prism-lock-hud", dataset: { prismLockHud: "1" }, hidden: true },
    el("span", { className: "badge badge-info", text: safeT("prism.lockTarget", "Locked") }),
    lockHudTitleEl,
    lockHudMetaEl,
    lockUnlockBtn
  );

  // Persistent Stationary Right-Click Radial Actions Menu
  const radialMenuEl = el("div", {
    className: "prism-radial-menu",
    role: "menu",
    dataset: { prismRadial: "1" },
    hidden: true,
  });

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
    "aria-label": "3D Quick Inspector",
    hidden: true,
  });

  const legendBarEl = el("div", { className: "prism-legend-bar muted" });

  function renderLegendBar() {
    clear(legendBarEl);
    if (lens === "cosmos") {
      legendBarEl.append(
        el("span", { className: "prism-legend-item", text: "☀ Reactor Sun: PVE Node (CPU/°C)" }),
        el("span", { className: "prism-legend-item", text: "✦ Orbiting Craft: QEMU/LXC · ● Moonlets: Snapshots" }),
        el("span", { className: "prism-legend-item", text: "🪨 Outer Belt: Stopped · ◠ Arcs: Storage" }),
        el("span", {
          className: "prism-legend-item",
          text: "Left-drag: Orbit · Right/Shift-drag: Pan · Right-click: Radial Menu · Dbl-click/Enter: Fly-To · H: HUD",
        })
      );
    } else {
      legendBarEl.append(
        el("span", { className: "prism-legend-item", text: "⬡ Hex Prism: QEMU VM" }),
        el("span", { className: "prism-legend-item", text: "⯃ Oct Prism: LXC Container" }),
        el("span", { className: "prism-legend-item", text: "◈ Monolith: Storage Pool" }),
        el("span", {
          className: "prism-legend-item",
          text:
            scope === "galaxy"
              ? "Each ring represents an independent Proxmox VE Cluster Archipelago · Right-drag pan · Right-click Radial Menu"
              : "Drag guest onto another Node Island to Migrate · Right-drag pan · Dbl-click Fly-To · H: HUD",
        })
      );
    }
  }
  renderLegendBar();

  const stageEl = el(
    "div",
    {
      className: `prism-stage is-lens-${lens}${compact ? " is-compact" : ""}${overlayToolbar ? " is-overlay-toolbar" : ""}`,
    },
    glCanvas,
    canvas,
    overlayToolbar ? toolbarEl : null,
    hudEl,
    lockHudEl,
    radialMenuEl,
    dragBannerEl,
    inspectorEl,
    overlayToolbar ? legendBarEl : null
  );

  const rootEl = el(
    "div",
    {
      className: `prism-matrix-root is-lens-${lens}${compact ? " is-compact" : ""}${overlayToolbar ? " is-overlay-toolbar" : ""}`,
      dataset: { prismScope: scope, prismNode: currentNodeScope || "", prismLensActive: lens },
    },
    overlayToolbar ? null : toolbarEl,
    stageEl,
    overlayToolbar ? null : legendBarEl
  );

  // ---------------------------------------------------------------------------
  // Scene Sync, Lens Switching, Fly-To Lock, Fullscreen & HUD Toggle
  // ---------------------------------------------------------------------------

  function buildActiveScene() {
    const snapCounts = collectSnapshotCountMap();
    if (lens === "cosmos") {
      return scope === "galaxy"
        ? buildGalaxyStellarScene(currentGalaxyClusters, {
            metricMode,
            snapshotCountsByGuestId: snapCounts,
            orbitPhaseRad,
            isLight: palette.isLight,
          })
        : buildStellarCosmosScene({
            nodes: getNodes(),
            guests: getGuests(),
            storages: getStorages(),
            metricMode,
            scopeNode: currentNodeScope,
            snapshotCountsByGuestId: snapCounts,
            orbitPhaseRad,
            isLight: palette.isLight,
          });
    }
    return scope === "galaxy"
      ? buildGalaxyBasaltScene(currentGalaxyClusters, { metricMode })
      : buildBasaltMatrixScene({
          nodes: getNodes(),
          guests: getGuests(),
          storages: getStorages(),
          metricMode,
          scopeNode: currentNodeScope,
        });
  }

  function syncSceneFromStore({ injectImpulse = true, initialFit = false } = {}) {
    const nextScene = buildActiveScene();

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
      userAdjustedCamera = false;
      camState.camera = createDefaultCamera({
        distance: computeAspectAwareFitDistance(nextScene),
        zoom: compact ? 1.12 : 1.0,
        targetX: 0,
        targetY: lens === "cosmos" ? 10 : 16,
        targetZ: 0,
        panX: 0,
        panY: 0,
      });
      camState.velYaw = 0;
      camState.velPitch = 0;
      camState.velTargetX = 0;
      camState.velTargetY = 0;
      camState.velTargetZ = 0;
    }

    if (selectedPrismId && !scene.prismsById.has(selectedPrismId)) {
      selectedPrismId = null;
      inspectorEl.hidden = true;
    } else if (selectedPrismId) {
      renderInspector(scene.prismsById.get(selectedPrismId));
    }

    if (flyToTargetId && !resolveLockTargetWorldPoint()) {
      unlockFlyTo({ reset: false });
    } else if (flyToTargetId) {
      updateLockHud();
    }

    dirty = true;
    wakeLoop();
  }

  function setLens(nextLens) {
    const clean = nextLens === "basalt" ? "basalt" : "cosmos";
    if (clean === lens) return;
    lens = clean;
    rootEl.dataset.prismLensActive = lens;
    rootEl.classList.toggle("is-lens-cosmos", lens === "cosmos");
    rootEl.classList.toggle("is-lens-basalt", lens === "basalt");
    stageEl.classList.toggle("is-lens-cosmos", lens === "cosmos");
    stageEl.classList.toggle("is-lens-basalt", lens === "basalt");
    for (const [id, btn] of lensButtons.entries()) {
      const act = id === lens;
      btn.className = `btn btn-sm ${act ? "btn-primary" : "btn-secondary"} prism-lens-btn`;
      btn.setAttribute("aria-checked", String(act));
    }
    closeRadialMenu();
    renderLegendBar();
    syncSceneFromStore({ injectImpulse: true, initialFit: true });
    if (ctx && scene && viewportW > 0 && viewportH > 0) {
      renderFrame(typeof performance !== "undefined" ? performance.now() : Date.now());
    }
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
    for (const anim of animStates.values()) {
      anim.glow = Math.max(anim.glow, 0.65);
    }
    dirty = true;
    if (ctx && scene && viewportW > 0 && viewportH > 0) {
      renderFrame(typeof performance !== "undefined" ? performance.now() : Date.now());
    }
    wakeLoop();
  }

  function computeAspectAwareFitDistance(targetScene) {
    const baseDist = targetScene?.fitDistance || (compact ? 560 : 680);
    const boundR = Number(targetScene?.boundingRadius) || 0;
    if (boundR <= 0) return baseDist;
    const minDim = Math.max(260, Math.min(viewportW, viewportH));
    const zoomFactor = compact ? 1.12 : 1.0;
    const focal = 760 * zoomFactor;
    const sphereDist = (boundR * focal) / (minDim * 0.41);
    return clamp(Math.max(baseDist * 0.85, sphereDist), 380, 2900);
  }

  function fitScene() {
    userAdjustedCamera = false;
    flyToTargetId = null;
    lockHudEl.hidden = true;
    lastLockHudSig = "";
    closeRadialMenu();
    const dist = computeAspectAwareFitDistance(scene);
    camState.camera = createDefaultCamera({
      distance: dist,
      zoom: compact ? 1.12 : 1.0,
      targetX: 0,
      targetY: lens === "cosmos" ? 10 : 16,
      targetZ: 0,
      panX: 0,
      panY: 0,
    });
    camState.velYaw = 0;
    camState.velPitch = 0;
    camState.velTargetX = 0;
    camState.velTargetY = 0;
    camState.velTargetZ = 0;
    dirty = true;
    if (ctx && scene && viewportW > 0 && viewportH > 0) {
      renderFrame(typeof performance !== "undefined" ? performance.now() : Date.now());
    }
    wakeLoop();
  }

  function resolveLockTargetWorldPoint() {
    if (!flyToTargetId || !scene) return null;
    const p = scene.prismsById.get(flyToTargetId);
    if (p) {
      const anim = animStates.get(p.id);
      const y = lens === "cosmos" ? Number(p.y) || 20 : (anim ? anim.currentHeight : p.metric.targetHeight) * 0.55;
      return { x: p.x, y, z: p.z, kind: "prism", item: p };
    }
    const isl = scene.islands.find((i) => i.id === flyToTargetId || `island:${i.node}` === flyToTargetId);
    if (isl) {
      return { x: isl.cx, y: lens === "cosmos" ? 26 : 16, z: isl.cz, kind: "island", item: isl };
    }
    return null;
  }

  function updateLockHud() {
    const resolved = resolveLockTargetWorldPoint();
    if (!resolved) {
      lockHudEl.hidden = true;
      lastLockHudSig = "";
      return;
    }
    let title = "";
    let meta = "";
    if (resolved.kind === "prism") {
      const p = resolved.item;
      title = p.kind === "storage" ? `Storage ${p.storage}` : `${p.shortLabel} · ${p.name}`;
      meta = `${p.node} · ${p.metric?.formattedValue || p.status}`;
    } else {
      const isl = resolved.item;
      const nObj = isl.entity || {};
      const temp = nObj.sensors?.hottest_celsius;
      title = `Node ${isl.node}`;
      meta = `CPU ${formatPct(nObj.cpu)}${Number.isFinite(temp) ? ` · ${temp.toFixed(1)}°C` : ""}`;
    }
    const sig = `${flyToTargetId}|${title}|${meta}`;
    if (sig !== lastLockHudSig) {
      lastLockHudSig = sig;
      lockHudTitleEl.textContent = title;
      lockHudMetaEl.textContent = meta;
    }
    lockHudEl.hidden = !hudVisible;
  }

  function lockFlyToTarget(targetId) {
    if (!targetId || !scene) return;
    userAdjustedCamera = true;
    flyToTargetId = targetId;
    camState.velTargetX = 0;
    camState.velTargetY = 0;
    camState.velTargetZ = 0;
    const isIsland = targetId.startsWith("island:");
    camState.flyDistance = isIsland ? 430 : 300;
    if (!isIsland && scene.prismsById.has(targetId)) {
      selectedPrismId = targetId;
      renderInspector(scene.prismsById.get(targetId));
    }
    updateLockHud();
    dirty = true;
    wakeLoop();
  }

  function unlockFlyTo({ reset = false } = {}) {
    flyToTargetId = null;
    lockHudEl.hidden = true;
    lastLockHudSig = "";
    if (reset) {
      fitScene();
    } else {
      dirty = true;
      wakeLoop();
    }
  }

  function toggleHud(forceVal = null) {
    hudVisible = forceVal === null ? !hudVisible : Boolean(forceVal);
    rootEl.classList.toggle("is-hud-hidden", !hudVisible);
    hudToggleBtn.setAttribute("aria-pressed", String(hudVisible));
    hudToggleBtn.className = `btn btn-sm ${hudVisible ? "btn-primary" : "btn-secondary"}`;
    if (!hudVisible) {
      hudEl.hidden = true;
      lockHudEl.hidden = true;
    } else if (flyToTargetId) {
      updateLockHud();
    }
    dirty = true;
    wakeLoop();
  }

  function syncFullscreenUi() {
    const isFs = fullscreenMode !== "none";
    rootEl.classList.toggle("is-theater-fullscreen", fullscreenMode === "theater");
    rootEl.classList.toggle("is-fullscreen-active", isFs);
    rootEl.dataset.prismFullscreen = fullscreenMode;
    fullscreenBtn.setAttribute("aria-pressed", String(isFs));
    fullscreenBtn.className = `btn btn-sm ${isFs ? "btn-primary" : "btn-secondary"}`;
    fullscreenBtn.textContent = isFs
      ? safeT("prism.exitFullscreen", "✕ Exit Fullscreen")
      : safeT("prism.fullscreen", "⛶ Fullscreen");
    resizeCanvas();
  }

  function exitFullscreen() {
    if (fullscreenMode === "native") {
      fullscreenMode = "none";
      if (typeof document !== "undefined" && document.fullscreenElement === rootEl) {
        try {
          const p = document.exitFullscreen?.();
          if (p && typeof p.catch === "function") p.catch(() => {});
        } catch {
          // ignore exitFullscreen errors
        }
      }
      syncFullscreenUi();
      return;
    }
    if (fullscreenMode === "theater") {
      fullscreenMode = "none";
      syncFullscreenUi();
    }
  }

  function toggleFullscreen() {
    if (fullscreenMode !== "none") {
      exitFullscreen();
      return;
    }
    const hasUserActivation =
      typeof navigator === "undefined" ||
      !navigator.userActivation ||
      navigator.userActivation.isActive === true;
    const canNative =
      hasUserActivation &&
      typeof document !== "undefined" &&
      document.fullscreenEnabled !== false &&
      typeof rootEl.requestFullscreen === "function";
    if (canNative) {
      try {
        const res = rootEl.requestFullscreen();
        if (res && typeof res.then === "function") {
          fullscreenMode = "theater";
          syncFullscreenUi();
          res
            .then(() => {
              if (!destroyed && document.fullscreenElement === rootEl) {
                fullscreenMode = "native";
                syncFullscreenUi();
              }
            })
            .catch(() => {
              if (!destroyed) {
                fullscreenMode = "theater";
                syncFullscreenUi();
              }
            });
          return;
        }
      } catch {
        // fall through to theater mode
      }
    }
    fullscreenMode = "theater";
    syncFullscreenUi();
  }

  function onFullscreenChange() {
    if (destroyed) return;
    if (typeof document !== "undefined" && document.fullscreenElement === rootEl) {
      fullscreenMode = "native";
      syncFullscreenUi();
    } else if (fullscreenMode === "native") {
      fullscreenMode = "none";
      syncFullscreenUi();
    }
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

    for (const [id, anim] of animStates.entries()) {
      const involved = arcs.some((a) => a.sourcePrismId === id || a.targetPrismId === id);
      anim.glow = involved ? 1.0 : Math.max(anim.glow, 0.55);
    }

    dirty = true;
    wakeLoop();
    showToast(`Triggered ${arcs.length} 3D Migration / Replication / Backup energy arc(s)`, "info");
  }

  // ---------------------------------------------------------------------------
  // Radial Actions Menu (Stationary Right-Click)
  // ---------------------------------------------------------------------------

  function closeRadialMenu() {
    radialMenuTarget = null;
    radialMenuEl.hidden = true;
    clear(radialMenuEl);
  }

  function openRadialMenu(pt) {
    if (!scene) return;
    const hitPrism = hitTestPrismAtPoint(pt.x, pt.y, lastProjectedPrisms);
    const hitIsland = hitPrism ? null : hitTestNodeIslandAtPoint(pt.x, pt.y, lastProjectedIslands);

    const actions = [];
    let title = "";
    let targetId = "scene";

    if (hitPrism) {
      const p = hitPrism.prism;
      targetId = p.id;
      title = p.kind === "storage" ? `Storage ${p.storage}` : `${p.shortLabel} · ${p.name}`;
      actions.push({
        id: "fly-to",
        label: safeT("prism.radialFlyTo", "🎯 Fly-To Lock"),
        run: () => lockFlyToTarget(p.id),
      });
      if (p.kind === "storage") {
        const jumpId = p.rawId || p.id;
        actions.push(
          {
            id: "browse",
            label: safeT("prism.radialBrowse", "📂 Browse Content"),
            run: () =>
              p.clusterId && typeof onJumpToClusterResource === "function"
                ? onJumpToClusterResource(p.clusterId, jumpId, "content")
                : selectResource(jumpId, "content"),
          },
          {
            id: "jump",
            label: safeT("prism.radialInspect", "↗ Open Summary"),
            run: () =>
              p.clusterId && typeof onJumpToClusterResource === "function"
                ? onJumpToClusterResource(p.clusterId, jumpId, "summary")
                : selectResource(jumpId, "summary"),
          }
        );
      } else {
        const g = p.entity || {};
        const isRunning = g.status === "running" && !g.template;
        const isForeign = Boolean(p.clusterId && scope === "galaxy");
        if (!isForeign && !g.template) {
          actions.push({
            id: "pip",
            label: safeT("prism.radialPip", "⧉ PiP Console"),
            run: () => openFloatingPipConsole(g),
          });
          actions.push({
            id: "power",
            label: isRunning
              ? safeT("prism.radialStop", "■ Stop Guest")
              : safeT("prism.radialStart", "▶ Start Guest"),
            run: () => runGuestPower(g, isRunning ? "stop" : "start"),
          });
        }
        if (!isForeign && scene.islands.length >= 2 && !g.template) {
          actions.push({
            id: "migrate",
            label: safeT("prism.radialMigrate", "⇄ Migrate..."),
            run: () => openMigrateGuestModal(g),
          });
        }
        actions.push({
          id: "jump",
          label: safeT("prism.radialInspect", "↗ Open Summary"),
          run: () => {
            const jumpId = p.rawId || g.id;
            if (p.clusterId && typeof onJumpToClusterResource === "function") {
              onJumpToClusterResource(p.clusterId, jumpId, "summary");
            } else {
              selectResource(jumpId, "summary");
            }
          },
        });
      }
      radialMenuTarget = { kind: "prism", id: p.id };
    } else if (hitIsland) {
      const isl = hitIsland.island;
      targetId = isl.id;
      title = `Node ${isl.node}`;
      actions.push(
        {
          id: "fly-to",
          label: safeT("prism.radialFlyTo", "🎯 Fly-To Lock"),
          run: () => lockFlyToTarget(isl.id),
        },
        {
          id: "shell",
          label: safeT("prism.radialShell", ">_ Host Shell"),
          run: () => {
            if (isl.clusterId && typeof onJumpToClusterResource === "function") {
              onJumpToClusterResource(isl.clusterId, `node/${isl.node}`, "shell");
            } else {
              selectResource(`node/${isl.node}`, "shell");
            }
          },
        },
        {
          id: "jump",
          label: safeT("prism.radialInspect", "↗ Open Summary"),
          run: () => {
            if (isl.clusterId && typeof onJumpToClusterResource === "function") {
              onJumpToClusterResource(isl.clusterId, `node/${isl.node}`, "summary");
            } else {
              selectResource(`node/${isl.node}`, "summary");
            }
          },
        }
      );
      radialMenuTarget = { kind: "island", id: isl.id };
    } else {
      title = lens === "cosmos" ? "Stellar Cosmos" : "Basalt Cyber-Grid";
      actions.push(
        { id: "fit", label: safeT("prism.radialFit", "◎ Fit / Reset"), run: () => fitScene() },
        {
          id: "switch-lens",
          label: safeT("prism.radialSwitchLens", "✦ Switch Lens"),
          run: () => setLens(lens === "cosmos" ? "basalt" : "cosmos"),
        },
        {
          id: "autorotate",
          label: safeT("prism.radialAutoRotate", "↻ Auto-Rotate"),
          run: () => autoRotateBtn.click(),
        },
        {
          id: "fullscreen",
          label: safeT("prism.radialFullscreen", "⛶ Fullscreen"),
          run: () => toggleFullscreen(),
        },
        {
          id: "toggle-hud",
          label: safeT("prism.radialHud", "👁 Toggle HUD"),
          run: () => toggleHud(),
        }
      );
      radialMenuTarget = { kind: "scene", id: "scene" };
    }

    clear(radialMenuEl);
    radialMenuEl.dataset.prismRadialTarget = targetId;
    radialMenuEl.appendChild(
      el("div", { className: "prism-radial-center mono", text: title })
    );

    const ringRadius = Math.min(78, Math.max(54, Math.min(viewportW, viewportH) * 0.16));
    const count = actions.length;
    actions.forEach((act, idx) => {
      const a = -Math.PI * 0.5 + (idx * Math.PI * 2) / Math.max(1, count);
      const ox = Math.round(Math.cos(a) * ringRadius);
      const oy = Math.round(Math.sin(a) * ringRadius);
      radialMenuEl.appendChild(
        el("button", {
          type: "button",
          role: "menuitem",
          className: "btn btn-sm btn-secondary prism-radial-item",
          dataset: { prismRadialAction: act.id },
          style: {
            transform: `translate(-50%, -50%) translate(${ox}px, ${oy}px)`,
          },
          text: act.label,
          onClick: (ev) => {
            ev.stopPropagation();
            closeRadialMenu();
            act.run();
          },
        })
      );
    });

    const marginX = ringRadius + 68;
    const marginY = ringRadius + 32;
    const cx = clamp(pt.x, Math.min(marginX, viewportW * 0.5), Math.max(viewportW * 0.5, viewportW - marginX));
    const cy = clamp(pt.y, Math.min(marginY, viewportH * 0.5), Math.max(viewportH * 0.5, viewportH - marginY));
    radialMenuEl.style.left = `${Math.round(cx)}px`;
    radialMenuEl.style.top = `${Math.round(cy)}px`;
    radialMenuEl.hidden = false;
  }

  // ---------------------------------------------------------------------------
  // Floating Hover HUD & Click Quick Inspector
  // ---------------------------------------------------------------------------

  function updateHoverHud(prism, clientLocalX, clientLocalY) {
    if (!prism || !hudVisible) {
      if (!hudEl.hidden) hudEl.hidden = true;
      lastHudSig = "";
      return;
    }

    const anim = animStates.get(prism.id);
    const glowPct = Math.round((anim?.glow || 0) * 100);
    const sig = `${prism.id}|${lens}|${metricMode}|${prism.status}|${prism.metric?.formattedValue}|${glowPct}`;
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
      const roleDesc =
        lens === "cosmos"
          ? prism.isAsteroid
            ? "Outer-Belt Asteroid (Stopped)"
            : prism.kind === "storage"
              ? "Storage Capacity Relay"
              : prism.kind === "lxc"
                ? "Orbital LXC Satellite"
                : "QEMU Starship"
          : prism.kind === "lxc"
            ? "Octagonal LXC Prism"
            : prism.kind === "storage"
              ? "Basalt Storage Monolith"
              : "Hexagonal QEMU Prism";
      hudNodeEl.textContent = `${
        prism.clusterName ? `Cluster: ${prism.clusterName} · ` : ""
      }Node: ${prism.node} · ${roleDesc}`;
      hudMetricEl.textContent = `${METRIC_MODES.find((m) => m.id === metricMode)?.shortLabel || "Metric"}: ${prism.metric?.formattedValue || "—"}`;
      if (prism.kind === "storage") {
        hudStatsEl.textContent = `Plugin: ${prism.entity?.plugintype || "dir"} · ${prism.entity?.shared ? "Shared" : "Local"}`;
        hudIoEl.textContent = `Luminescence: ${glowPct}%`;
        hudHintEl.textContent = "Click to inspect · Dbl-click to Fly-To · Right-click for actions";
      } else {
        const g = prism.entity || {};
        hudStatsEl.textContent = `CPU ${g.status === "running" ? formatPct(g.cpu) : "—"} (${g.maxcpu || 0} vCPU) · RAM ${formatBytes(g.mem)} / ${formatBytes(g.maxmem)}`;
        const snapPart = prism.snapshotCount > 0 ? ` · ${prism.snapshotCount} snap moonlet${prism.snapshotCount === 1 ? "" : "s"}` : "";
        hudIoEl.textContent = `I/O ${formatRate(prism.metric?.totalIoBps || 0)}${snapPart}`;
        hudHintEl.textContent = prism.draggable
          ? "Click inspect · Dbl-click Fly-To · Right-click Radial · Drag onto another Node to Migrate"
          : "Click inspect · Dbl-click Fly-To · Right-click Radial Menu";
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
            dataset: { prismInspectorAction: "fly-to" },
            text: "🎯 Fly-To",
            onClick: () => lockFlyToTarget(prism.id),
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
          title: "Launch Floating Picture-in-Picture Console over the 3D Engine",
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
  // Dual-Backend Renderer (WebGL2 HDR Backdrop + High-FX Canvas2D Overlay/Fallback)
  // ---------------------------------------------------------------------------

  function resizeCanvas() {
    if (destroyed) return;
    const rect = stageEl.getBoundingClientRect();
    const w = Math.max(240, Math.floor(rect.width || stageEl.clientWidth || 800));
    const h = Math.max(220, Math.floor(rect.height || stageEl.clientHeight || (compact ? 340 : 520)));
    const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);
    const sizeChanged = w !== viewportW || h !== viewportH;
    viewportW = w;
    viewportH = h;
    const pw = Math.round(w * dpr);
    const ph = Math.round(h * dpr);
    if (canvas.width !== pw || canvas.height !== ph) {
      canvas.width = pw;
      canvas.height = ph;
    }
    if (glRenderer && (glCanvas.width !== pw || glCanvas.height !== ph)) {
      glCanvas.width = pw;
      glCanvas.height = ph;
    }
    if (ctx) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    if (sizeChanged && scene && !userAdjustedCamera && !flyToTargetId) {
      camState.camera = createDefaultCamera({
        distance: computeAspectAwareFitDistance(scene),
        zoom: compact ? 1.12 : 1.0,
        targetX: 0,
        targetY: lens === "cosmos" ? 10 : 16,
        targetZ: 0,
        panX: 0,
        panY: 0,
      });
    }
    dirty = true;
    wakeLoop();
  }

  function renderCosmosBackdrop2D(w, h, timeSec, cam, vp, basis) {
    const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
    bgGrad.addColorStop(0, palette.cosmosTop);
    bgGrad.addColorStop(1, palette.cosmosBottom);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, w, h);

    // 3D-projected luminous Galactic Core bulge glow
    const coreProj = projectPoint3D({ x: 0, y: -28, z: 0 }, cam, vp, basis);
    if (coreProj.visible) {
      const coreR = clamp(240 * coreProj.scale, 65, Math.max(w, h) * 0.45);
      const cGrad = ctx.createRadialGradient(coreProj.x, coreProj.y, 4, coreProj.x, coreProj.y, coreR);
      cGrad.addColorStop(0, "rgba(255, 232, 168, 0.24)");
      cGrad.addColorStop(0.32, "rgba(56, 189, 248, 0.12)");
      cGrad.addColorStop(0.68, "rgba(139, 92, 246, 0.06)");
      cGrad.addColorStop(1, "rgba(4, 7, 18, 0)");
      ctx.fillStyle = cGrad;
      ctx.fillRect(0, 0, w, h);
    }

    // Genuine 3D-projected logarithmic spiral galaxy particle field (strided for crisp 60fps Canvas2D)
    const field = scene.galaxyField;
    if (field && field.packed && field.count > 0) {
      const packed = field.packed;
      const stride = field.floatsPerParticle || 11;
      const step = Math.max(1, field.canvas2dStride || 8);

      // Pass 1: subtle dark cosmic dust lanes
      ctx.save();
      for (let i = 0; i < field.count; i += step) {
        const o = i * stride;
        if (packed[o + 9] < 0.5) continue;
        const a = packed[o] + timeSec * packed[o + 3];
        const rad = packed[o + 1];
        const wy = packed[o + 2] + Math.sin(timeSec * 0.55 + packed[o + 10]) * 3.0;
        const p2 = projectPoint3D(
          { x: Math.cos(a) * rad, y: wy, z: Math.sin(a) * rad },
          cam,
          vp,
          basis
        );
        if (!p2.visible || p2.x < -28 || p2.x > w + 28 || p2.y < -28 || p2.y > h + 28) continue;
        const sr = clamp(packed[o + 8] * p2.scale * 0.9, 2.5, 18);
        ctx.fillStyle = `rgba(8, 12, 26, ${(packed[o + 7] * 0.72).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(p2.x, p2.y, sr, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      // Pass 2: luminous additive spiral arms, core bulge & outer halo stars
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      for (let i = 0; i < field.count; i += step) {
        const o = i * stride;
        if (packed[o + 9] >= 0.5) continue;
        const a = packed[o] + timeSec * packed[o + 3];
        const rad = packed[o + 1];
        const wy = packed[o + 2] + Math.sin(timeSec * 0.55 + packed[o + 10]) * 3.0;
        const p2 = projectPoint3D(
          { x: Math.cos(a) * rad, y: wy, z: Math.sin(a) * rad },
          cam,
          vp,
          basis
        );
        if (!p2.visible || p2.x < -12 || p2.x > w + 12 || p2.y < -12 || p2.y > h + 12) continue;
        const twinkle = 0.76 + 0.24 * Math.sin(timeSec * 1.9 + packed[o + 10]);
        const depthFade = clamp(1.25 - p2.depth / 4200, 0.16, 1.0);
        const alpha = packed[o + 7] * twinkle * depthFade;
        const r = Math.round(packed[o + 4] * 255);
        const g = Math.round(packed[o + 5] * 255);
        const b = Math.round(packed[o + 6] * 255);
        const sr = clamp(packed[o + 8] * p2.scale * 0.88, 0.85, 5.2);
        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(p2.x, p2.y, sr, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
    }
  }

  function renderCosmosScene(nowMs, vp, basis) {
    const w = vp.width;
    const h = vp.height;
    const timeSec = nowMs * 0.001;
    const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);
    const glSprites = [];
    const draggingMigrate = Boolean(prismDragCandidate && prismDragCandidate.active);

    // Project islands / gravity wells for Drag-to-Migrate & Fly-To
    const projectedIslands = [];
    for (const isl of scene.islands) {
      const sunY = 26;
      const centerP = projectPoint3D({ x: isl.cx, y: sunY, z: isl.cz }, camState.camera, vp, basis);
      const deckProj = isl.deckPoly.map((p) =>
        projectPoint3D({ x: p.x, y: 0, z: p.z }, camState.camera, vp, basis)
      );
      projectedIslands.push({
        island: isl,
        node: isl.node,
        depth: centerP.depth,
        visible: centerP.visible,
        screenX: centerP.x,
        screenY: centerP.y,
        sunHitRadius: Math.max(24, (isl.sunRadius || 28) * centerP.scale * 1.15),
        deckPoly: deckProj,
        skirtPolys: [],
      });
    }
    lastProjectedIslands = projectedIslands;

    // Collect WebGL2 HDR glow sprites for suns + active guests first if WebGL2 active
    if (glRenderer && !webglContextLost) {
      for (const sun of scene.reactorSuns || []) {
        const p2 = projectPoint3D({ x: sun.x, y: sun.y, z: sun.z }, camState.camera, vp, basis);
        if (!p2.visible) continue;
        const pulse = 1 + 0.08 * Math.sin(timeSec * sun.appearance.pulseHz * Math.PI);
        const [cr, cg, cb] = sun.appearance.coronaRgb;
        glSprites.push({
          x: p2.x,
          y: p2.y,
          r: cr / 255,
          g: cg / 255,
          b: cb / 255,
          a: 0.78,
          size: sun.radius * p2.scale * 4.6 * sun.appearance.coronaScale * pulse,
        });
      }
      glRenderer.render({
        width: w,
        height: h,
        dpr,
        timeSec,
        yaw: camState.camera.yaw,
        pitch: camState.camera.pitch,
        isLight: palette.isLight,
        isCosmos: true,
        sprites: glSprites,
        galaxyField: scene.galaxyField,
        basis,
      });
      ctx.clearRect(0, 0, w, h);
    } else {
      renderCosmosBackdrop2D(w, h, timeSec, camState.camera, vp, basis);
    }

    // Galactic Cluster Perimeter Rings (Galaxy mode)
    if (Array.isArray(scene.archipelagos) && scene.archipelagos.length > 0) {
      ctx.save();
      for (const arch of scene.archipelagos) {
        const ring2d = arch.ringPoly.map((p) =>
          projectPoint3D({ x: p.x, y: -4, z: p.z }, camState.camera, vp, basis)
        );
        if (ring2d.some((pt) => !pt.visible)) continue;
        drawPolygonPath(ctx, ring2d);
        ctx.fillStyle = "rgba(56, 189, 248, 0.035)";
        ctx.fill();
        ctx.setLineDash([10, 7]);
        ctx.strokeStyle = arch.accent || "#38bdf8";
        ctx.lineWidth = 1.6;
        ctx.stroke();
        ctx.setLineDash([]);
      }
      ctx.restore();
    }

    // Keplerian Ecliptic Orbit Rings per Node Solar System
    ctx.save();
    for (const ring of scene.orbitRings || []) {
      const segs = 40;
      ctx.beginPath();
      let started = false;
      for (let i = 0; i <= segs; i++) {
        const a = (i * Math.PI * 2) / segs;
        const p2 = projectPoint3D(
          { x: ring.cx + Math.cos(a) * ring.radius, y: ring.y, z: ring.cz + Math.sin(a) * ring.radius },
          camState.camera,
          vp,
          basis
        );
        if (!p2.visible) continue;
        if (!started) {
          ctx.moveTo(p2.x, p2.y);
          started = true;
        } else {
          ctx.lineTo(p2.x, p2.y);
        }
      }
      if (ring.kind === "asteroid") {
        ctx.setLineDash([3, 6]);
        ctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
        ctx.lineWidth = 1;
      } else {
        ctx.setLineDash([]);
        ctx.strokeStyle = "rgba(125, 211, 252, 0.20)";
        ctx.lineWidth = 1;
      }
      ctx.stroke();
    }
    ctx.setLineDash([]);
    ctx.restore();

    // Drag-to-Migrate gravity-well drop highlight
    if (draggingMigrate && prismDragCandidate) {
      for (const pi of projectedIslands) {
        if (!pi.visible || pi.node === prismDragCandidate.prism.node) continue;
        const isHovered = prismDragCandidate.hoverTargetNode === pi.node;
        drawPolygonPath(ctx, pi.deckPoly);
        ctx.strokeStyle = isHovered ? "#22c55e" : "rgba(56, 189, 248, 0.72)";
        ctx.lineWidth = isHovered ? 3 : 1.6;
        ctx.stroke();
        if (isHovered) {
          ctx.fillStyle = "rgba(34, 197, 94, 0.14)";
          ctx.fill();
        }
      }
    }

    // Storage Capacity Arcs around each Node Sun
    ctx.save();
    for (const arc of scene.storageArcs || []) {
      const drawArcSegment = (endAngle, strokeStyle, lineWidth) => {
        const steps = 18;
        ctx.beginPath();
        let started = false;
        for (let i = 0; i <= steps; i++) {
          const a = arc.startAngle + ((endAngle - arc.startAngle) * i) / steps;
          const p2 = projectPoint3D(
            { x: arc.cx + Math.cos(a) * arc.radius, y: arc.y, z: arc.cz + Math.sin(a) * arc.radius },
            camState.camera,
            vp,
            basis
          );
          if (!p2.visible) continue;
          if (!started) {
            ctx.moveTo(p2.x, p2.y);
            started = true;
          } else {
            ctx.lineTo(p2.x, p2.y);
          }
        }
        ctx.strokeStyle = strokeStyle;
        ctx.lineWidth = lineWidth;
        ctx.lineCap = "round";
        ctx.stroke();
      };
      // Background track arc
      drawArcSegment(arc.endAngle, "rgba(148, 163, 184, 0.24)", 4.2);
      // Filled capacity arc
      drawArcSegment(arc.fillEndAngle, arc.color, 5.2);
    }
    ctx.restore();

    // Live Disk+Net I/O Plasma Beams from active guests to their host Reactor Sun
    if (particlesEnabled) {
      ctx.save();
      for (let bi = 0; bi < (scene.ioBeams || []).length; bi++) {
        const beam = scene.ioBeams[bi];
        const a = projectPoint3D(beam.src, camState.camera, vp, basis);
        const b = projectPoint3D(beam.dst, camState.camera, vp, basis);
        if (!a.visible || !b.visible) continue;
        ctx.strokeStyle = beam.color;
        ctx.globalAlpha = clamp(0.18 + beam.intensity * 0.42, 0.18, 0.65);
        ctx.lineWidth = 1.1 + beam.intensity * 1.4;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();

        // Traveling plasma pulse along beam
        const u = (particlePhase * (0.55 + beam.intensity * 0.5) + bi * 0.23) % 1;
        const px = a.x + (b.x - a.x) * u;
        const py = a.y + (b.y - a.y) * u;
        ctx.globalAlpha = 0.85;
        ctx.fillStyle = "#e0f2fe";
        ctx.beginPath();
        ctx.arc(px, py, 1.8 + beam.intensity * 1.4, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
    }

    // Build unified depth-sorted draw list of Reactor Suns, Orbiting Guests/Asteroids/Relays, and Moonlets
    const drawItems = [];
    const projectedPrisms = [];

    for (const sun of scene.reactorSuns || []) {
      const p2 = projectPoint3D({ x: sun.x, y: sun.y, z: sun.z }, camState.camera, vp, basis);
      if (p2.visible) {
        drawItems.push({ type: "sun", depth: p2.depth, sun, p2 });
      }
    }

    for (const m of scene.moonlets || []) {
      const p2 = projectPoint3D({ x: m.x, y: m.y, z: m.z }, camState.camera, vp, basis);
      if (p2.visible) {
        drawItems.push({ type: "moonlet", depth: p2.depth, moonlet: m, p2 });
      }
    }

    for (const p of scene.prisms) {
      const anim = animStates.get(p.id);
      const height = anim ? anim.currentHeight : p.metric.targetHeight;
      const glow = anim ? anim.glow : 0;
      const py = Number(p.y) || 20;
      const p2 = projectPoint3D({ x: p.x, y: py, z: p.z }, camState.camera, vp, basis);
      const screenR = clamp(p.radius * p2.scale, 7, 36);
      const sides = p.isAsteroid ? 7 : p.kind === "lxc" ? 8 : 6;
      const poly = [];
      for (let i = 0; i < sides; i++) {
        const a = p.rotationRad + (i * Math.PI * 2) / sides;
        const jag = p.isAsteroid ? 0.78 + ((hashSeed(`${p.id}:${i}`) % 42) / 100) : 1.0;
        poly.push({
          x: p2.x + Math.cos(a) * screenR * jag,
          y: p2.y + Math.sin(a) * screenR * jag,
        });
      }
      const pp = {
        id: p.id,
        prism: p,
        kind: p.kind,
        node: p.node,
        vmid: p.vmid,
        depth: p2.depth,
        visible: p2.visible,
        height,
        glow,
        screenX: p2.x,
        screenY: p2.y,
        topCenterX: p2.x,
        topCenterY: p2.y,
        scale: p2.scale,
        screenR,
        hitRadius: Math.max(12, screenR + 4),
        topPoly: poly,
        sidePolys: [],
        bbox: {
          minX: p2.x - screenR - 4,
          minY: p2.y - screenR - 4,
          maxX: p2.x + screenR + 4,
          maxY: p2.y + screenR + 4,
        },
      };
      projectedPrisms.push(pp);
      if (p2.visible) {
        drawItems.push({ type: "body", depth: p2.depth, pp });
      }
    }

    lastProjectedPrisms = projectedPrisms;

    // Painter's depth sort back-to-front
    drawItems.sort((a, b) => b.depth - a.depth);

    for (const item of drawItems) {
      if (item.type === "sun") {
        const { sun, p2 } = item;
        const app = sun.appearance;
        const sr = clamp(sun.radius * p2.scale, 12, 54);
        const pulse = 1 + 0.07 * Math.sin(timeSec * app.pulseHz * Math.PI);
        const [cr, cg, cb] = app.coronaRgb;
        const [kr, kg, kb] = app.coreRgb;

        ctx.save();
        ctx.globalCompositeOperation = "lighter";
        const haloR = sr * (2.35 * app.coronaScale * pulse);
        const grad = ctx.createRadialGradient(p2.x, p2.y, sr * 0.25, p2.x, p2.y, haloR);
        grad.addColorStop(0, `rgba(${kr}, ${kg}, ${kb}, 0.95)`);
        grad.addColorStop(0.32, `rgba(${cr}, ${cg}, ${cb}, 0.62)`);
        grad.addColorStop(0.68, `rgba(${cr}, ${cg}, ${cb}, 0.16)`);
        grad.addColorStop(1, `rgba(${cr}, ${cg}, ${cb}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(p2.x, p2.y, haloR, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        // Crisp reactor core sphere + magnetic containment ring
        const coreGrad = ctx.createRadialGradient(
          p2.x - sr * 0.28,
          p2.y - sr * 0.28,
          sr * 0.1,
          p2.x,
          p2.y,
          sr
        );
        coreGrad.addColorStop(0, "#ffffff");
        coreGrad.addColorStop(0.45, `rgb(${kr}, ${kg}, ${kb})`);
        coreGrad.addColorStop(1, `rgb(${cr}, ${cg}, ${cb})`);
        ctx.fillStyle = coreGrad;
        ctx.beginPath();
        ctx.arc(p2.x, p2.y, sr, 0, Math.PI * 2);
        ctx.fill();

        // Animated rotating solar corona plasma filaments
        ctx.save();
        ctx.globalCompositeOperation = "lighter";
        ctx.strokeStyle = `rgba(${cr}, ${cg}, ${cb}, 0.44)`;
        ctx.lineWidth = Math.max(1.1, sr * 0.075);
        for (let f = 0; f < 4; f++) {
          const fa = timeSec * (0.42 + app.effectiveHeat * 0.35) + (f * Math.PI) / 2;
          const arcSpan = 0.55 + 0.22 * Math.sin(timeSec * 1.4 + f * 1.7);
          const fRad = sr * (1.26 + 0.14 * Math.sin(timeSec * 1.8 + f * 2.1));
          ctx.beginPath();
          ctx.arc(p2.x, p2.y, fRad, fa, fa + arcSpan);
          ctx.stroke();
        }
        ctx.restore();

        ctx.strokeStyle = app.rimHex;
        ctx.lineWidth = flyToTargetId === `island:${sun.node}` ? 2.4 : 1.2;
        ctx.beginPath();
        const ringTilt = -0.22 + Math.sin(timeSec * 0.45) * 0.09;
        if (typeof ctx.ellipse === "function") {
          ctx.ellipse(p2.x, p2.y, sr * 1.48, sr * 0.46, ringTilt, 0, Math.PI * 2);
        } else {
          ctx.arc(p2.x, p2.y, sr * 1.15, 0, Math.PI * 2);
        }
        ctx.stroke();
      } else if (item.type === "moonlet") {
        const { moonlet, p2 } = item;
        const mr = clamp(moonlet.radius * p2.scale, 2.2, 6.5);
        ctx.fillStyle = "#e2e8f0";
        ctx.beginPath();
        ctx.arc(p2.x, p2.y, mr, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = "rgba(186, 230, 253, 0.8)";
        ctx.lineWidth = 0.8;
        ctx.stroke();
      } else if (item.type === "body") {
        const { pp } = item;
        const p = pp.prism;
        const accent = getPrismAccentColors(p, metricMode, false);
        const isHovered = hoveredPrismId === p.id;
        const isSelected = selectedPrismId === p.id;
        const isLocked = flyToTargetId === p.id;
        const isDragged = draggingMigrate && prismDragCandidate.prism.id === p.id;
        const [gr, gg, gb] = accent.glow;
        const visualGlow = Math.max(pp.glow, isHovered || isSelected || isLocked ? 0.55 : 0.2);

        if (p.isAsteroid) {
          // Craggy outer-belt asteroid for stopped guests
          drawPolygonPath(ctx, pp.topPoly);
          const aGrad = ctx.createRadialGradient(
            pp.screenX - pp.screenR * 0.3,
            pp.screenY - pp.screenR * 0.3,
            1,
            pp.screenX,
            pp.screenY,
            pp.screenR
          );
          aGrad.addColorStop(0, "#94a3b8");
          aGrad.addColorStop(0.65, "#475569");
          aGrad.addColorStop(1, "#1e293b");
          ctx.fillStyle = aGrad;
          ctx.fill();
          ctx.strokeStyle = isSelected || isHovered || isLocked ? "#f59e0b" : "rgba(148, 163, 184, 0.55)";
          ctx.lineWidth = isSelected || isHovered || isLocked ? 2 : 1;
          ctx.stroke();
        } else {
          // Additive plasma glow halo
          ctx.save();
          ctx.globalCompositeOperation = "lighter";
          const haloR = pp.screenR * (1.85 + visualGlow * 0.85);
          const hGrad = ctx.createRadialGradient(pp.screenX, pp.screenY, 1, pp.screenX, pp.screenY, haloR);
          hGrad.addColorStop(0, `rgba(${gr}, ${gg}, ${gb}, ${(0.35 + visualGlow * 0.4).toFixed(3)})`);
          hGrad.addColorStop(1, `rgba(${gr}, ${gg}, ${gb}, 0)`);
          ctx.fillStyle = hGrad;
          ctx.beginPath();
          ctx.arc(pp.screenX, pp.screenY, haloR, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();

          // Lit faceted craft / planetary core
          drawPolygonPath(ctx, pp.topPoly);
          const bGrad = ctx.createRadialGradient(
            pp.screenX - pp.screenR * 0.32,
            pp.screenY - pp.screenR * 0.32,
            1,
            pp.screenX,
            pp.screenY,
            pp.screenR
          );
          bGrad.addColorStop(0, "#ffffff");
          bGrad.addColorStop(0.38, accent.cap);
          bGrad.addColorStop(1, `rgba(${Math.round(gr * 0.45)}, ${Math.round(gg * 0.45)}, ${Math.round(gb * 0.45)}, 0.95)`);
          ctx.fillStyle = bGrad;
          ctx.fill();
          ctx.strokeStyle = isDragged ? "#f59e0b" : isLocked ? "#38bdf8" : accent.rim;
          ctx.lineWidth = isSelected || isHovered || isLocked || isDragged ? 2.2 : 1.1;
          ctx.stroke();

          // Precessing tilted orbital ring + traveling spark around running QEMU starships
          if (p.kind === "qemu" && p.status === "running" && !p.template) {
            const ringRot = 0.32 + Math.sin(timeSec * 0.6 + (p.vmid || 0)) * 0.14;
            const rx = pp.screenR * 1.55;
            const ry = pp.screenR * 0.42;
            ctx.strokeStyle = `rgba(${gr}, ${gg}, ${gb}, 0.65)`;
            ctx.lineWidth = 1.1;
            ctx.beginPath();
            if (typeof ctx.ellipse === "function") {
              ctx.ellipse(pp.screenX, pp.screenY, rx, ry, ringRot, 0, Math.PI * 2);
            } else {
              ctx.arc(pp.screenX, pp.screenY, pp.screenR * 1.25, 0, Math.PI * 2);
            }
            ctx.stroke();

            const spA = timeSec * 1.85 + (p.vmid || 0) * 0.7;
            const lx = Math.cos(spA) * rx;
            const ly = Math.sin(spA) * ry;
            const spX = pp.screenX + lx * Math.cos(ringRot) - ly * Math.sin(ringRot);
            const spY = pp.screenY + lx * Math.sin(ringRot) + ly * Math.cos(ringRot);
            ctx.fillStyle = accent.rim;
            ctx.beginPath();
            ctx.arc(spX, spY, 1.8, 0, Math.PI * 2);
            ctx.fill();
          }
        }

        // Target lock reticle
        if (isLocked) {
          ctx.strokeStyle = "#38bdf8";
          ctx.lineWidth = 1.5;
          ctx.setLineDash([4, 3]);
          ctx.beginPath();
          ctx.arc(pp.screenX, pp.screenY, pp.screenR + 8, 0, Math.PI * 2);
          ctx.stroke();
          ctx.setLineDash([]);
        }

        // Crisp label pill (hidden when HUD toggled off via H)
        if (hudVisible && pp.scale >= 0.45) {
          const text = p.kind === "storage" ? p.storage : String(p.vmid);
          ctx.font = `600 ${Math.round(clamp(10 * pp.scale + 2, 9, 12))}px ui-monospace, SFMono-Regular, Menlo, monospace`;
          const tw = ctx.measureText(text).width;
          const padX = 5;
          const bh = 15;
          const bx = pp.screenX - tw * 0.5 - padX;
          const by = pp.screenY - pp.screenR - bh - 5;

          ctx.fillStyle = palette.cosmosLabelBg;
          ctx.strokeStyle = isSelected || isHovered || isLocked ? accent.rim : palette.cosmosLabelBorder;
          ctx.lineWidth = isSelected || isHovered || isLocked ? 1.4 : 0.8;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(bx, by, tw + padX * 2, bh, 4);
          else ctx.rect(bx, by, tw + padX * 2, bh);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = palette.cosmosLabelText;
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(text, pp.screenX, by + bh * 0.5 + 0.5);
        }
      }
    }

    // Node Reactor Sun Nameplates (CPU, RAM, Thermal °C, Power W)
    if (hudVisible) {
      for (const pi of projectedIslands) {
        if (!pi.visible) continue;
        const isl = pi.island;
        const nObj = isl.entity || {};
        const memRatio = nObj.maxmem ? (Number(nObj.mem) || 0) / Number(nObj.maxmem) : 0;
        const tempC = isl.sunAppearance?.thermalTempC;
        const watts = isl.sunAppearance?.powerWatts;
        const sensorPart =
          tempC !== null && tempC !== undefined
            ? ` · ${tempC.toFixed(1)}°C${watts !== null && watts !== undefined ? ` · ${watts.toFixed(0)}W` : ""}`
            : "";
        const title = isl.node;
        const sub = `CPU ${formatPct(nObj.cpu)} · RAM ${formatPct(memRatio)}${sensorPart}`;

        ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
        const titleW = ctx.measureText(title).width;
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        const subW = ctx.measureText(sub).width;
        const boxW = Math.max(titleW + 24, subW + 18);
        const boxH = 34;
        const bx = clamp(pi.screenX - boxW * 0.5, 8, Math.max(8, w - boxW - 8));
        const by = clamp(pi.screenY + (pi.sunHitRadius || 24) + 8, 8, Math.max(8, h - boxH - 8));

        ctx.fillStyle = "rgba(7, 12, 24, 0.88)";
        ctx.strokeStyle =
          draggingMigrate && prismDragCandidate.hoverTargetNode === isl.node
            ? "#22c55e"
            : isl.sunAppearance?.rimHex || "rgba(125, 211, 252, 0.45)";
        ctx.lineWidth = draggingMigrate && prismDragCandidate.hoverTargetNode === isl.node ? 2 : 1;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(bx, by, boxW, boxH, 6);
        else ctx.rect(bx, by, boxW, boxH);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = nObj.status === "online" ? "#22c55e" : "#f85149";
        ctx.beginPath();
        ctx.arc(bx + 11, by + 11, 3.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = "#f0f9ff";
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
        ctx.fillText(title, bx + 19, by + 11.5);

        ctx.fillStyle = "#93c5fd";
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillText(sub, bx + 9, by + 25);
      }
    }
  }

  function renderBasaltScene(vp, basis) {
    const w = vp.width;
    const h = vp.height;
    const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);

    if (glRenderer && !webglContextLost) {
      glRenderer.render({
        width: w,
        height: h,
        dpr,
        timeSec: 0,
        yaw: camState.camera.yaw,
        pitch: camState.camera.pitch,
        isLight: palette.isLight,
        isCosmos: false,
        sprites: [],
      });
      ctx.clearRect(0, 0, w, h);
    } else {
      const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
      bgGrad.addColorStop(0, palette.bgTop);
      bgGrad.addColorStop(1, palette.bgBottom);
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);
    }

    // Perspective floor grid
    ctx.save();
    ctx.strokeStyle = palette.gridLine;
    ctx.lineWidth = 1;
    const gridExtent = scene.gridExtent || 520;
    const gridStep = gridExtent > 800 ? 120 : 80;
    for (let g = -gridExtent; g <= gridExtent; g += gridStep) {
      const a = projectPoint3D({ x: g, y: -32, z: -gridExtent }, camState.camera, vp, basis);
      const b = projectPoint3D({ x: g, y: -32, z: gridExtent }, camState.camera, vp, basis);
      if (a.visible && b.visible) {
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      const c = projectPoint3D({ x: -gridExtent, y: -32, z: g }, camState.camera, vp, basis);
      const d = projectPoint3D({ x: gridExtent, y: -32, z: g }, camState.camera, vp, basis);
      if (c.visible && d.visible) {
        ctx.beginPath();
        ctx.moveTo(c.x, c.y);
        ctx.lineTo(d.x, d.y);
        ctx.stroke();
      }
    }

    if (Array.isArray(scene.archipelagos) && scene.archipelagos.length > 0) {
      for (const arch of scene.archipelagos) {
        const ring2d = arch.ringPoly.map((p) =>
          projectPoint3D({ x: p.x, y: -30, z: p.z }, camState.camera, vp, basis)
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

    const projectedIslands = [];
    for (const isl of scene.islands) {
      const centerP = projectPoint3D({ x: isl.cx, y: isl.deckY, z: isl.cz }, camState.camera, vp, basis);
      const deckProj = isl.deckPoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.deckY, z: p.z }, camState.camera, vp, basis)
      );
      const bevelProj = isl.bevelPoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.bevelY, z: p.z }, camState.camera, vp, basis)
      );
      const baseProj = isl.basePoly.map((p) =>
        projectPoint3D({ x: p.x, y: isl.baseY, z: p.z }, camState.camera, vp, basis)
      );
      const shadowProj = isl.bevelPoly.map((p) =>
        projectPoint3D({ x: p.x + 10, y: -32, z: p.z + 12 }, camState.camera, vp, basis)
      );
      const skirtPolys = [];
      for (let i = 0; i < deckProj.length; i++) {
        const next = (i + 1) % deckProj.length;
        const quad = [bevelProj[i], bevelProj[next], baseProj[next], baseProj[i]];
        if (signedArea2D(quad) > 0) skirtPolys.push(quad);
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

    const islandsBackToFront = projectedIslands.slice().sort((a, b) => b.depth - a.depth);
    const draggingMigrate = Boolean(prismDragCandidate && prismDragCandidate.active);

    for (const pi of islandsBackToFront) {
      if (!pi.visible) continue;
      const isl = pi.island;
      drawPolygonPath(ctx, pi.shadowPoly);
      ctx.fillStyle = palette.shadow;
      ctx.fill();

      const nVerts = isl.deckPoly.length;
      const skirtFaces = [];
      for (let i = 0; i < nVerts; i++) {
        const next = (i + 1) % nVerts;
        const quad = [pi.bevelPoly[i], pi.bevelPoly[next], pi.basePoly[next], pi.basePoly[i]];
        if (signedArea2D(quad) <= 0) continue;
        const v0 = isl.bevelPoly[i];
        const v1 = isl.bevelPoly[next];
        const faceN = normalize3({ x: v1.z - v0.z, y: -0.22, z: -(v1.x - v0.x) });
        const shade = clamp(dot3(faceN, LIGHT_DIR) * 0.55 + 0.45, 0.12, 1);
        const faceDepth =
          (pi.bevelPoly[i].depth + pi.bevelPoly[next].depth + pi.basePoly[i].depth + pi.basePoly[next].depth) * 0.25;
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
      for (let i = 0; i < nVerts; i++) {
        const next = (i + 1) % nVerts;
        const quad = [pi.deckPoly[i], pi.deckPoly[next], pi.bevelPoly[next], pi.bevelPoly[i]];
        if (signedArea2D(quad) <= 0) continue;
        drawPolygonPath(ctx, quad);
        ctx.fillStyle = palette.islandBevel;
        ctx.fill();
      }

      drawPolygonPath(ctx, pi.deckPoly);
      ctx.fillStyle = palette.islandDeck;
      ctx.fill();
      const isValidDropTarget = draggingMigrate && isl.node !== prismDragCandidate.prism.node;
      const isHoveredDropTarget = isValidDropTarget && prismDragCandidate.hoverTargetNode === isl.node;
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
    }

    const projectedPrisms = [];
    for (const p of scene.prisms) {
      const anim = animStates.get(p.id);
      const height = anim ? anim.currentHeight : p.metric.targetHeight;
      const glow = anim ? anim.glow : 0;

      const baseXZ = generatePolygonXZ(p.x, p.z, p.radius, p.sides, p.rotationRad, false);
      const topXZ = generatePolygonXZ(p.x, p.z, p.radius * 0.92, p.sides, p.rotationRad, false);
      const baseProj = baseXZ.map((pt) => projectPoint3D({ x: pt.x, y: 0, z: pt.z }, camState.camera, vp, basis));
      const topProj = topXZ.map((pt) =>
        projectPoint3D({ x: pt.x, y: height, z: pt.z }, camState.camera, vp, basis)
      );
      const centerP = projectPoint3D({ x: p.x, y: height * 0.5, z: p.z }, camState.camera, vp, basis);
      const topCenterP = projectPoint3D({ x: p.x, y: height, z: p.z }, camState.camera, vp, basis);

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
        const n3 = normalize3({ x: v1.z - v0.z, y: 0.16, z: -(v1.x - v0.x) });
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

    const prismsBackToFront = projectedPrisms.slice().sort((a, b) => b.depth - a.depth);
    for (const pp of prismsBackToFront) {
      if (!pp.visible) continue;
      const p = pp.prism;
      const accent = getPrismAccentColors(p, metricMode, palette.isLight);
      const isHovered = hoveredPrismId === p.id;
      const isSelected = selectedPrismId === p.id;
      const isLocked = flyToTargetId === p.id;
      const isDragged = draggingMigrate && prismDragCandidate.prism.id === p.id;
      const isActive = p.kind === "storage" || (p.status === "running" && !p.template);
      const sideDark = isActive ? palette.prismSideDark : palette.stoppedSideDark;
      const sideLight = isActive ? palette.prismSideLight : palette.stoppedSideLight;

      drawPolygonPath(ctx, pp.basePoly);
      ctx.fillStyle = "rgba(0, 0, 0, 0.28)";
      ctx.fill();
      if (isSelected || isHovered || isDragged || isLocked) {
        ctx.strokeStyle = isDragged ? "#f59e0b" : isLocked ? "#38bdf8" : accent.rim;
        ctx.lineWidth = isSelected || isDragged || isLocked ? 2.2 : 1.4;
        ctx.stroke();
      }

      for (const face of pp.sideFaceMeta) {
        drawPolygonPath(ctx, face.quad);
        ctx.fillStyle = rgbMix(sideDark, sideLight, face.shade);
        ctx.fill();
        if (pp.glow > 0.04 && isActive) {
          const [gr, gg, gb] = accent.glow;
          ctx.fillStyle = `rgba(${gr}, ${gg}, ${gb}, ${(pp.glow * 0.22).toFixed(3)})`;
          ctx.fill();
        }
        ctx.strokeStyle = palette.isLight ? "rgba(15, 23, 42, 0.16)" : "rgba(0, 0, 0, 0.34)";
        ctx.lineWidth = 0.75;
        ctx.stroke();
      }

      const visualGlow = Math.max(pp.glow, isHovered || isSelected || isLocked ? 0.45 : 0);
      if (visualGlow > 0.03 && isActive) {
        const [gr, gg, gb] = accent.glow;
        const haloR = Math.max(14, p.radius * pp.scale * (1.45 + visualGlow * 1.15));
        const grad = ctx.createRadialGradient(pp.topCenterX, pp.topCenterY, 2, pp.topCenterX, pp.topCenterY, haloR);
        grad.addColorStop(0, `rgba(${gr}, ${gg}, ${gb}, ${(visualGlow * 0.52).toFixed(3)})`);
        grad.addColorStop(0.6, `rgba(${gr}, ${gg}, ${gb}, ${(visualGlow * 0.18).toFixed(3)})`);
        grad.addColorStop(1, `rgba(${gr}, ${gg}, ${gb}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(pp.topCenterX, pp.topCenterY, haloR, 0, Math.PI * 2);
        ctx.fill();
      }

      drawPolygonPath(ctx, pp.topPoly);
      ctx.fillStyle = accent.cap;
      ctx.fill();
      ctx.strokeStyle = isLocked ? "#38bdf8" : accent.rim;
      ctx.lineWidth = isSelected || isHovered || isLocked ? 2.2 : 1.0;
      ctx.stroke();

      if (hudVisible && pp.scale >= 0.48) {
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
        if (ctx.roundRect) ctx.roundRect(bx, by, tw + padX * 2, bh, 4);
        else ctx.rect(bx, by, tw + padX * 2, bh);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = palette.labelText;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(text, pp.topCenterX, by + bh * 0.5 + 0.5);
      }
    }

    if (hudVisible) {
      for (const pi of islandsBackToFront) {
        if (!pi.visible) continue;
        const isl = pi.island;
        const nObj = isl.entity || {};
        const frontPt = projectPoint3D(
          { x: isl.cx, y: isl.baseY - 4, z: isl.cz + isl.radius * 0.96 },
          camState.camera,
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
    }
  }

  function renderFrame(nowMs) {
    if (!ctx || !scene) return;
    const w = viewportW;
    const h = viewportH;
    const vp = { width: w, height: h };
    const basis = computeCameraBasis(camState.camera);
    const draggingMigrate = Boolean(prismDragCandidate && prismDragCandidate.active);

    if (lens === "cosmos") {
      renderCosmosScene(nowMs, vp, basis);
    } else {
      renderBasaltScene(vp, basis);
    }

    // Galaxy Mode Cluster Archipelago Header Badges
    if (hudVisible && Array.isArray(scene.archipelagos) && scene.archipelagos.length > 0) {
      for (const arch of scene.archipelagos) {
        const anchor = projectPoint3D(
          { x: arch.cx, y: 126, z: arch.cz - arch.radius * 0.42 },
          camState.camera,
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

        ctx.fillStyle = lens === "cosmos" ? "rgba(7, 12, 24, 0.9)" : palette.nodeLabelBg;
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

        ctx.fillStyle = lens === "cosmos" ? "#f0f9ff" : palette.nodeLabelText;
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.font = "700 12px system-ui, -apple-system, Segoe UI, sans-serif";
        ctx.fillText(badgeTitle, bx + 22, by + 12.5);

        ctx.fillStyle = lens === "cosmos" ? "#93c5fd" : palette.nodeSubText;
        ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillText(badgeSub, bx + 10, by + 26.5);
      }
    }

    // Parabolic Particle Energy Beams (Live UPID Migration/Replication/Backup + Demo Pulse)
    const activeArcs = collectActiveArcs(nowMs);
    lastActiveArcs = activeArcs;

    if (particlesEnabled && activeArcs.length > 0) {
      for (let arcIdx = 0; arcIdx < activeArcs.length; arcIdx++) {
        const arc = activeArcs[arcIdx];
        const srcPrism = scene.prismsById.get(arc.sourcePrismId);
        if (!srcPrism) continue;
        const srcAnim = animStates.get(srcPrism.id);
        const srcY =
          lens === "cosmos"
            ? Number(srcPrism.y) || 22
            : (srcAnim ? srcAnim.currentHeight : srcPrism.metric.targetHeight) + 4;
        const srcPt = { x: srcPrism.x, y: srcY, z: srcPrism.z };

        let dstPt = null;
        if (arc.targetPrismId && scene.prismsById.has(arc.targetPrismId)) {
          const dp = scene.prismsById.get(arc.targetPrismId);
          const dAnim = animStates.get(dp.id);
          dstPt = {
            x: dp.x,
            y: lens === "cosmos" ? Number(dp.y) || 12 : (dAnim ? dAnim.currentHeight : dp.metric.targetHeight) + 4,
            z: dp.z,
          };
        } else if (arc.targetNode && scene.islandsByNode.has(arc.targetNode)) {
          const ti = scene.islandsByNode.get(arc.targetNode);
          dstPt = { x: ti.cx, y: lens === "cosmos" ? 26 : 18, z: ti.cz };
        }
        if (!dstPt) continue;

        const distXZ = Math.hypot(dstPt.x - srcPt.x, dstPt.z - srcPt.z);
        const apexLift = clamp(54 + distXZ * 0.34, 62, 165);
        const segments = 24;

        ctx.save();
        ctx.beginPath();
        let started = false;
        for (let s = 0; s <= segments; s++) {
          const pt3 = sampleParabolicArc3D(srcPt, dstPt, s / segments, apexLift);
          const p2 = projectPoint3D(pt3, camState.camera, vp, basis);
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

        const particleCount = 10;
        for (let k = 0; k < particleCount; k++) {
          const tVal = (particlePhase * 0.45 + k / particleCount + arcIdx * 0.17) % 1;
          const pt3 = sampleParabolicArc3D(srcPt, dstPt, tVal, apexLift);
          const p2 = projectPoint3D(pt3, camState.camera, vp, basis);
          if (!p2.visible) continue;
          const r = clamp(2.4 + Math.sin(tVal * Math.PI) * 2.2, 2, 5);
          ctx.fillStyle = arc.glowColor || "rgba(34, 211, 238, 0.5)";
          ctx.beginPath();
          ctx.arc(p2.x, p2.y, r * 2.1, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = "#ffffff";
          ctx.beginPath();
          ctx.arc(p2.x, p2.y, r * 0.8, 0, Math.PI * 2);
          ctx.fill();
        }

        if (hudVisible) {
          const mid3 = sampleParabolicArc3D(srcPt, dstPt, 0.5, apexLift);
          const mid2 = projectPoint3D(mid3, camState.camera, vp, basis);
          if (mid2.visible) {
            ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
            const lw = ctx.measureText(arc.label).width + 12;
            const lh = 17;
            const lx = clamp(mid2.x - lw * 0.5, 6, Math.max(6, w - lw - 6));
            const ly = clamp(mid2.y - lh - 4, 6, Math.max(6, h - lh - 6));
            ctx.fillStyle = lens === "cosmos" ? palette.cosmosLabelBg : palette.labelBg;
            ctx.strokeStyle = arc.color || "#22d3ee";
            ctx.lineWidth = 1.1;
            ctx.beginPath();
            if (ctx.roundRect) ctx.roundRect(lx, ly, lw, lh, 4);
            else ctx.rect(lx, ly, lw, lh);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = lens === "cosmos" ? palette.cosmosLabelText : palette.labelText;
            ctx.textAlign = "center";
            ctx.textBaseline = "middle";
            ctx.fillText(arc.label, lx + lw * 0.5, ly + lh * 0.5 + 0.5);
          }
        }
        ctx.restore();
      }
    }

    // 3D Drag-to-Migrate Tether Arc
    if (draggingMigrate && prismDragCandidate) {
      const srcProj = lastProjectedPrisms.find((pp) => pp.id === prismDragCandidate.prism.id);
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

    const archPrefix =
      scene.archipelagos && scene.archipelagos.length > 0
        ? `${scene.archipelagos.length}C · `
        : "";
    const backendTag = rendererBackend === "webgl2" ? "GL2" : "2D";
    const nextStatus =
      activeArcs.length > 0 && particlesEnabled
        ? `${archPrefix}${scene.islands.length}N · ${scene.prisms.length}P · ⚡${activeArcs.length} · ${backendTag}`
        : `${archPrefix}${scene.islands.length}N · ${scene.prisms.length}P · ${backendTag}`;
    if (statusPillEl.textContent !== nextStatus) {
      statusPillEl.textContent = nextStatus;
      statusPillEl.title = `Renderer: ${rendererBackend === "webgl2" ? "WebGL2 HDR (ACES)" : "Canvas2D High-FX"} · Lens: ${lens}`;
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

    if (autoRotate && !orbitState && !panState && !(prismDragCandidate && prismDragCandidate.active)) {
      camState.camera = clampCamera({ ...camState.camera, yaw: camState.camera.yaw + 0.0032 * dtFrames });
      dirty = true;
    }

    const cosmosAlive = lens === "cosmos" && particlesEnabled;
    if (cosmosAlive) {
      orbitPhaseRad = (orbitPhaseRad + dtMs * 0.00032) % (Math.PI * 2000);
      particlePhase = (particlePhase + dtMs * 0.001) % 1000;
      scene = buildActiveScene();
    }

    let anyPrismMoving = false;
    for (const anim of animStates.values()) {
      if (stepPrismPhysics(anim, dtFrames)) {
        anyPrismMoving = true;
      }
    }

    const lockPt = resolveLockTargetWorldPoint();
    inertiaActive = stepCameraPhysics(camState, dtFrames, lockPt);
    if (lockPt) {
      updateLockHud();
    }

    const activeArcs = collectActiveArcs(nowMs);
    if (!cosmosAlive && particlesEnabled && activeArcs.length > 0) {
      particlePhase = (particlePhase + dtMs * 0.001) % 1000;
    }

    renderFrame(nowMs);
    frameCount += 1;
    dirty = false;

    const isDragging = Boolean(orbitState || panState || prismDragCandidate);
    const sleepNow = shouldSceneSleep({
      prismsSettled: !anyPrismMoving,
      activeArcCount: particlesEnabled ? activeArcs.length : 0,
      autoRotate,
      isDragging,
      dirty,
      cameraMoving: inertiaActive,
      cosmosAlive,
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
  // Pointer, Touch Pinch/Pan, Inertial Orbit, Right-Drag Pan, Context Menu & Keys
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
      dragBannerEl.textContent = `Dragging ${g.shortLabel} from ${g.node} — drop onto another Node to open Migrate Wizard`;
      dragBannerEl.className = "prism-drag-banner";
    }
    dragBannerEl.hidden = false;
  }

  function onPointerDown(ev) {
    if (destroyed) return;
    closeRadialMenu();

    const pt = getCanvasLocalPoint(ev);
    activePointers.set(ev.pointerId, pt);
    try {
      canvas.setPointerCapture?.(ev.pointerId);
    } catch {
      // Ignore synthetic/expired pointer capture errors
    }

    // 2-finger touch pinch-zoom + 2-finger pan
    if (activePointers.size === 2) {
      orbitState = null;
      panState = null;
      prismDragCandidate = null;
      updateDragBanner();
      const [a, b] = Array.from(activePointers.values());
      pinchStartDist = Math.max(10, Math.hypot(b.x - a.x, b.y - a.y));
      pinchStartZoom = camState.camera.zoom;
      touchMidPrev = { x: (a.x + b.x) * 0.5, y: (a.y + b.y) * 0.5 };
      return;
    }

    // Right-drag (button 2), Middle-drag (button 1), or Shift+Left-drag => 3D Pan
    const isPanGesture =
      ev.pointerType === "mouse" &&
      (ev.button === 2 || ev.button === 1 || (ev.button === 0 && ev.shiftKey));
    if (isPanGesture) {
      if (ev.button === 2) {
        lastRightDragMoved = false;
      }
      panState = {
        pointerId: ev.pointerId,
        button: ev.button,
        startX: pt.x,
        startY: pt.y,
        lastX: pt.x,
        lastY: pt.y,
        moved: false,
      };
      orbitState = null;
      prismDragCandidate = null;
      camState.velTargetX = 0;
      camState.velTargetY = 0;
      camState.velTargetZ = 0;
      wakeLoop();
      return;
    }

    if (ev.pointerType === "mouse" && ev.button !== 0) return;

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
      camState.velYaw = 0;
      camState.velPitch = 0;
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

    // 2-finger pinch zoom + 2-finger midpoint pan
    if (activePointers.size === 2 && pinchStartDist > 0) {
      userAdjustedCamera = true;
      const [a, b] = Array.from(activePointers.values());
      const curDist = Math.max(10, Math.hypot(b.x - a.x, b.y - a.y));
      const mid = { x: (a.x + b.x) * 0.5, y: (a.y + b.y) * 0.5 };
      camState.camera = clampCamera({ ...camState.camera, zoom: pinchStartZoom * (curDist / pinchStartDist) });
      if (touchMidPrev) {
        const mdx = mid.x - touchMidPrev.x;
        const mdy = mid.y - touchMidPrev.y;
        if (Math.hypot(mdx, mdy) > 0.5) {
          if (flyToTargetId) unlockFlyTo({ reset: false });
          camState.camera = panCameraByScreenDelta(camState.camera, { width: viewportW, height: viewportH }, mdx, mdy);
        }
      }
      touchMidPrev = mid;
      dirty = true;
      wakeLoop();
      return;
    }

    // Pan drag (right / middle / Shift+left)
    if (panState && panState.pointerId === ev.pointerId) {
      const dx = pt.x - panState.lastX;
      const dy = pt.y - panState.lastY;
      panState.lastX = pt.x;
      panState.lastY = pt.y;
      const totalDist = Math.hypot(pt.x - panState.startX, pt.y - panState.startY);
      if (totalDist >= DRAG_THRESHOLD_PX) {
        userAdjustedCamera = true;
        panState.moved = true;
        if (panState.button === 2) {
          lastRightDragMoved = true;
        }
        if (flyToTargetId) {
          unlockFlyTo({ reset: false });
        }
        const prevCam = camState.camera;
        camState.camera = panCameraByScreenDelta(prevCam, { width: viewportW, height: viewportH }, dx, dy);
        camState.velTargetX = (camState.camera.targetX - prevCam.targetX) * 0.65;
        camState.velTargetY = (camState.camera.targetY - prevCam.targetY) * 0.65;
        camState.velTargetZ = (camState.camera.targetZ - prevCam.targetZ) * 0.65;
        hudEl.hidden = true;
        canvas.style.cursor = "grabbing";
        dirty = true;
        wakeLoop();
      }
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
          const dx = pt.x - prismDragCandidate.startX;
          const dy = pt.y - prismDragCandidate.startY;
          prismDragCandidate = null;
          orbitState = { pointerId: ev.pointerId, lastX: pt.x, lastY: pt.y, moved: true };
          camState.camera = clampCamera({
            ...camState.camera,
            yaw: camState.camera.yaw - dx * 0.008,
            pitch: camState.camera.pitch + dy * 0.006,
          });
          dirty = true;
          wakeLoop();
        }
      }
      return;
    }

    // Inertial Orbit camera drag
    if (orbitState && orbitState.pointerId === ev.pointerId) {
      const dx = pt.x - orbitState.lastX;
      const dy = pt.y - orbitState.lastY;
      orbitState.lastX = pt.x;
      orbitState.lastY = pt.y;
      if (Math.hypot(dx, dy) > 1) {
        orbitState.moved = true;
        userAdjustedCamera = true;
      }
      const dYaw = -dx * 0.008;
      const dPitch = dy * 0.006;
      camState.camera = clampCamera({
        ...camState.camera,
        yaw: camState.camera.yaw + dYaw,
        pitch: camState.camera.pitch + dPitch,
      });
      camState.velYaw = dYaw * 0.72;
      camState.velPitch = dPitch * 0.72;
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
      touchMidPrev = null;
    }

    if (panState && panState.pointerId === ev.pointerId) {
      const pState = panState;
      panState = null;
      canvas.style.cursor = "move";
      if (pState.button === 2) {
        lastRightDragMoved = Boolean(pState.moved);
        lastRightUpMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      }
      dirty = true;
      wakeLoop();
      return;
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
              `Drop ${cand.prism.shortLabel} onto another Node to migrate`,
              "info"
            );
          }
        } else {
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
    if (!orbitState && !panState && !prismDragCandidate) {
      if (hoveredPrismId !== null) {
        hoveredPrismId = null;
        dirty = true;
        wakeLoop();
      }
      hudEl.hidden = true;
    }
  }

  function onContextMenu(ev) {
    if (destroyed) return;
    const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
    const recentRightDrag = lastRightDragMoved && nowMs - lastRightUpMs < 400;
    lastRightDragMoved = false;

    if (shouldSuppressContextMenu({ rightButtonDownMoved: recentRightDrag })) {
      ev.preventDefault();
      closeRadialMenu();
      return;
    }

    // Stationary right-click -> open Radial Actions Menu
    ev.preventDefault();
    const pt = getCanvasLocalPoint(ev);
    openRadialMenu(pt);
  }

  function onDoubleClick(ev) {
    if (destroyed) return;
    closeRadialMenu();
    const pt = getCanvasLocalPoint(ev);
    const hitPrism = hitTestPrismAtPoint(pt.x, pt.y, lastProjectedPrisms);
    if (hitPrism) {
      lockFlyToTarget(hitPrism.id);
      return;
    }
    const hitIsland = hitTestNodeIslandAtPoint(pt.x, pt.y, lastProjectedIslands);
    if (hitIsland) {
      lockFlyToTarget(hitIsland.island.id);
    }
  }

  function onWheel(ev) {
    if (destroyed) return;
    ev.preventDefault();
    closeRadialMenu();
    userAdjustedCamera = true;
    const pt = getCanvasLocalPoint(ev);
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    camState.camera = zoomCameraAtPoint(
      camState.camera,
      { width: viewportW, height: viewportH },
      pt,
      factor
    );
    dirty = true;
    wakeLoop();
  }

  function onKeyDown(ev) {
    if (destroyed || !canvas.isConnected) return;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (isEditableTarget(ev.target)) return;
    if (typeof document !== "undefined") {
      const authOv = document.getElementById("auth-overlay");
      if (authOv && !authOv.hidden) return;
      if (document.querySelector("#modal-root .modal-backdrop")) return;
    }

    if (ev.key === "h" || ev.key === "H") {
      ev.preventDefault();
      toggleHud();
      return;
    }
    if (ev.key === "Enter") {
      const target = selectedPrismId || hoveredPrismId;
      if (target) {
        ev.preventDefault();
        lockFlyToTarget(target);
      }
      return;
    }
    if (ev.key === "Escape") {
      if (radialMenuTarget) {
        ev.preventDefault();
        closeRadialMenu();
        return;
      }
      if (fullscreenMode === "theater") {
        ev.preventDefault();
        exitFullscreen();
        return;
      }
      if (flyToTargetId || selectedPrismId) {
        ev.preventDefault();
        selectedPrismId = null;
        inspectorEl.hidden = true;
        unlockFlyTo({ reset: true });
      }
    }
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
    syncSceneFromStore({ injectImpulse: false });
  }

  function onWindowBlur() {
    if (destroyed) return;
    hoveredPrismId = null;
    hudEl.hidden = true;
    closeRadialMenu();
    if (orbitState || panState || prismDragCandidate) {
      orbitState = null;
      panState = null;
      prismDragCandidate = null;
      activePointers.clear();
      updateDragBanner();
    }
  }

  function onGlContextLost(ev) {
    ev.preventDefault();
    webglContextLost = true;
    rendererBackend = "canvas2d";
    glCanvas.hidden = true;
    dirty = true;
    wakeLoop();
  }

  function onGlContextRestored() {
    if (destroyed || forceRenderer === "canvas2d") return;
    webglContextLost = false;
    glRenderer = createWebGl2Backdrop(glCanvas);
    rendererBackend = glRenderer ? "webgl2" : "canvas2d";
    glCanvas.hidden = !glRenderer;
    resizeCanvas();
  }

  canvas.addEventListener("pointerdown", onPointerDown);
  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerup", onPointerUp);
  canvas.addEventListener("pointercancel", onPointerCancel);
  canvas.addEventListener("pointerleave", onPointerLeave);
  canvas.addEventListener("contextmenu", onContextMenu);
  canvas.addEventListener("dblclick", onDoubleClick);
  canvas.addEventListener("wheel", onWheel, { passive: false });
  glCanvas.addEventListener("webglcontextlost", onGlContextLost);
  glCanvas.addEventListener("webglcontextrestored", onGlContextRestored);

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onVisibilityChange);
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("fullscreenchange", onFullscreenChange);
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

  const unsubLocale = subscribeLocale(() => {
    if (destroyed) return;
    for (const lm of LENS_MODES) {
      const btn = lensButtons.get(lm.id);
      if (btn) btn.textContent = safeT(lm.labelKey, lm.fallbackLabel);
    }
    hudToggleBtn.textContent = safeT("prism.hudToggle", "HUD (H)");
    lockUnlockBtn.textContent = safeT("prism.unlockEsc", "Unlock (Esc)");
    fullscreenBtn.textContent =
      fullscreenMode !== "none"
        ? safeT("prism.exitFullscreen", "✕ Exit Fullscreen")
        : safeT("prism.fullscreen", "⛶ Fullscreen");
  });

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

  const instance = {
    element: rootEl,
    setLens,
    setMetricMode,
    fitScene,
    lockFlyToTarget,
    unlockFlyTo,
    toggleHud,
    toggleFullscreen,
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
      const asteroidCount = (scene?.prisms || []).filter((p) => p.isAsteroid).length;
      return {
        scope,
        nodeScope: currentNodeScope,
        destroyed,
        lens,
        rendererBackend,
        webglContextLost,
        rafActive: rafId !== null,
        sleeping,
        hiddenPaused,
        metricMode,
        autoRotate,
        particlesEnabled,
        hudVisible,
        fullscreen: fullscreenMode !== "none",
        fullscreenMode,
        flyToTargetId,
        inertiaActive,
        radialMenuOpen: Boolean(radialMenuTarget && !radialMenuEl.hidden),
        radialMenuTargetId: radialMenuTarget?.id || null,
        camera: { ...camState.camera },
        frameCount,
        galaxyParticleCount: scene?.galaxyField?.count || 0,
        reactorSunCount: scene?.reactorSuns?.length || 0,
        moonletCount: scene?.moonlets?.length || 0,
        asteroidCount,
        storageArcCount: scene?.storageArcs?.length || 0,
        ioBeamCount: scene?.ioBeams?.length || 0,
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
          isAsteroid: Boolean(pp.prism?.isAsteroid),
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
      exitFullscreen();
      closeRadialMenu();
      demoPulseUntilMs = 0;
      demoPulseArcs = [];
      activePointers.clear();
      orbitState = null;
      panState = null;
      prismDragCandidate = null;
      flyToTargetId = null;

      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", onPointerUp);
      canvas.removeEventListener("pointercancel", onPointerCancel);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      canvas.removeEventListener("contextmenu", onContextMenu);
      canvas.removeEventListener("dblclick", onDoubleClick);
      canvas.removeEventListener("wheel", onWheel);
      glCanvas.removeEventListener("webglcontextlost", onGlContextLost);
      glCanvas.removeEventListener("webglcontextrestored", onGlContextRestored);

      if (glRenderer) {
        const canPool =
          !allowSoftwareGl &&
          !webglContextLost &&
          glBackdropPool.length < 2 &&
          typeof HTMLCanvasElement !== "undefined" &&
          glCanvas instanceof HTMLCanvasElement;
        if (canPool) {
          if (glCanvas.parentNode) {
            glCanvas.parentNode.removeChild(glCanvas);
          }
          glCanvas.width = 1;
          glCanvas.height = 1;
          glCanvas.hidden = true;
          glBackdropPool.push({ canvas: glCanvas, renderer: glRenderer });
        } else {
          glRenderer.destroy();
        }
        glRenderer = null;
      }

      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
        document.removeEventListener("keydown", onKeyDown);
        document.removeEventListener("fullscreenchange", onFullscreenChange);
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("pve-theme-change", onThemeChange);
        window.removeEventListener("blur", onWindowBlur);
      }
      if (ro) {
        ro.disconnect();
        ro = null;
      }
      unsubLocale();
      unsubStore();
      mountedInstances.delete(instance);
    },
  };

  mountedInstances.add(instance);
  syncSceneFromStore({ injectImpulse: true, initialFit: true });
  resizeCanvas();
  fitScene();
  wakeLoop();

  return instance;
}

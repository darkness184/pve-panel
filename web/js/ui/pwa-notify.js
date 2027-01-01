/**
 * Wave 2 (U8): Native-Grade PWA Registration, Dynamic 32x32 Canvas Status Favicon,
 * and Opt-In Background UPID Desktop Task Notifications.
 *
 * Pure ES module with guarded browser globals so Node unit tests import helpers directly.
 */

import {
  extractUpidsFromPayload,
  fetchTaskStatus,
  setApiMutationHook,
} from "../lib/api.js";
import { getAdvisorState, subscribeAdvisor } from "../lib/advisor.js";
import { formatDuration } from "../lib/dom.js";
import { resolveBrandTitle } from "../lib/prefs.js";
import {
  getState,
  getTasks,
  openTaskInDrawer,
  setTrackUpidHook,
  subscribe,
} from "../lib/store.js";
import { showToast } from "./modal.js";

export const NOTIFY_OPTIN_STORAGE_KEY = "pve_panel_task_notifications_v1";

const STATIC_SW_PREFIXES = ["/css/", "/js/", "/vendor/", "/icons/"];
const MAX_NOTIFIED_UPIDS = 500;
const PULSE_INTERVAL_MS = 1400;

const TASK_TYPE_LABELS = {
  vzdump: "Backup",
  qmrestore: "VM Restore",
  vzrestore: "CT Restore",
  qmigrate: "VM Migration",
  vzmigrate: "CT Migration",
  migrateall: "Bulk Migration",
  download: "ISO Download",
  imgcopy: "Image Download",
  apldownload: "Template Download",
  qmcreate: "VM Create",
  vzcreate: "CT Create",
  qmclone: "VM Clone",
  vzclone: "CT Clone",
  qmsnapshot: "VM Snapshot",
  vzsnapshot: "CT Snapshot",
  qmrollback: "VM Rollback",
  vzrollback: "CT Rollback",
  qmstart: "VM Start",
  vzstart: "CT Start",
  startall: "Bulk Start",
  qmstop: "VM Stop",
  vzstop: "CT Stop",
  stopall: "Bulk Stop",
  qmshutdown: "VM Shutdown",
  vzshutdown: "CT Shutdown",
  qmreboot: "VM Reboot",
  vzreboot: "CT Reboot",
  qmdestroy: "VM Destroy",
  vzdestroy: "CT Destroy",
  qmmove: "Disk Move",
  vzmove: "Volume Move",
  aptupdate: "APT Update",
  pveupgrade: "APT Upgrade",
  zfsscrub: "ZFS Scrub",
  zfssync: "ZFS Replication",
  reloadnetworkall: "SDN / Network Apply",
  srvreload: "Network Reload",
  srvstart: "Service Start",
  srvstop: "Service Stop",
  srvrestart: "Service Restart",
};

// =============================================================================
// 1. Pure Helpers (Unit-Testable in Node.js)
// =============================================================================

export function canRegisterServiceWorker({
  hasServiceWorker = false,
  isSecureContext = false,
  protocol = "",
  hostname = "",
} = {}) {
  if (!hasServiceWorker) return false;
  if (isSecureContext === true) return true;
  const proto = String(protocol || "").toLowerCase();
  if (proto === "https:") return true;
  const host = String(hostname || "").toLowerCase();
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]"
  );
}

export function shouldSwCachePath(
  pathname,
  { method = "GET", sameOrigin = true, accept = "", hasRange = false } = {}
) {
  if (String(method || "").toUpperCase() !== "GET") return false;
  if (!sameOrigin) return false;
  const p = String(pathname || "");
  if (
    p === "/api" ||
    p.startsWith("/api/") ||
    p === "/api2" ||
    p.startsWith("/api2/") ||
    p === "/ws" ||
    p.startsWith("/ws/") ||
    p === "/sw.js"
  ) {
    return false;
  }
  if (String(accept || "").includes("text/event-stream")) return false;
  if (hasRange) return false;
  return STATIC_SW_PREFIXES.some((prefix) => p.startsWith(prefix));
}

export function deriveFaviconStatus({
  authenticated = false,
  sseState = "idle",
  connected = true,
  runningTaskCount = 0,
  advisorSummary = null,
} = {}) {
  if (!authenticated) {
    return { status: "idle", pulse: false, reason: "unauthenticated" };
  }
  const criticalCount = Number(advisorSummary?.critical) || 0;
  const warningCount = Number(advisorSummary?.warning) || 0;
  const running = Number(runningTaskCount) || 0;

  if (
    sseState === "reconnecting" ||
    sseState === "idle" ||
    (sseState === "live" && connected === false)
  ) {
    return { status: "red", pulse: false, reason: "sse-disconnected" };
  }
  if (criticalCount > 0) {
    return { status: "red", pulse: false, reason: "advisor-critical" };
  }
  if (running > 0) {
    return { status: "amber", pulse: true, reason: "task-running" };
  }
  if (warningCount > 0) {
    return { status: "amber", pulse: true, reason: "advisor-warning" };
  }
  if (sseState === "connecting") {
    return { status: "amber", pulse: true, reason: "sse-connecting" };
  }
  return { status: "green", pulse: false, reason: "healthy" };
}

export function parseUpid(upid) {
  if (typeof upid !== "string" || !upid.startsWith("UPID:")) {
    return null;
  }
  const parts = upid.split(":");
  if (parts.length < 8) {
    return null;
  }
  return {
    upid,
    node: parts[1] || "",
    pidHex: parts[2] || "",
    pstartHex: parts[3] || "",
    starttimeHex: parts[4] || "",
    type: parts[5] || "",
    id: parts[6] || "",
    user: parts[7] || "",
  };
}

export function sanitizeNotificationText(input, maxLen = 180) {
  let text = String(input ?? "");
  text = text.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi,
    "[REDACTED]"
  );
  text = text.replace(/\bPVEAPIToken=[^\s;,&"']+/gi, "PVEAPIToken=[REDACTED]");
  text = text.replace(/\bPVEAuthCookie=[^\s;,&"']+/gi, "PVEAuthCookie=[REDACTED]");
  text = text.replace(
    /\bCSRFPreventionToken[=:\s]+[^\s;,&"']+/gi,
    "CSRFPreventionToken=[REDACTED]"
  );
  text = text.replace(/\b(?:PVE|PVEVNC|PVESPICE):[^\s;,&"']+/g, "[REDACTED]");
  text = text.replace(/\botpauth:\/\/[^\s"']+/gi, "[REDACTED]");
  text = text.replace(
    /([A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=)[^\s,;'"`&)>}\]]{6,}/g,
    "$1[REDACTED]"
  );
  text = text.replace(/:\/\/[^\s/?#"'<>]+@/g, "://[REDACTED]@");
  text = text.replace(
    /\b(cipassword|password|passwd|secret|token|client_secret|bind_pw|bind-pw|private_key)\s*[=:]\s*[^\s;,&"']+/gi,
    "$1=[REDACTED]"
  );
  text = text.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  if (text.length > maxLen) {
    return `${text.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
  }
  return text;
}

export function friendlyTaskTypeLabel(rawType) {
  const key = String(rawType || "")
    .trim()
    .toLowerCase();
  if (TASK_TYPE_LABELS[key]) {
    return TASK_TYPE_LABELS[key];
  }
  const clean = key.replace(/[^a-z0-9_-]/g, "").slice(0, 32);
  return clean ? clean.toUpperCase() : "Task";
}

export function formatTaskNotification(task, brandTitle = null) {
  const parsed = parseUpid(task?.upid || "");
  const rawType = task?.type || parsed?.type || "task";
  const label = friendlyTaskTypeLabel(rawType);
  const node = sanitizeNotificationText(task?.node || parsed?.node || "cluster", 48);
  const targetId = sanitizeNotificationText(task?.id || parsed?.id || "", 48);
  const statusRaw = String(task?.status || task?.exitstatus || "OK").trim();
  const isSuccess = statusRaw === "OK";
  const isWarning = !isSuccess && statusRaw.toUpperCase().startsWith("WARN");
  const isError = !isSuccess && !isWarning;
  const variant = isSuccess ? "ok" : isWarning ? "warn" : "err";

  const outcome = isSuccess
    ? "Completed"
    : isWarning
      ? "Finished with Warnings"
      : "Failed";
  const prefix = brandTitle || resolveBrandTitle(getState()?.meta);
  const title = sanitizeNotificationText(`${prefix} · ${label} ${outcome}`, 96);

  const targetPart = targetId ? `Target ${targetId} on ${node}` : `Node ${node}`;
  const dur =
    task?.starttime && task?.endtime
      ? ` in ${formatDuration(task.starttime, task.endtime)}`
      : "";
  const safeStatus = sanitizeNotificationText(statusRaw, 100);
  const body = isSuccess
    ? sanitizeNotificationText(`${targetPart} finished (OK)${dur}.`, 180)
    : sanitizeNotificationText(`${targetPart} exited: ${safeStatus}${dur}.`, 180);

  return {
    title,
    body,
    variant,
    tag: `pve-upid-${sanitizeNotificationText(task?.upid || `${node}-${rawType}`, 96)}`,
    isSuccess,
    isWarning,
    isError,
    status: safeStatus,
  };
}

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
      return true;
    }
  } catch {
    // ignore storage errors
  }
  return false;
}

export function loadNotifyOptIn() {
  const raw = safeStorageGet(NOTIFY_OPTIN_STORAGE_KEY);
  if (!raw) return false;
  if (raw === "1" || raw === "true") return true;
  if (raw === "0" || raw === "false") return false;
  try {
    const parsed = JSON.parse(raw);
    return Boolean(parsed && parsed.enabled === true);
  } catch {
    return false;
  }
}

export function saveNotifyOptIn(enabled) {
  const next = Boolean(enabled);
  safeStorageSet(
    NOTIFY_OPTIN_STORAGE_KEY,
    JSON.stringify({ enabled: next, updatedAt: Date.now() })
  );
  return next;
}

function isTaskRunning(task) {
  return Boolean(task) && (task.endtime === undefined || task.endtime === null);
}

/**
 * Pure background UPID task notification state machine.
 * Prevents startup spam, retroactive spam on enable, and duplicate UPID notifications.
 */
export function createTaskNotificationTracker({ isEnabled, onNotify } = {}) {
  let baselineSeeded = false;
  const baselineFinishedUpids = new Set();
  const observedRunningUpids = new Set();
  const userTrackedUpids = new Set();
  const notifiedUpids = new Set();

  function rememberNotified(upid) {
    notifiedUpids.add(upid);
    if (notifiedUpids.size > MAX_NOTIFIED_UPIDS) {
      const oldest = notifiedUpids.values().next().value;
      if (oldest !== undefined) notifiedUpids.delete(oldest);
    }
  }

  function dispatchIfEligible(task) {
    if (!task || !task.upid || isTaskRunning(task)) return false;
    const upid = task.upid;
    if (notifiedUpids.has(upid) || baselineFinishedUpids.has(upid)) {
      return false;
    }
    const tracked = userTrackedUpids.has(upid) || observedRunningUpids.has(upid);
    if (!tracked) {
      return false;
    }
    userTrackedUpids.delete(upid);
    observedRunningUpids.delete(upid);

    if (typeof isEnabled === "function" && isEnabled()) {
      rememberNotified(upid);
      if (typeof onNotify === "function") {
        onNotify(task);
      }
      return true;
    }
    baselineFinishedUpids.add(upid);
    return false;
  }

  return {
    seedBaseline(tasks = []) {
      if (baselineSeeded) return;
      baselineSeeded = true;
      for (const t of tasks || []) {
        if (!t?.upid) continue;
        if (isTaskRunning(t)) {
          observedRunningUpids.add(t.upid);
        } else if (!userTrackedUpids.has(t.upid)) {
          baselineFinishedUpids.add(t.upid);
        }
      }
    },

    snapshotSettledOnEnable(tasks = []) {
      baselineSeeded = true;
      for (const t of tasks || []) {
        if (!t?.upid) continue;
        if (isTaskRunning(t)) {
          observedRunningUpids.add(t.upid);
        } else if (!userTrackedUpids.has(t.upid)) {
          baselineFinishedUpids.add(t.upid);
        }
      }
    },

    trackUserUpid(upid, currentTasks = []) {
      if (typeof upid !== "string" || !upid.startsWith("UPID:")) {
        return false;
      }
      if (notifiedUpids.has(upid)) {
        return false;
      }
      baselineFinishedUpids.delete(upid);
      userTrackedUpids.add(upid);
      const existing = (currentTasks || []).find((t) => t && t.upid === upid);
      if (existing && !isTaskRunning(existing)) {
        return dispatchIfEligible(existing);
      }
      return false;
    },

    processTasks(tasks = []) {
      const list = Array.isArray(tasks) ? tasks : [];
      if (!baselineSeeded) {
        this.seedBaseline(list);
        // Any task explicitly tracked by the user prior to first snapshot can still fire
        let fired = 0;
        for (const t of list) {
          if (t?.upid && userTrackedUpids.has(t.upid) && !isTaskRunning(t)) {
            if (dispatchIfEligible(t)) fired += 1;
          }
        }
        return fired;
      }

      let fired = 0;
      for (const t of list) {
        if (!t?.upid) continue;
        if (isTaskRunning(t)) {
          observedRunningUpids.add(t.upid);
        } else if (dispatchIfEligible(t)) {
          fired += 1;
        }
      }
      return fired;
    },

    hasNotified(upid) {
      return notifiedUpids.has(upid);
    },

    isTracking(upid) {
      return userTrackedUpids.has(upid) || observedRunningUpids.has(upid);
    },

    getStats() {
      return {
        baselineSeeded,
        trackedUpidCount: userTrackedUpids.size + observedRunningUpids.size,
        notifiedCount: notifiedUpids.size,
      };
    },

    resetSession() {
      baselineSeeded = false;
      baselineFinishedUpids.clear();
      observedRunningUpids.clear();
      userTrackedUpids.clear();
      notifiedUpids.clear();
    },
  };
}

// =============================================================================
// 2. Dynamic 32x32 Canvas Favicon Renderer (Cached Data URLs, Low-Churn Pulse)
// =============================================================================

const faviconUrlCache = new Map();
let offscreenCanvas = null;

function drawRoundedRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function renderFaviconDataUrl(status, pulsePhase = 0) {
  const cacheKey = `${status}:${pulsePhase}`;
  if (faviconUrlCache.has(cacheKey)) {
    return faviconUrlCache.get(cacheKey);
  }
  if (typeof document === "undefined") {
    return null;
  }
  try {
    if (!offscreenCanvas) {
      offscreenCanvas = document.createElement("canvas");
      offscreenCanvas.width = 32;
      offscreenCanvas.height = 32;
    }
    const ctx = offscreenCanvas.getContext("2d");
    if (!ctx) return null;

    ctx.clearRect(0, 0, 32, 32);

    // Base dark rounded tile
    drawRoundedRect(ctx, 1, 1, 30, 30, 7);
    ctx.fillStyle = "#0e1319";
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "#283545";
    ctx.stroke();

    // Crisp orange Proxmox-inspired server bars in upper-left/center
    ctx.fillStyle = "#e57000";
    drawRoundedRect(ctx, 6, 7, 14, 4, 2);
    ctx.fill();
    ctx.fillStyle = "#ff8214";
    drawRoundedRect(ctx, 6, 14, 11, 4, 2);
    ctx.fill();
    ctx.fillStyle = "#388bfd";
    drawRoundedRect(ctx, 6, 21, 9, 4, 2);
    ctx.fill();

    // Status indicator badge (bottom-right) with dark halo ring
    const cx = 23.5;
    const cy = 23.5;
    ctx.beginPath();
    ctx.arc(cx, cy, 8, 0, Math.PI * 2);
    ctx.fillStyle = "#0e1319";
    ctx.fill();

    if (status === "amber" && pulsePhase === 1) {
      ctx.beginPath();
      ctx.arc(cx, cy, 7.2, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(242, 204, 96, 0.35)";
      ctx.fill();
    }

    const palette = {
      green: { outer: "#2ea043", inner: "#7ee787", radius: 5.8 },
      amber: {
        outer: pulsePhase === 1 ? "#f2cc60" : "#d29922",
        inner: pulsePhase === 1 ? "#fff3c4" : "#f2cc60",
        radius: pulsePhase === 1 ? 5.9 : 5.0,
      },
      red: { outer: "#f85149", inner: "#ff9492", radius: 5.8 },
      idle: { outer: "#e57000", inner: "#ffb066", radius: 5.0 },
    };
    const dot = palette[status] || palette.idle;

    ctx.beginPath();
    ctx.arc(cx, cy, dot.radius, 0, Math.PI * 2);
    ctx.fillStyle = dot.outer;
    ctx.fill();

    ctx.beginPath();
    ctx.arc(cx - 1.2, cy - 1.2, Math.max(1.5, dot.radius * 0.35), 0, Math.PI * 2);
    ctx.fillStyle = dot.inner;
    ctx.fill();

    const dataUrl = offscreenCanvas.toDataURL("image/png");
    if (dataUrl && dataUrl.startsWith("data:image/png")) {
      faviconUrlCache.set(cacheKey, dataUrl);
      return dataUrl;
    }
  } catch {
    // degrade gracefully when canvas is blocked
  }
  return null;
}

// =============================================================================
// 3. Browser Runtime Controller (SW + Dynamic Favicon + Bell Toggle + Fallback)
// =============================================================================

let initialized = false;
let swState = "idle";
let swRegistration = null;
let optInEnabled = loadNotifyOptIn();
let bellBtnEl = null;
let menuBtnEl = null;
let currentFaviconStatus = "idle";
let currentFaviconPulse = false;
let pulsePhase = 0;
let pulseTimer = null;
let faviconUpdateCount = 0;
let lastNotificationMeta = null;

let storeUnsub = null;
let advisorUnsub = null;
let visibilityHandler = null;
const fallbackPollTimers = new Map(); // upid -> timerId

function getNotificationApi() {
  if (typeof window !== "undefined" && typeof window.Notification !== "undefined") {
    return window.Notification;
  }
  if (typeof globalThis !== "undefined" && typeof globalThis.Notification !== "undefined") {
    return globalThis.Notification;
  }
  return null;
}

function getNotificationPermission() {
  const api = getNotificationApi();
  if (!api) return "unsupported";
  return String(api.permission || "default");
}

function isEffectiveNotificationEnabled() {
  return Boolean(optInEnabled && getNotificationPermission() === "granted");
}

function requestNotificationPermissionCompat() {
  const api = getNotificationApi();
  if (!api || typeof api.requestPermission !== "function") {
    return Promise.resolve("unsupported");
  }
  try {
    const maybePromise = api.requestPermission();
    if (maybePromise && typeof maybePromise.then === "function") {
      return maybePromise.then((res) => String(res || api.permission || "default"));
    }
    return Promise.resolve(String(maybePromise || api.permission || "default"));
  } catch {
    return new Promise((resolve) => {
      try {
        api.requestPermission((res) => resolve(String(res || api.permission || "default")));
      } catch {
        resolve("denied");
      }
    });
  }
}

function prefersReducedMotion() {
  try {
    return Boolean(
      typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  } catch {
    return false;
  }
}

function clearFallbackPoll(upid) {
  const tid = fallbackPollTimers.get(upid);
  if (tid !== undefined) {
    clearTimeout(tid);
    fallbackPollTimers.delete(upid);
  }
}

function clearAllFallbackPolls() {
  for (const tid of fallbackPollTimers.values()) {
    clearTimeout(tid);
  }
  fallbackPollTimers.clear();
}

function dispatchOsTaskNotification(task) {
  clearFallbackPoll(task.upid);
  const fmt = formatTaskNotification(task);
  lastNotificationMeta = {
    upid: sanitizeNotificationText(task.upid, 128),
    title: fmt.title,
    body: fmt.body,
    status: fmt.status,
    variant: fmt.variant,
    atMs: Date.now(),
  };

  const notifOptions = {
    body: fmt.body,
    icon: "/icons/icon.svg",
    badge: "/icons/icon.svg",
    tag: fmt.tag,
    silent: false,
  };

  const api = getNotificationApi();
  if (api && api.permission === "granted") {
    let dispatched = false;
    try {
      const notif = new api(fmt.title, notifOptions);
      notif.onclick = () => {
        try {
          window.focus?.();
        } catch {
          // ignore
        }
        if (task.upid) {
          openTaskInDrawer(task.upid);
        }
        try {
          notif.close?.();
        } catch {
          // ignore
        }
      };
      dispatched = true;
    } catch {
      dispatched = false;
    }
    if (
      !dispatched &&
      swRegistration &&
      typeof swRegistration.showNotification === "function"
    ) {
      swRegistration.showNotification(fmt.title, notifOptions).catch(() => {});
    }
  }

  // Subtle accompanying in-app toast
  const sepIdx = fmt.title.indexOf(" · ");
  const toastTitle = sepIdx >= 0 ? fmt.title.slice(sepIdx + 3) : fmt.title;
  showToast(`${toastTitle}: ${fmt.body}`, fmt.variant, 4000);
  syncDiagnosticState();
}

const taskTracker = createTaskNotificationTracker({
  isEnabled: isEffectiveNotificationEnabled,
  onNotify: dispatchOsTaskNotification,
});

function scheduleFallbackStatusPoll(upid, attempt = 0) {
  if (attempt >= 8 || taskTracker.hasNotified(upid)) {
    clearFallbackPoll(upid);
    return;
  }
  const parsed = parseUpid(upid);
  if (!parsed?.node) return;
  clearFallbackPoll(upid);

  const delayMs = attempt === 0 ? 2200 : Math.min(8000, 2200 + attempt * 1000);
  const tid = setTimeout(async () => {
    fallbackPollTimers.delete(upid);
    if (!getState().auth.authenticated || taskTracker.hasNotified(upid)) {
      return;
    }
    try {
      const st = await fetchTaskStatus(parsed.node, upid);
      if (st && st.status !== "running") {
        taskTracker.processTasks([
          {
            upid,
            node: st.node || parsed.node,
            type: st.type || parsed.type,
            id: st.id || parsed.id,
            starttime: st.starttime,
            endtime: st.endtime || Math.floor(Date.now() / 1000),
            status: st.exitstatus || "OK",
          },
        ]);
      } else if (st && st.status === "running") {
        scheduleFallbackStatusPoll(upid, attempt + 1);
      }
    } catch {
      // ignore transient network errors
    }
  }, delayMs);
  fallbackPollTimers.set(upid, tid);
}

export function trackUserTaskUpid(upid) {
  if (typeof upid !== "string" || !upid.startsWith("UPID:")) {
    return;
  }
  const firedImmediately = taskTracker.trackUserUpid(upid, getTasks());
  if (!firedImmediately && !taskTracker.hasNotified(upid) && getState().auth.authenticated) {
    scheduleFallbackStatusPoll(upid, 0);
  }
  syncDiagnosticState();
}

function getOrCreateFaviconLink() {
  if (typeof document === "undefined" || !document.head) return null;
  let link = document.getElementById("app-favicon") || document.querySelector('link[rel="icon"]');
  if (!link) {
    link = document.createElement("link");
    link.id = "app-favicon";
    link.rel = "icon";
    document.head.appendChild(link);
  }
  return link;
}

function applyFaviconToDom(status, phase) {
  const link = getOrCreateFaviconLink();
  if (!link) return;
  const dataUrl = renderFaviconDataUrl(status, phase);
  if (dataUrl) {
    if (link.getAttribute("href") !== dataUrl) {
      link.setAttribute("href", dataUrl);
      link.setAttribute("type", "image/png");
      faviconUpdateCount += 1;
    }
  } else if (link.getAttribute("href") !== "/icons/icon.svg") {
    link.setAttribute("href", "/icons/icon.svg");
    link.setAttribute("type", "image/svg+xml");
  }
  link.dataset.faviconStatus = status;
}

function stopPulseTimer() {
  if (pulseTimer !== null) {
    clearInterval(pulseTimer);
    pulseTimer = null;
  }
  pulsePhase = 0;
}

function syncPulseTimer() {
  const docHidden = typeof document !== "undefined" && Boolean(document.hidden);
  const shouldPulse =
    currentFaviconStatus === "amber" &&
    currentFaviconPulse &&
    !docHidden &&
    !prefersReducedMotion();

  if (!shouldPulse) {
    stopPulseTimer();
    return;
  }
  if (pulseTimer !== null) return;
  pulseTimer = setInterval(() => {
    if (typeof document !== "undefined" && document.hidden) {
      stopPulseTimer();
      return;
    }
    pulsePhase = pulsePhase === 0 ? 1 : 0;
    applyFaviconToDom(currentFaviconStatus, pulsePhase);
    syncDiagnosticState();
  }, PULSE_INTERVAL_MS);
}

function updateDynamicFavicon() {
  const st = getState();
  const tasks = getTasks();
  const runningTaskCount = tasks.filter(isTaskRunning).length;
  const advSummary = getAdvisorState()?.summary || null;

  const next = deriveFaviconStatus({
    authenticated: st.auth.authenticated,
    sseState: st.sseState,
    connected: st.snapshot.connected,
    runningTaskCount,
    advisorSummary: advSummary,
  });

  const statusChanged = next.status !== currentFaviconStatus || next.pulse !== currentFaviconPulse;
  currentFaviconStatus = next.status;
  currentFaviconPulse = next.pulse;

  if (statusChanged) {
    pulsePhase = 0;
    applyFaviconToDom(currentFaviconStatus, 0);
  }
  syncPulseTimer();

  // Keep <meta name="theme-color"> aligned with active Light/Dark theme
  if (typeof document !== "undefined") {
    const metaTheme = document.getElementById("theme-color-meta");
    if (metaTheme) {
      const targetColor = st.theme === "light" ? "#f3f6fa" : "#0e1319";
      if (metaTheme.getAttribute("content") !== targetColor) {
        metaTheme.setAttribute("content", targetColor);
      }
    }
  }
  syncDiagnosticState();
}

function computeBellUiState() {
  const perm = getNotificationPermission();
  if (perm === "unsupported") return "unsupported";
  if (perm === "denied") return "denied";
  if (optInEnabled && perm === "granted") return "on";
  return "off";
}

function renderBellButton() {
  const uiState = computeBellUiState();
  const isOn = uiState === "on";
  const titles = {
    on: "Desktop task notifications: On (click to mute)",
    off: "Desktop task notifications: Off (click to enable)",
    denied: "Desktop task notifications blocked by browser permissions",
    unsupported: "Desktop notifications are not supported in this browser",
  };
  const labels = {
    on: "Notifications: On (Mute)",
    off: "Notifications: Off (Enable)",
    denied: "Notifications: Blocked",
    unsupported: "Notifications: Unsupported",
  };

  if (bellBtnEl) {
    bellBtnEl.dataset.notifyState = uiState;
    bellBtnEl.setAttribute("aria-pressed", String(isOn));
    bellBtnEl.classList.toggle("active", isOn);
    bellBtnEl.title = titles[uiState];
  }
  if (menuBtnEl) {
    menuBtnEl.textContent = labels[uiState];
  }
  syncDiagnosticState();
}

export async function toggleTaskNotifications() {
  const perm = getNotificationPermission();
  if (perm === "unsupported") {
    optInEnabled = saveNotifyOptIn(false);
    renderBellButton();
    showToast("Desktop notifications are not supported in this browser.", "info");
    return { enabled: false, permission: "unsupported" };
  }

  if (isEffectiveNotificationEnabled()) {
    optInEnabled = saveNotifyOptIn(false);
    renderBellButton();
    showToast("Desktop task notifications muted.", "info");
    return { enabled: false, permission: perm };
  }

  if (perm === "denied") {
    optInEnabled = saveNotifyOptIn(false);
    renderBellButton();
    showToast(
      "Browser notification permission is blocked. Enable notifications in site settings to receive task alerts.",
      "warn"
    );
    return { enabled: false, permission: "denied" };
  }

  const grantedPerm =
    perm === "granted" ? "granted" : await requestNotificationPermissionCompat();

  if (grantedPerm === "granted") {
    taskTracker.snapshotSettledOnEnable(getTasks());
    optInEnabled = saveNotifyOptIn(true);
    renderBellButton();
    showToast("Desktop task notifications enabled for background UPID tasks.", "ok");
    return { enabled: true, permission: "granted" };
  }

  optInEnabled = saveNotifyOptIn(false);
  renderBellButton();
  if (grantedPerm === "denied") {
    showToast("Desktop notification permission was denied.", "warn");
  } else {
    showToast("Desktop task notifications remain off.", "info");
  }
  return { enabled: false, permission: grantedPerm };
}

export async function registerPanelServiceWorker() {
  if (typeof window === "undefined" || typeof navigator === "undefined") {
    swState = "unsupported";
    return null;
  }
  const supported = canRegisterServiceWorker({
    hasServiceWorker: Boolean(
      navigator.serviceWorker && typeof navigator.serviceWorker.register === "function"
    ),
    isSecureContext: Boolean(window.isSecureContext),
    protocol: window.location?.protocol || "",
    hostname: window.location?.hostname || "",
  });
  if (!supported) {
    swState = "unsupported";
    syncDiagnosticState();
    return null;
  }
  swState = "registering";
  syncDiagnosticState();
  try {
    swRegistration = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
    swState = "registered";
    syncDiagnosticState();
    return swRegistration;
  } catch {
    swState = "failed";
    syncDiagnosticState();
    return null;
  }
}

function buildDiagnosticSnapshot() {
  const stats = taskTracker.getStats();
  const link = typeof document !== "undefined" ? document.getElementById("app-favicon") : null;
  return Object.freeze({
    faviconStatus: currentFaviconStatus,
    faviconHrefPrefix: (link?.getAttribute("href") || "").slice(0, 22),
    faviconUpdateCount,
    swSupported:
      typeof window !== "undefined" &&
      typeof navigator !== "undefined" &&
      canRegisterServiceWorker({
        hasServiceWorker: Boolean(navigator.serviceWorker?.register),
        isSecureContext: Boolean(window.isSecureContext),
        protocol: window.location?.protocol || "",
        hostname: window.location?.hostname || "",
      }),
    swState,
    notifySupported: Boolean(getNotificationApi()),
    permission: getNotificationPermission(),
    optIn: optInEnabled,
    effectiveEnabled: isEffectiveNotificationEnabled(),
    trackedUpidCount: stats.trackedUpidCount,
    notifiedCount: stats.notifiedCount,
    lastNotification: lastNotificationMeta ? Object.freeze({ ...lastNotificationMeta }) : null,
  });
}

function syncDiagnosticState() {
  if (typeof window !== "undefined") {
    window.__pwaNotifyState = buildDiagnosticSnapshot();
  }
}

export function resetPwaNotifySession() {
  clearAllFallbackPolls();
  taskTracker.resetSession();
  stopPulseTimer();
  currentFaviconStatus = "idle";
  currentFaviconPulse = false;
  applyFaviconToDom("idle", 0);
  renderBellButton();
  syncDiagnosticState();
}

export function initPwaNotify({ bellBtn = null, menuBtn = null } = {}) {
  bellBtnEl = bellBtn;
  menuBtnEl = menuBtn;
  optInEnabled = loadNotifyOptIn();

  if (bellBtnEl && !bellBtnEl.dataset.pwaBound) {
    bellBtnEl.dataset.pwaBound = "1";
    bellBtnEl.addEventListener("click", () => {
      toggleTaskNotifications().catch(() => {});
    });
  }
  if (menuBtnEl && !menuBtnEl.dataset.pwaBound) {
    menuBtnEl.dataset.pwaBound = "1";
    menuBtnEl.addEventListener("click", () => {
      const dropdown = document.getElementById("user-menu-dropdown");
      const menuTrigger = document.getElementById("user-menu-btn");
      if (dropdown) dropdown.hidden = true;
      if (menuTrigger) menuTrigger.setAttribute("aria-expanded", "false");
      toggleTaskNotifications().catch(() => {});
    });
  }

  if (!initialized) {
    initialized = true;

    setApiMutationHook((payload) => {
      for (const upid of extractUpidsFromPayload(payload)) {
        trackUserTaskUpid(upid);
      }
    });
    setTrackUpidHook((upid) => {
      trackUserTaskUpid(upid);
    });

    storeUnsub = subscribe((state, reason) => {
      if (reason === "cluster-switch") {
        clearAllFallbackPolls();
        taskTracker.resetSession();
        updateDynamicFavicon();
        return;
      }
      if (state.auth.authenticated && (reason === "snapshot" || reason === "diff")) {
        taskTracker.processTasks(getTasks());
      }
      if (
        reason === "snapshot" ||
        reason === "diff" ||
        reason === "sse" ||
        reason === "health" ||
        reason === "auth" ||
        reason === "theme"
      ) {
        updateDynamicFavicon();
      }
    });

    advisorUnsub = subscribeAdvisor(() => {
      updateDynamicFavicon();
    });

    if (typeof document !== "undefined") {
      visibilityHandler = () => {
        syncPulseTimer();
      };
      document.addEventListener("visibilitychange", visibilityHandler);
    }
  }

  applyFaviconToDom(currentFaviconStatus, 0);
  renderBellButton();
  updateDynamicFavicon();
  return {
    destroy() {
      stopPulseTimer();
      clearAllFallbackPolls();
      if (storeUnsub) {
        storeUnsub();
        storeUnsub = null;
      }
      if (advisorUnsub) {
        advisorUnsub();
        advisorUnsub = null;
      }
      if (visibilityHandler && typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", visibilityHandler);
        visibilityHandler = null;
      }
      setApiMutationHook(null);
      setTrackUpidHook(null);
      initialized = false;
    },
  };
}

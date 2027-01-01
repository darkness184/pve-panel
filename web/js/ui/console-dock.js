/**
 * Wave 2 (U3): Multi-Console Power Workspace
 * 1. Persistent Floating Picture-in-Picture (PiP) Console (#pip-console-root):
 *    - Live DOM reparenting outside #workspace so navigating across ANY tab never resets WebSockets
 *    - Drag-by-header, corner resize (auto-triggering fitAddon.fit() / noVNC scale),
 *      minimize-to-bottom-pill, quick Ctrl+Alt+Del & Paste as Keystrokes, Dock back to Workspace
 * 2. Multi-Console Split Grid (1x1 / 1x2 / 2x2) & Broadcast Keystrokes Mode:
 *    - Simultaneous independent Node Shell, LXC xterm.js, and QEMU noVNC/Serial panes
 *    - Per-pane quick resource selector & selective broadcast participation checkboxes
 *    - Amber warning border + badge + real-time keyboard multiplexing across participating panes
 *    - Strict cleanup on pane close, layout shrink, route switch, and logout
 *
 * Pure ES module with zero /vendor imports and zero unguarded top-level DOM side effects
 * so pure Node unit tests can import it directly.
 */

import { apiPost, getActiveClusterId } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import {
  getGuests,
  getNodes,
  getResourceById,
  getState,
  openTaskInDrawer,
  selectResource,
} from "../lib/store.js";
import { showToast } from "./modal.js";
import {
  openSnippetsDrawer,
  refreshSnippetsDrawerTarget,
  registerConsoleTargetProvider,
} from "./snippets-drawer.js";

export const GRID_LAYOUTS = Object.freeze({
  "1x1": Object.freeze({ id: "1x1", label: "1×1", slots: 1, cols: 1, rows: 1 }),
  "1x2": Object.freeze({ id: "1x2", label: "1×2", slots: 2, cols: 2, rows: 1 }),
  "2x2": Object.freeze({ id: "2x2", label: "2×2", slots: 4, cols: 2, rows: 2 }),
});

// =============================================================================
// 1. Pure Exported Helpers (Unit-Testable in Pure Node)
// =============================================================================

/**
 * Builds a structured target descriptor from a selector key:
 * - "node/<name>"
 * - "lxc/<vmid>"
 * - "qemu-vnc/<vmid>"
 * - "qemu-serial/<vmid>"
 */
export function buildConsoleTargetDescriptor(optionKey, { nodes = [], guests = [] } = {}) {
  const key = String(optionKey || "").trim();
  if (!key) return null;

  if (key.startsWith("node/")) {
    const nodeName = key.slice(5);
    const matched = (nodes || []).find((n) => String(n.node) === nodeName);
    if (!nodeName) return null;
    return {
      key,
      targetType: "node",
      mode: "term",
      resourceId: `node/${nodeName}`,
      tab: "shell",
      node: nodeName,
      vmid: null,
      name: nodeName,
      status: matched?.status || "online",
      label: `Node ${nodeName} (>_ Shell)`,
      wsPath: `/ws/node/${encodeURIComponent(nodeName)}/term`,
      extraParams: {},
    };
  }

  if (key.startsWith("lxc/")) {
    const vmid = Number(key.slice(4));
    const g = (guests || []).find(
      (item) => item.type === "lxc" && Number(item.vmid) === vmid && !item.template
    );
    if (!g) return null;
    return {
      key,
      targetType: "lxc",
      mode: "term",
      resourceId: g.id || `lxc/${g.vmid}`,
      tab: "console",
      node: g.node,
      vmid: g.vmid,
      name: g.name || `ct-${g.vmid}`,
      status: g.status || "stopped",
      guest: g,
      label: `CT ${g.vmid} (${g.name || g.id})`,
      wsPath: `/ws/lxc/${encodeURIComponent(g.node)}/${g.vmid}/term`,
      extraParams: {},
    };
  }

  if (key.startsWith("qemu-vnc/") || key.startsWith("qemu-serial/")) {
    const isSerial = key.startsWith("qemu-serial/");
    const vmid = Number(key.slice(isSerial ? 12 : 9));
    const g = (guests || []).find(
      (item) => item.type === "qemu" && Number(item.vmid) === vmid && !item.template
    );
    if (!g) return null;
    return {
      key,
      targetType: "qemu",
      mode: isSerial ? "serial" : "vnc",
      resourceId: g.id || `qemu/${g.vmid}`,
      tab: "console",
      node: g.node,
      vmid: g.vmid,
      name: g.name || `vm-${g.vmid}`,
      status: g.status || "stopped",
      guest: g,
      label: isSerial
        ? `VM ${g.vmid} (${g.name || g.id}) [Serial]`
        : `VM ${g.vmid} (${g.name || g.id}) [noVNC]`,
      wsPath: isSerial
        ? `/ws/qemu/${encodeURIComponent(g.node)}/${g.vmid}/term`
        : `/ws/qemu/${encodeURIComponent(g.node)}/${g.vmid}/vnc`,
      extraParams: isSerial ? { serial: "serial0" } : {},
    };
  }

  return null;
}

/**
 * Lists all selectable console targets (Nodes, non-template LXC containers,
 * and non-template QEMU VMs in both noVNC and Serial modes).
 */
export function listAvailableConsoleTargets({ nodes = [], guests = [] } = {}) {
  const out = [];
  for (const n of nodes || []) {
    if (!n?.node) continue;
    const desc = buildConsoleTargetDescriptor(`node/${n.node}`, { nodes, guests });
    if (desc) out.push(desc);
  }
  for (const g of guests || []) {
    if (!g || g.template) continue;
    if (g.type === "lxc") {
      const desc = buildConsoleTargetDescriptor(`lxc/${g.vmid}`, { nodes, guests });
      if (desc) out.push(desc);
    } else if (g.type === "qemu") {
      const vnc = buildConsoleTargetDescriptor(`qemu-vnc/${g.vmid}`, { nodes, guests });
      const ser = buildConsoleTargetDescriptor(`qemu-serial/${g.vmid}`, { nodes, guests });
      if (vnc) out.push(vnc);
      if (ser) out.push(ser);
    }
  }
  return out;
}

/**
 * Picks up to `count` diverse, currently online/running default targets for the
 * Multi-Console Split Grid (Node Shell, LXC terminal, QEMU noVNC, second LXC/Node).
 */
export function pickDefaultGridTargets({ nodes = [], guests = [] } = {}, count = 4) {
  const onlineNodes = (nodes || []).filter((n) => n?.node && n.status === "online");
  const runningLxcs = (guests || []).filter(
    (g) => g && !g.template && g.type === "lxc" && g.status === "running"
  );
  const runningQemus = (guests || []).filter(
    (g) => g && !g.template && g.type === "qemu" && g.status === "running"
  );

  const candidates = [];
  if (onlineNodes[0]) candidates.push(`node/${onlineNodes[0].node}`);
  if (runningLxcs[0]) candidates.push(`lxc/${runningLxcs[0].vmid}`);
  if (runningQemus[0]) candidates.push(`qemu-vnc/${runningQemus[0].vmid}`);
  if (runningLxcs[1]) candidates.push(`lxc/${runningLxcs[1].vmid}`);
  if (onlineNodes[1]) candidates.push(`node/${onlineNodes[1].node}`);
  for (const q of runningQemus.slice(1)) {
    candidates.push(`qemu-vnc/${q.vmid}`);
  }
  for (const l of runningLxcs.slice(2)) {
    candidates.push(`lxc/${l.vmid}`);
  }

  const deduped = [];
  const seen = new Set();
  for (const k of candidates) {
    if (!seen.has(k)) {
      seen.add(k);
      deduped.push(k);
      if (deduped.length >= count) break;
    }
  }
  return deduped;
}

/**
 * Pure broadcast target selection logic:
 * - When broadcastEnabled is false -> []
 * - When sourcePaneId is set (live typing inside a pane):
 *   if the source pane is NOT checked -> [] (stays strictly local to source pane)
 *   otherwise -> all OTHER checked & connected panes
 * - When sourcePaneId is null (Broadcast Command Bar or Snippet Broadcast):
 *   returns all checked & connected panes
 */
export function resolveBroadcastTargets(
  panes,
  { broadcastEnabled = false, sourcePaneId = null } = {}
) {
  if (!broadcastEnabled || !Array.isArray(panes)) {
    return [];
  }
  if (sourcePaneId !== null && sourcePaneId !== undefined) {
    const src = panes.find((p) => p && p.id === sourcePaneId);
    if (!src || !src.checked) {
      return [];
    }
    return panes.filter(
      (p) => p && p.id !== sourcePaneId && Boolean(p.checked) && Boolean(p.connected)
    );
  }
  return panes.filter((p) => p && Boolean(p.checked) && Boolean(p.connected));
}

/**
 * Clamps floating PiP window bounds cleanly inside the active viewport (desktop & mobile).
 */
export function clampPipBounds(rect, viewport) {
  const vw = Math.max(320, Number(viewport?.width) || 1366);
  const vh = Math.max(320, Number(viewport?.height) || 768);
  const margin = vw <= 480 ? 6 : 12;
  const topBarSafe = 48;

  const maxW = Math.max(260, vw - margin * 2);
  const maxH = Math.max(200, vh - topBarSafe - margin);
  const minW = Math.min(340, maxW);
  const minH = Math.min(230, maxH);

  const width = Math.round(Math.max(minW, Math.min(maxW, Number(rect?.width) || 540)));
  const height = Math.round(Math.max(minH, Math.min(maxH, Number(rect?.height) || 360)));

  const maxX = Math.max(margin, vw - width - margin);
  const maxY = Math.max(topBarSafe, vh - height - margin);
  const rawX = Number.isFinite(Number(rect?.x)) ? Number(rect.x) : maxX;
  const rawY = Number.isFinite(Number(rect?.y)) ? Number(rect.y) : maxY;

  return {
    x: Math.round(Math.max(margin, Math.min(maxX, rawX))),
    y: Math.round(Math.max(topBarSafe, Math.min(maxY, rawY))),
    width,
    height,
  };
}

/**
 * Translates a browser KeyboardEvent from a noVNC pane into an xterm.js terminal
 * input string for cross-protocol Broadcast Keystrokes multiplexing.
 */
export function keyboardEventToTerminalInput(ev) {
  if (!ev || typeof ev.key !== "string") return null;
  const key = ev.key;
  if (
    key === "Shift" ||
    key === "Control" ||
    key === "Alt" ||
    key === "Meta" ||
    key === "CapsLock" ||
    key === "NumLock" ||
    key === "ScrollLock"
  ) {
    return null;
  }
  if (ev.metaKey) return null;

  if (ev.ctrlKey && !ev.altKey) {
    const lower = key.toLowerCase();
    if (lower.length === 1 && lower >= "a" && lower <= "z") {
      return String.fromCharCode(lower.charCodeAt(0) - 96);
    }
    return null;
  }
  if (ev.altKey) return null;

  switch (key) {
    case "Enter":
      return "\r";
    case "Backspace":
      return "\x7f";
    case "Tab":
      return "\t";
    case "Escape":
      return "\x1b";
    case "ArrowUp":
      return "\x1b[A";
    case "ArrowDown":
      return "\x1b[B";
    case "ArrowRight":
      return "\x1b[C";
    case "ArrowLeft":
      return "\x1b[D";
    case "Home":
      return "\x1b[H";
    case "End":
      return "\x1b[F";
    case "Delete":
      return "\x1b[3~";
    default:
      return key.length === 1 ? key : null;
  }
}

// =============================================================================
// 2. Console Factory Registry & Active Target Provider Wiring
// =============================================================================

let consoleFactories = {
  mountXtermConsole: null,
  mountNoVncConsole: null,
};

let clusterSwitchHandler = null;

export function registerClusterSwitchHandler(fn) {
  clusterSwitchHandler = typeof fn === "function" ? fn : null;
}

let activeWorkspaceConsole = null;
let activeMultiConsole = null;
let pipEntry = null;
let pendingDockEntry = null;
let requestedGridLayout = "2x2";

const pipListeners = new Set();

export function registerConsoleFactories(factories) {
  consoleFactories = {
    mountXtermConsole: factories?.mountXtermConsole || consoleFactories.mountXtermConsole,
    mountNoVncConsole: factories?.mountNoVncConsole || consoleFactories.mountNoVncConsole,
  };
}

function notifyPipListeners() {
  for (const fn of pipListeners) {
    try {
      fn(getPipState());
    } catch {
      // ignore listener errors
    }
  }
  refreshSnippetsDrawerTarget();
}

export function subscribePipState(listener) {
  pipListeners.add(listener);
  return () => pipListeners.delete(listener);
}

export function setActiveWorkspaceConsole(handle) {
  activeWorkspaceConsole = handle || null;
  refreshSnippetsDrawerTarget();
}

function wrapHandleAsSnippetTarget(handle, fallbackLabel = "") {
  if (!handle) return null;
  const meta = handle.targetMeta || {};
  const label =
    meta.label ||
    fallbackLabel ||
    (meta.targetType === "node"
      ? `Node ${meta.node}`
      : `${String(meta.targetType || "guest").toUpperCase()} ${meta.vmid ?? ""} (${meta.name || ""})`.trim());
  return {
    kind: handle.kind,
    label,
    targetMeta: meta,
    sendText: (text, opts) => handle.sendText(text, opts),
    focus: () => handle.focus?.(),
  };
}

// Wire active & broadcast console targets into U4 Snippets Drawer
registerConsoleTargetProvider(() => {
  if (activeMultiConsole) {
    return activeMultiConsole.getSnippetTargets();
  }
  if (activeWorkspaceConsole) {
    return {
      activeTarget: wrapHandleAsSnippetTarget(activeWorkspaceConsole),
      broadcastEnabled: false,
      broadcastTargets: [],
    };
  }
  if (pipEntry?.handle) {
    return {
      activeTarget: wrapHandleAsSnippetTarget(pipEntry.handle, pipEntry.origin?.title),
      broadcastEnabled: false,
      broadcastTargets: [],
    };
  }
  return { activeTarget: null, broadcastEnabled: false, broadcastTargets: [] };
});

// =============================================================================
// 3. Persistent Floating Picture-in-Picture (PiP) Console (#pip-console-root)
// =============================================================================

let pipWindowResizeBound = false;

function onPipWindowResize() {
  if (!pipEntry || !pipEntry.windowEl) return;
  pipEntry.bounds = clampPipBounds(pipEntry.bounds, {
    width: window.innerWidth,
    height: window.innerHeight,
  });
  applyPipBounds(pipEntry.windowEl, pipEntry.bounds);
  if (!pipEntry.minimized) {
    pipEntry.handle?.fit?.();
  }
}

function bindPipWindowResize() {
  if (!pipWindowResizeBound && typeof window !== "undefined") {
    pipWindowResizeBound = true;
    window.addEventListener("resize", onPipWindowResize);
  }
}

function unbindPipWindowResize() {
  if (pipWindowResizeBound && typeof window !== "undefined") {
    pipWindowResizeBound = false;
    window.removeEventListener("resize", onPipWindowResize);
  }
}

function ensurePipRoot() {
  if (typeof document === "undefined") return null;
  let root = document.getElementById("pip-console-root");
  if (!root) {
    root = el("div", { id: "pip-console-root", className: "pip-console-root" });
    document.body.appendChild(root);
  }
  return root;
}

function applyPipBounds(winEl, bounds) {
  if (!winEl || !bounds) return;
  winEl.style.left = `${bounds.x}px`;
  winEl.style.top = `${bounds.y}px`;
  winEl.style.width = `${bounds.width}px`;
  winEl.style.height = `${bounds.height}px`;
}

export function getConsoleDockDiagnostics() {
  return {
    hasPip: Boolean(pipEntry),
    pipConnected: Boolean(pipEntry?.handle?.isConnected?.()),
    pipMinimized: Boolean(pipEntry?.minimized),
    pipSubscriberCount: pipListeners.size,
    hasActiveWorkspaceConsole: Boolean(activeWorkspaceConsole),
    hasMultiConsole: Boolean(activeMultiConsole),
  };
}

export function getPipState() {
  if (!pipEntry) return null;
  return {
    origin: pipEntry.origin,
    minimized: pipEntry.minimized,
    kind: pipEntry.handle?.kind || "xterm",
  };
}

export function getPipForResource(resourceKey) {
  if (!pipEntry || !pipEntry.origin) return null;
  return pipEntry.origin.resourceKey === resourceKey ? pipEntry : null;
}

export function claimPendingDockSession(resourceKey) {
  if (!pendingDockEntry) return null;
  if (pendingDockEntry.origin?.resourceKey !== resourceKey) {
    return null;
  }
  const claimed = pendingDockEntry;
  pendingDockEntry = null;
  return claimed;
}

export function minimizePip() {
  if (!pipEntry) return;
  pipEntry.minimized = true;
  if (pipEntry.windowEl) pipEntry.windowEl.hidden = true;
  if (pipEntry.pillEl) pipEntry.pillEl.hidden = false;
  notifyPipListeners();
}

export function restorePip() {
  if (!pipEntry) return;
  pipEntry.minimized = false;
  if (pipEntry.pillEl) pipEntry.pillEl.hidden = true;
  if (pipEntry.windowEl) {
    pipEntry.bounds = clampPipBounds(pipEntry.bounds, {
      width: window.innerWidth,
      height: window.innerHeight,
    });
    applyPipBounds(pipEntry.windowEl, pipEntry.bounds);
    pipEntry.windowEl.hidden = false;
  }
  requestAnimationFrame(() => {
    pipEntry?.handle?.fit?.();
    pipEntry?.handle?.focus?.();
  });
  notifyPipListeners();
}

export function focusPipWindow() {
  if (!pipEntry) return;
  if (pipEntry.minimized) {
    restorePip();
  } else {
    pipEntry.handle?.focus?.();
  }
}

export function closePipConsole() {
  if (!pipEntry) return;
  const entry = pipEntry;
  pipEntry = null;
  unbindPipWindowResize();
  try {
    entry.handle?.destroy?.();
  } catch {
    // ignore cleanup error
  }
  const root = typeof document !== "undefined" ? document.getElementById("pip-console-root") : null;
  if (root) clear(root);
  notifyPipListeners();
}

export function dockPipToWorkspace() {
  if (!pipEntry) return false;
  const entry = pipEntry;
  const origin = entry.origin || {};
  const activeCid =
    String(getActiveClusterId() || getState().fleet?.activeClusterId || "").trim();

  if (origin.clusterId && activeCid && origin.clusterId !== activeCid) {
    if (typeof clusterSwitchHandler === "function") {
      pipEntry = null;
      unbindPipWindowResize();
      pendingDockEntry = {
        handle: entry.handle,
        origin,
      };
      const root =
        typeof document !== "undefined" ? document.getElementById("pip-console-root") : null;
      if (root) clear(root);
      clusterSwitchHandler(origin.clusterId, {
        targetResourceId: origin.resourceId || "datacenter",
        targetTab: origin.tab || "console",
        silent: true,
      })
        .then(() => notifyPipListeners())
        .catch(() => {
          closePipConsole();
        });
      return true;
    }
    showToast(
      `Switch active cluster back to '${origin.clusterId}' to dock this console.`,
      "warn"
    );
    return false;
  }

  // Verify target resource still exists (for non-multiconsole origins)
  if (
    origin.resourceId &&
    origin.resourceId !== "datacenter" &&
    origin.resourceId !== "multiconsole" &&
    !getResourceById(origin.resourceId)
  ) {
    showToast(`Resource ${origin.resourceId} is no longer available to dock back.`, "warn");
    return false;
  }

  pipEntry = null;
  unbindPipWindowResize();
  pendingDockEntry = {
    handle: entry.handle,
    origin,
  };

  // Remove PiP chrome WITHOUT destroying handle or its WebSocket
  const root = typeof document !== "undefined" ? document.getElementById("pip-console-root") : null;
  if (root) clear(root);

  if (origin.resourceId) {
    selectResource(origin.resourceId, origin.tab || "console");
  }
  notifyPipListeners();
  return true;
}

/**
 * Reparents an active console session's live DOM element into #pip-console-root
 * outside #workspace so navigating across tabs NEVER closes or resets the WebSocket.
 */
export function detachToPip(sessionHandle, origin = {}) {
  if (!sessionHandle || !sessionHandle.element) return false;
  const root = ensurePipRoot();
  if (!root) return false;

  if (pipEntry) {
    closePipConsole();
    showToast("Replaced previous PiP console session", "info");
  }
  if (pendingDockEntry) {
    try {
      pendingDockEntry.handle?.destroy?.();
    } catch {
      // ignore
    }
    pendingDockEntry = null;
  }

  const vw = window.innerWidth || 1366;
  const vh = window.innerHeight || 768;
  const initialW = vw <= 768 ? vw - 16 : Math.min(580, Math.round(vw * 0.44));
  const initialH = vh <= 768 ? Math.min(340, vh - 110) : 390;
  const bounds = clampPipBounds(
    {
      x: vw - initialW - 18,
      y: vh - initialH - 52,
      width: initialW,
      height: initialH,
    },
    { width: vw, height: vh }
  );

  const titleText =
    origin.title ||
    sessionHandle.targetMeta?.label ||
    (sessionHandle.targetMeta?.targetType === "node"
      ? `Node ${sessionHandle.targetMeta.node} Shell`
      : `Console ${sessionHandle.targetMeta?.vmid || ""}`);

  const bodyEl = el("div", { className: "pip-body" });
  const resizeHandle = el("div", {
    className: "pip-resize-handle",
    title: "Drag to resize PiP console",
    "aria-label": "Resize PiP console",
  });

  const isVnc = sessionHandle.kind === "novnc";

  const headerEl = el(
    "div",
    { className: "pip-header" },
    el(
      "div",
      { className: "pip-header-title" },
      el("span", { className: "status-dot ok", "aria-hidden": "true" }),
      el("strong", { className: "pip-title-text", text: titleText }),
      badge(isVnc ? "noVNC" : "xterm.js", "info")
    ),
    el(
      "div",
      { className: "pip-header-actions" },
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        title: "Open Command Snippets Drawer",
        text: ">_ Snippets",
        onClick: () => openSnippetsDrawer(),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        title: isVnc ? "Paste clipboard as RFB keystrokes" : "Paste text to terminal",
        text: "Paste as Keystrokes",
        onClick: () => sessionHandle.triggerPasteAction?.(),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        disabled: !isVnc,
        title: isVnc
          ? "Send Ctrl+Alt+Del to guest"
          : "Ctrl+Alt+Del applies to QEMU noVNC graphical consoles",
        text: "Ctrl+Alt+Del",
        onClick: () => {
          if (sessionHandle.sendCtrlAltDel?.()) {
            showToast(`Sent Ctrl+Alt+Del to ${titleText}`, "info");
          }
        },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        dataset: { pipAction: "dock" },
        title: "Dock live console back into main workspace",
        text: "Dock back to Workspace",
        onClick: () => dockPipToWorkspace(),
      }),
      el("button", {
        type: "button",
        className: "icon-btn",
        dataset: { pipAction: "minimize" },
        "aria-label": "Minimize PiP console to bottom pill",
        title: "Minimize to bottom pill",
        text: "_",
        onClick: () => minimizePip(),
      }),
      el("button", {
        type: "button",
        className: "icon-btn",
        dataset: { pipAction: "close" },
        "aria-label": "Close PiP console",
        title: "Close PiP console & disconnect",
        text: "✕",
        onClick: () => closePipConsole(),
      })
    )
  );

  const windowEl = el(
    "div",
    {
      className: "pip-window",
      role: "region",
      "aria-label": `Picture-in-Picture Console: ${titleText}`,
    },
    headerEl,
    bodyEl,
    resizeHandle
  );
  applyPipBounds(windowEl, bounds);

  const pillEl = el(
    "div",
    { className: "pip-pill", hidden: true },
    el(
      "button",
      {
        type: "button",
        className: "pip-pill-restore",
        dataset: { pipAction: "restore" },
        onClick: () => restorePip(),
      },
      el("span", { className: "status-dot ok", "aria-hidden": "true" }),
      el("span", { className: "pip-pill-label", text: `PiP: ${titleText}` }),
      badge("Restore", "info")
    ),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Dock",
      onClick: () => dockPipToWorkspace(),
    }),
    el("button", {
      type: "button",
      className: "icon-btn",
      "aria-label": "Close PiP console",
      text: "✕",
      onClick: () => closePipConsole(),
    })
  );

  // Drag-by-header (pointer capture, ignoring button clicks)
  headerEl.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    if (ev.target?.closest && ev.target.closest("button, input, select")) return;
    ev.preventDefault();
    const startX = ev.clientX;
    const startY = ev.clientY;
    const startRect = { ...pipEntry.bounds };
    headerEl.setPointerCapture?.(ev.pointerId);
    windowEl.classList.add("is-dragging");

    const onMove = (mev) => {
      if (!pipEntry) return;
      pipEntry.bounds = clampPipBounds(
        {
          ...startRect,
          x: startRect.x + (mev.clientX - startX),
          y: startRect.y + (mev.clientY - startY),
        },
        { width: window.innerWidth, height: window.innerHeight }
      );
      applyPipBounds(windowEl, pipEntry.bounds);
    };
    const onUp = () => {
      windowEl.classList.remove("is-dragging");
      headerEl.removeEventListener("pointermove", onMove);
      headerEl.removeEventListener("pointerup", onUp);
      headerEl.removeEventListener("pointercancel", onUp);
    };
    headerEl.addEventListener("pointermove", onMove);
    headerEl.addEventListener("pointerup", onUp);
    headerEl.addEventListener("pointercancel", onUp);
  });

  // Corner resize (pointer capture + live fitAddon.fit() / noVNC scale refresh)
  resizeHandle.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    const startX = ev.clientX;
    const startY = ev.clientY;
    const startRect = { ...pipEntry.bounds };
    resizeHandle.setPointerCapture?.(ev.pointerId);
    windowEl.classList.add("is-resizing");

    const onMove = (mev) => {
      if (!pipEntry) return;
      pipEntry.bounds = clampPipBounds(
        {
          ...startRect,
          width: startRect.width + (mev.clientX - startX),
          height: startRect.height + (mev.clientY - startY),
        },
        { width: window.innerWidth, height: window.innerHeight }
      );
      applyPipBounds(windowEl, pipEntry.bounds);
      pipEntry.handle?.fit?.();
    };
    const onUp = () => {
      windowEl.classList.remove("is-resizing");
      resizeHandle.removeEventListener("pointermove", onMove);
      resizeHandle.removeEventListener("pointerup", onUp);
      resizeHandle.removeEventListener("pointercancel", onUp);
      pipEntry?.handle?.fit?.();
    };
    resizeHandle.addEventListener("pointermove", onMove);
    resizeHandle.addEventListener("pointerup", onUp);
    resizeHandle.addEventListener("pointercancel", onUp);
  });

  // Reparent the LIVE console card into PiP body (zero WebSocket interruption)
  clear(root);
  bodyEl.appendChild(sessionHandle.element);
  root.append(windowEl, pillEl);

  sessionHandle.setContainerMode?.("pip", {
    onDockBack: () => dockPipToWorkspace(),
  });

  pipEntry = {
    handle: sessionHandle,
    origin: {
      clusterId:
        origin.clusterId ||
        sessionHandle.targetMeta?.clusterId ||
        getActiveClusterId() ||
        getState().fleet?.activeClusterId ||
        "",
      resourceKey: origin.resourceKey || "",
      resourceId: origin.resourceId || "",
      tab: origin.tab || "console",
      qemuMode: origin.qemuMode || null,
      title: titleText,
    },
    bounds,
    minimized: false,
    windowEl,
    pillEl,
  };
  bindPipWindowResize();

  requestAnimationFrame(() => {
    sessionHandle.fit?.();
    sessionHandle.focus?.();
  });

  notifyPipListeners();
  return true;
}

/**
 * Launches a live Floating Picture-in-Picture (PiP) console directly for a guest or node
 * without navigating away from the current workspace view (e.g. from the 3D Basalt Matrix).
 */
export async function openFloatingPipConsole(target) {
  if (!target || typeof target !== "object") return false;
  if (target.template) {
    showToast("Templates do not have an interactive console", "warn");
    return false;
  }

  const isNode = target.kind === "node" || target.type === "node";
  const nodeName = String(target.node || "");
  if (!nodeName) return false;

  let resourceKey = "";
  let resourceId = "";
  let tab = "console";
  let qemuMode = null;
  let title = "";
  let mode = "term";
  let wsPath = "";
  let targetMeta = null;

  if (isNode) {
    resourceKey = `node/${nodeName}:shell:term`;
    resourceId = `node/${nodeName}`;
    tab = "shell";
    title = `Node ${nodeName} (>_ Shell)`;
    mode = "term";
    wsPath = `/ws/node/${encodeURIComponent(nodeName)}/term`;
    targetMeta = {
      targetType: "node",
      mode: "term",
      node: nodeName,
      vmid: null,
      name: nodeName,
      label: title,
    };
  } else if (target.type === "lxc") {
    const vmid = Number(target.vmid);
    resourceId = target.id || `lxc/${vmid}`;
    resourceKey = `${resourceId}:console:term`;
    title = `CT ${vmid} (${target.name || resourceId})`;
    mode = "term";
    wsPath = `/ws/lxc/${encodeURIComponent(nodeName)}/${vmid}/term`;
    targetMeta = {
      targetType: "lxc",
      mode: "term",
      node: nodeName,
      vmid,
      name: target.name || `ct-${vmid}`,
      label: title,
    };
  } else if (target.type === "qemu") {
    const vmid = Number(target.vmid);
    resourceId = target.id || `qemu/${vmid}`;
    resourceKey = `${resourceId}:console:vnc`;
    qemuMode = "vnc";
    title = `VM ${vmid} (${target.name || resourceId})`;
    mode = "vnc";
    targetMeta = {
      targetType: "qemu",
      mode: "vnc",
      node: nodeName,
      vmid,
      name: target.name || `vm-${vmid}`,
      label: title,
    };
  } else {
    return false;
  }

  if (getPipForResource(resourceKey)) {
    focusPipWindow();
    return true;
  }

  if (!isNode && target.status !== "running") {
    try {
      const res = await apiPost(
        `/api/nodes/${encodeURIComponent(nodeName)}/guests/${target.type}/${target.vmid}/status/start`,
        {}
      );
      const upid = res?.data;
      if (typeof upid === "string" && upid.startsWith("UPID:")) {
        openTaskInDrawer(upid);
      }
      showToast(`Started ${target.type.toUpperCase()} ${target.vmid} for PiP console`, "ok");
    } catch (err) {
      showToast(`Failed to start ${target.vmid}: ${err.message}`, "err");
      return false;
    }
  }

  const root = ensurePipRoot();
  if (!root) return false;

  const stageHost = el("div", {
    style: {
      position: "fixed",
      left: "-9999px",
      top: "0",
      width: "520px",
      height: "340px",
      visibility: "hidden",
    },
  });
  document.body.appendChild(stageHost);

  let handle = null;
  try {
    if (mode === "vnc") {
      if (!consoleFactories.mountNoVncConsole) {
        showToast("noVNC console factory is not ready yet", "warn");
        return false;
      }
      handle = consoleFactories.mountNoVncConsole(stageHost, {
        node: nodeName,
        vmid: Number(target.vmid),
        title,
        targetMeta,
        containerMode: "pip",
      });
    } else {
      if (!consoleFactories.mountXtermConsole) {
        showToast("xterm.js console factory is not ready yet", "warn");
        return false;
      }
      handle = consoleFactories.mountXtermConsole(stageHost, {
        wsPath,
        title,
        targetMeta,
        containerMode: "pip",
      });
    }

    if (!handle || !handle.element) {
      return false;
    }
    return detachToPip(handle, {
      resourceKey,
      resourceId,
      tab,
      qemuMode,
      title,
    });
  } finally {
    if (stageHost.parentNode) {
      stageHost.parentNode.removeChild(stageHost);
    }
  }
}

// =============================================================================
// 4. Multi-Console Split Grid (1x1 / 1x2 / 2x2) & Broadcast Input Mode
// =============================================================================

export function openMultiConsoleWorkspace({ layout = undefined } = {}) {
  if (layout && Object.prototype.hasOwnProperty.call(GRID_LAYOUTS, layout)) {
    requestedGridLayout = layout;
  }
  selectResource("multiconsole", "grid");
}

function buildTargetSelectOptions(selectEl, currentKey, targets) {
  clear(selectEl);
  selectEl.appendChild(el("option", { value: "", text: "— Select Console Target —" }));

  const nodeOpts = targets.filter((t) => t.targetType === "node");
  const lxcOpts = targets.filter((t) => t.targetType === "lxc");
  const qemuOpts = targets.filter((t) => t.targetType === "qemu");

  const appendGroup = (label, list) => {
    if (list.length === 0) return;
    const grp = el("optgroup", { label });
    for (const t of list) {
      const statusTag =
        t.targetType !== "node" && t.status !== "running" ? ` [${t.status}]` : "";
      const opt = el("option", {
        value: t.key,
        text: `${t.label}${statusTag}`,
      });
      if (t.key === currentKey) opt.selected = true;
      grp.appendChild(opt);
    }
    selectEl.appendChild(grp);
  };

  appendGroup("Cluster Nodes (Host Shell)", nodeOpts);
  appendGroup("LXC Containers (xterm.js)", lxcOpts);
  appendGroup("QEMU VMs (noVNC & Serial)", qemuOpts);
  selectEl.value = currentKey || "";
}

/**
 * Mounts the top-level Multi-Console Power Workspace into #workspace body.
 */
export function mountMultiConsoleWorkspace(container) {
  clear(container);

  let destroyed = false;
  let currentLayoutId = Object.prototype.hasOwnProperty.call(GRID_LAYOUTS, requestedGridLayout)
    ? requestedGridLayout
    : "2x2";
  let broadcastEnabled = false;
  let focusedSlotId = 0;

  const initialDefaults = pickDefaultGridTargets(
    { nodes: getNodes(), guests: getGuests() },
    4
  );

  // 4 persistent slot records (hidden slots above layout.slots are always disconnected)
  const slots = [0, 1, 2, 3].map((idx) => ({
    id: idx,
    targetKey: initialDefaults[idx] || "",
    checked: true,
    handle: null,
    paneEl: null,
    checkEl: null,
    bcastBadgeEl: null,
    selectEl: null,
    bodyEl: null,
    destroySession() {
      if (this.handle) {
        try {
          this.handle.destroy();
        } catch {
          // ignore
        }
        this.handle = null;
      }
      if (this.bodyEl) {
        clear(this.bodyEl);
      }
    },
  }));

  function getVisibleSlots() {
    const count = GRID_LAYOUTS[currentLayoutId]?.slots || 4;
    return slots.slice(0, count);
  }

  function getBroadcastSnapshotPanes() {
    return getVisibleSlots().map((s) => ({
      id: s.id,
      slot: s,
      checked: Boolean(s.checked),
      connected: Boolean(s.handle),
    }));
  }

  function broadcastDataFromPane(sourceSlotId, rawData) {
    if (!broadcastEnabled || !rawData) return;
    const targets = resolveBroadcastTargets(getBroadcastSnapshotPanes(), {
      broadcastEnabled,
      sourcePaneId: sourceSlotId,
    });
    for (const item of targets) {
      const h = item.slot.handle;
      if (!h) continue;
      if (h.kind === "xterm") {
        h.sendTerminalInput?.(rawData);
      } else if (h.kind === "novnc") {
        h.sendBroadcastInput?.(rawData);
      }
    }
  }

  function broadcastCommandLine(rawCmd, appendEnter = true) {
    const text = String(rawCmd || "");
    if (!text) return 0;
    const targets = resolveBroadcastTargets(getBroadcastSnapshotPanes(), {
      broadcastEnabled: true,
      sourcePaneId: null,
    });
    for (const item of targets) {
      item.slot.handle?.sendText?.(text, { appendEnter });
    }
    return targets.length;
  }

  // Toolbar UI
  const layoutBtns = new Map();
  const layoutGroup = el("div", {
    className: "mc-layout-group",
    role: "group",
    "aria-label": "Split grid layout",
  });
  for (const def of Object.values(GRID_LAYOUTS)) {
    const btn = el("button", {
      type: "button",
      className: `btn btn-sm ${def.id === currentLayoutId ? "btn-primary" : "btn-secondary"}`,
      dataset: { mcLayout: def.id },
      text: def.label,
      onClick: () => setLayout(def.id),
    });
    layoutBtns.set(def.id, btn);
    layoutGroup.appendChild(btn);
  }

  const broadcastToggleBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary mc-broadcast-btn",
    dataset: { mcBroadcastToggle: "1" },
    "aria-pressed": "false",
    text: "⚡ Broadcast Keystrokes",
    title: "Multiplex keyboard input simultaneously to all checked console panes",
    onClick: () => {
      broadcastEnabled = !broadcastEnabled;
      syncBroadcastUi();
      refreshSnippetsDrawerTarget();
    },
  });

  const snippetsBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { mcOpenSnippets: "1" },
    text: ">_ Snippets",
    onClick: () => openSnippetsDrawer(),
  });

  const toolbarEl = el(
    "div",
    { className: "mc-toolbar" },
    el(
      "div",
      { className: "actions-row" },
      el("span", { className: "muted", text: "Layout:" }),
      layoutGroup
    ),
    el("div", { className: "actions-row" }, broadcastToggleBtn, snippetsBtn)
  );

  // Prominent Amber Broadcast Warning Banner + Inline Broadcast Command Bar
  const broadcastCountEl = el("span", { className: "mc-broadcast-count" });
  const broadcastInput = el("input", {
    type: "text",
    className: "mc-broadcast-input mono",
    dataset: { mcBroadcastInput: "1" },
    placeholder: "Type a command to broadcast to all checked panes + Enter...",
    "aria-label": "Broadcast command to checked panes",
    onKeydown: (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        sendBroadcastBar();
      }
    },
  });

  function sendBroadcastBar() {
    const cmd = broadcastInput.value;
    if (!cmd.trim()) return;
    const n = broadcastCommandLine(cmd, true);
    if (n === 0) {
      showToast("No checked connected panes to receive broadcast.", "warn");
      return;
    }
    broadcastInput.value = "";
    showToast(`Broadcasted command to ${n} pane(s)`, "ok");
  }

  const broadcastBannerEl = el(
    "div",
    { className: "mc-broadcast-banner", role: "alert", hidden: true },
    el(
      "div",
      { className: "mc-broadcast-banner-info" },
      badge("⚠ BROADCAST MODE ACTIVE", "warn"),
      broadcastCountEl,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Check All",
        onClick: () => {
          for (const s of getVisibleSlots()) {
            s.checked = true;
            if (s.checkEl) s.checkEl.checked = true;
          }
          syncBroadcastUi();
          refreshSnippetsDrawerTarget();
        },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Uncheck All",
        onClick: () => {
          for (const s of getVisibleSlots()) {
            s.checked = false;
            if (s.checkEl) s.checkEl.checked = false;
          }
          syncBroadcastUi();
          refreshSnippetsDrawerTarget();
        },
      })
    ),
    el(
      "div",
      { className: "mc-broadcast-bar" },
      broadcastInput,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-warn",
        dataset: { mcBroadcastSend: "1" },
        text: "Send to Checked",
        onClick: () => sendBroadcastBar(),
      })
    )
  );

  const gridEl = el("div", { className: `mc-grid layout-${currentLayoutId}` });

  function syncBroadcastUi() {
    broadcastToggleBtn.setAttribute("aria-pressed", String(broadcastEnabled));
    broadcastToggleBtn.classList.toggle("active", broadcastEnabled);
    broadcastToggleBtn.classList.toggle("btn-warn", broadcastEnabled);
    broadcastToggleBtn.classList.toggle("btn-secondary", !broadcastEnabled);
    broadcastBannerEl.hidden = !broadcastEnabled;

    const vis = getVisibleSlots();
    let participating = 0;
    for (const slot of vis) {
      const isParticipating = broadcastEnabled && slot.checked && Boolean(slot.handle);
      if (isParticipating) participating += 1;
      slot.paneEl?.classList.toggle("is-broadcast-target", isParticipating);
      if (slot.bcastBadgeEl) {
        slot.bcastBadgeEl.hidden = !isParticipating;
      }
      slot.paneEl?.classList.toggle("is-focused", slot.id === focusedSlotId);
    }
    broadcastCountEl.textContent = `Multiplexing keyboard input to ${participating} of ${vis.length} pane(s)`;
  }

  function mountSlotSession(slot, { connectStoppedAnyway = false } = {}) {
    slot.destroySession();
    if (destroyed || !slot.bodyEl) return;

    const desc = buildConsoleTargetDescriptor(slot.targetKey, {
      nodes: getNodes(),
      guests: getGuests(),
    });
    if (!desc) {
      slot.bodyEl.appendChild(
        el(
          "div",
          { className: "mc-pane-empty muted" },
          el("div", { text: `Pane #${slot.id + 1} is idle.` }),
          el("div", { text: "Choose a Node Shell, LXC terminal, or QEMU VM from the selector above." })
        )
      );
      syncBroadcastUi();
      refreshSnippetsDrawerTarget();
      return;
    }

    if (
      (desc.targetType === "qemu" || desc.targetType === "lxc") &&
      desc.status !== "running" &&
      !connectStoppedAnyway
    ) {
      const startBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: `Start ${desc.targetType.toUpperCase()} ${desc.vmid} & Connect`,
        onClick: async () => {
          startBtn.disabled = true;
          startBtn.textContent = "Starting...";
          try {
            const res = await apiPost(
              `/api/nodes/${encodeURIComponent(desc.node)}/guests/${desc.targetType}/${desc.vmid}/status/start`,
              {}
            );
            const upid = res?.data;
            if (typeof upid === "string" && upid.startsWith("UPID:")) {
              openTaskInDrawer(upid);
            }
            if (!destroyed) {
              mountSlotSession(slot, { connectStoppedAnyway: true });
            }
          } catch (err) {
            showToast(`Failed to start ${desc.vmid}: ${err.message}`, "err");
            startBtn.disabled = false;
            startBtn.textContent = `Start ${desc.targetType.toUpperCase()} ${desc.vmid} & Connect`;
          }
        },
      });
      slot.bodyEl.appendChild(
        el(
          "div",
          { className: "mc-pane-empty" },
          el("strong", { text: `${desc.label} is stopped` }),
          el(
            "div",
            { className: "actions-row" },
            startBtn,
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: "Connect Anyway",
              onClick: () => mountSlotSession(slot, { connectStoppedAnyway: true }),
            })
          )
        )
      );
      syncBroadcastUi();
      refreshSnippetsDrawerTarget();
      return;
    }

    const onFocusSlot = () => {
      if (focusedSlotId !== slot.id) {
        focusedSlotId = slot.id;
        syncBroadcastUi();
        refreshSnippetsDrawerTarget();
      }
    };

    const detachSlotToPip = () => {
      if (!slot.handle) return;
      const liveHandle = slot.handle;
      slot.handle = null;
      clear(slot.bodyEl);
      slot.targetKey = "";
      if (slot.selectEl) slot.selectEl.value = "";
      detachToPip(liveHandle, {
        resourceKey: `${desc.resourceId}:${desc.tab}:${desc.mode}`,
        resourceId: desc.resourceId,
        tab: desc.tab,
        qemuMode: desc.targetType === "qemu" ? desc.mode : null,
        title: desc.label,
      });
      mountSlotSession(slot);
    };

    if (desc.mode === "vnc") {
      if (!consoleFactories.mountNoVncConsole) return;
      slot.handle = consoleFactories.mountNoVncConsole(slot.bodyEl, {
        node: desc.node,
        vmid: desc.vmid,
        title: desc.label,
        targetMeta: desc,
        containerMode: "grid",
        onDetachPip: detachSlotToPip,
        onFocusConsole: onFocusSlot,
        onUserKeyEvent: (ev) => {
          onFocusSlot();
          if (!broadcastEnabled) return;
          const termData = keyboardEventToTerminalInput(ev);
          if (termData) {
            broadcastDataFromPane(slot.id, termData);
          }
        },
      });
    } else {
      if (!consoleFactories.mountXtermConsole) return;
      slot.handle = consoleFactories.mountXtermConsole(slot.bodyEl, {
        wsPath: desc.wsPath,
        title: desc.label,
        extraParams: desc.extraParams || {},
        targetMeta: desc,
        containerMode: "grid",
        onDetachPip: detachSlotToPip,
        onFocusConsole: onFocusSlot,
        onUserInput: (data) => {
          onFocusSlot();
          broadcastDataFromPane(slot.id, data);
        },
      });
    }

    syncBroadcastUi();
    refreshSnippetsDrawerTarget();
  }

  function buildSlotDom(slot, allTargets) {
    const checkEl = el("input", {
      type: "checkbox",
      className: "mc-pane-check",
      checked: slot.checked,
      title: "Include pane in Broadcast Keystrokes mode",
      "aria-label": `Include pane #${slot.id + 1} in broadcast`,
      onChange: () => {
        slot.checked = checkEl.checked;
        syncBroadcastUi();
        refreshSnippetsDrawerTarget();
      },
    });
    const bcastBadgeEl = el("span", {
      className: "badge badge-warn mc-pane-bcast-badge",
      text: "⚡ BROADCAST",
      hidden: true,
    });
    const selectEl = el("select", {
      className: "mc-target-select",
      "aria-label": `Select console target for pane #${slot.id + 1}`,
      onChange: () => {
        slot.targetKey = selectEl.value;
        mountSlotSession(slot);
      },
    });
    buildTargetSelectOptions(selectEl, slot.targetKey, allTargets);

    const bodyEl = el("div", { className: "mc-pane-body" });
    const paneEl = el(
      "section",
      {
        className: "mc-pane",
        dataset: { paneIndex: String(slot.id) },
        onPointerdown: () => {
          if (focusedSlotId !== slot.id) {
            focusedSlotId = slot.id;
            syncBroadcastUi();
            refreshSnippetsDrawerTarget();
          }
        },
      },
      el(
        "div",
        { className: "mc-pane-header" },
        el(
          "div",
          { className: "mc-pane-header-left" },
          checkEl,
          badge(`#${slot.id + 1}`),
          bcastBadgeEl,
          selectEl
        ),
        el(
          "div",
          { className: "mc-pane-header-actions" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            title: "Open Command Snippets for this pane",
            text: ">_",
            onClick: () => {
              focusedSlotId = slot.id;
              syncBroadcastUi();
              openSnippetsDrawer();
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            title: "Detach this pane to Floating PiP",
            text: "⧉",
            onClick: () => {
              if (!slot.handle) {
                showToast("Connect this pane before detaching to PiP.", "info");
                return;
              }
              const desc = buildConsoleTargetDescriptor(slot.targetKey, {
                nodes: getNodes(),
                guests: getGuests(),
              });
              const liveHandle = slot.handle;
              slot.handle = null;
              clear(slot.bodyEl);
              slot.targetKey = "";
              selectEl.value = "";
              detachToPip(liveHandle, {
                resourceKey: desc ? `${desc.resourceId}:${desc.tab}:${desc.mode}` : "",
                resourceId: desc?.resourceId || "multiconsole",
                tab: desc?.tab || "grid",
                qemuMode: desc?.targetType === "qemu" ? desc.mode : null,
                title: desc?.label || `Pane #${slot.id + 1}`,
              });
              mountSlotSession(slot);
            },
          }),
          el("button", {
            type: "button",
            className: "icon-btn",
            dataset: { paneClose: String(slot.id) },
            "aria-label": `Close pane #${slot.id + 1} console`,
            title: "Disconnect & clear pane",
            text: "✕",
            onClick: () => {
              slot.targetKey = "";
              selectEl.value = "";
              mountSlotSession(slot);
            },
          })
        )
      ),
      bodyEl
    );

    slot.paneEl = paneEl;
    slot.checkEl = checkEl;
    slot.bcastBadgeEl = bcastBadgeEl;
    slot.selectEl = selectEl;
    slot.bodyEl = bodyEl;
    return paneEl;
  }

  function setLayout(nextLayoutId) {
    if (!Object.prototype.hasOwnProperty.call(GRID_LAYOUTS, nextLayoutId)) return;
    currentLayoutId = nextLayoutId;
    requestedGridLayout = nextLayoutId;
    const targetSlots = GRID_LAYOUTS[nextLayoutId].slots;

    for (const [id, btn] of layoutBtns.entries()) {
      btn.className = `btn btn-sm ${id === nextLayoutId ? "btn-primary" : "btn-secondary"}`;
    }
    gridEl.className = `mc-grid layout-${nextLayoutId}`;

    const allTargets = listAvailableConsoleTargets({ nodes: getNodes(), guests: getGuests() });

    for (let i = 0; i < slots.length; i++) {
      const slot = slots[i];
      if (i < targetSlots) {
        if (!slot.paneEl) {
          buildSlotDom(slot, allTargets);
        }
        slot.paneEl.hidden = false;
        if (slot.paneEl.parentNode !== gridEl) {
          gridEl.appendChild(slot.paneEl);
        }
        if (!slot.handle && slot.targetKey) {
          mountSlotSession(slot);
        } else if (!slot.handle && !slot.targetKey && slot.bodyEl && slot.bodyEl.childNodes.length === 0) {
          mountSlotSession(slot);
        }
      } else {
        // Explicitly tear down hidden panes (closes WS, ResizeObserver & timers)
        slot.destroySession();
        if (slot.paneEl) {
          slot.paneEl.hidden = true;
        }
      }
    }

    if (focusedSlotId >= targetSlots) {
      focusedSlotId = 0;
    }
    syncBroadcastUi();
    requestAnimationFrame(() => {
      for (const s of getVisibleSlots()) {
        s.handle?.fit?.();
      }
    });
    refreshSnippetsDrawerTarget();
  }

  const rootEl = el(
    "div",
    { className: "mc-workspace" },
    toolbarEl,
    broadcastBannerEl,
    gridEl
  );
  container.appendChild(rootEl);

  const controller = {
    getSnippetTargets() {
      const vis = getVisibleSlots();
      const focused =
        vis.find((s) => s.id === focusedSlotId && s.handle) ||
        vis.find((s) => Boolean(s.handle)) ||
        null;
      const bcastTargets = broadcastEnabled
        ? resolveBroadcastTargets(getBroadcastSnapshotPanes(), {
            broadcastEnabled: true,
            sourcePaneId: null,
          }).map((item) => wrapHandleAsSnippetTarget(item.slot.handle))
        : [];
      return {
        activeTarget: focused ? wrapHandleAsSnippetTarget(focused.handle) : null,
        broadcastEnabled,
        broadcastTargets: bcastTargets,
      };
    },
    update() {
      if (destroyed) return;
      // Refresh selector dropdowns surgically without resetting live panes
      const allTargets = listAvailableConsoleTargets({ nodes: getNodes(), guests: getGuests() });
      const sig = allTargets.map((t) => `${t.key}:${t.status}`).join("|");
      if (sig === lastTargetSig) return;
      lastTargetSig = sig;
      for (const s of getVisibleSlots()) {
        if (s.selectEl && document.activeElement !== s.selectEl) {
          buildTargetSelectOptions(s.selectEl, s.targetKey, allTargets);
        }
      }
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      for (const slot of slots) {
        slot.destroySession();
      }
      if (activeMultiConsole === controller) {
        activeMultiConsole = null;
      }
      refreshSnippetsDrawerTarget();
    },
  };

  let lastTargetSig = "";
  activeMultiConsole = controller;
  setLayout(currentLayoutId);

  return controller;
}

/**
 * Full teardown on logout / session reset (closes PiP WS & Multi-Console cleanly).
 */
export function destroyConsoleDock() {
  activeWorkspaceConsole = null;
  if (activeMultiConsole) {
    try {
      activeMultiConsole.destroy();
    } catch {
      // ignore
    }
    activeMultiConsole = null;
  }
  if (pendingDockEntry) {
    try {
      pendingDockEntry.handle?.destroy?.();
    } catch {
      // ignore
    }
    pendingDockEntry = null;
  }
  closePipConsole();
}

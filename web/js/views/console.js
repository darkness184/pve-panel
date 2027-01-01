/**
 * Phase 3: Atomic WebSocket Consoles (noVNC + pve-xtermjs), Clipboard Auto-Typer,
 * and Just-In-Time Ticket Elevation UX (4401 TICKET_REQUIRED).
 *
 * Vendor loading contract:
 * - xterm.js & FitAddon: UMD globals window.Terminal and window.FitAddon.FitAddon
 * - noVNC: Native ES modules from /vendor/novnc/core/*
 */

import RFB from "/vendor/novnc/core/rfb.js";
import KeyTable from "/vendor/novnc/core/input/keysym.js";
import keysymdef from "/vendor/novnc/core/input/keysymdef.js";
import { apiGet, apiPost, getActiveClusterId, getCsrfToken } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import { getEffectivePrefs, subscribePrefs } from "../lib/prefs.js";
import { getState, openTaskInDrawer, setAuth } from "../lib/store.js";
import {
  claimPendingDockSession,
  detachToPip,
  dockPipToWorkspace,
  focusPipWindow,
  getPipForResource,
  registerConsoleFactories,
  setActiveWorkspaceConsole,
  subscribePipState,
} from "../ui/console-dock.js";
import { openModal, showToast } from "../ui/modal.js";
import { openSchemaModal } from "../ui/schema-form.js";
import { openSnippetsDrawer } from "../ui/snippets-drawer.js";

const SHIFTED_SYMBOLS = {
  "!": "Digit1",
  "@": "Digit2",
  "#": "Digit3",
  $: "Digit4",
  "%": "Digit5",
  "^": "Digit6",
  "&": "Digit7",
  "*": "Digit8",
  "(": "Digit9",
  ")": "Digit0",
  _: "Minus",
  "+": "Equal",
  "{": "BracketLeft",
  "}": "BracketRight",
  "|": "Backslash",
  ":": "Semicolon",
  '"': "Quote",
  "<": "Comma",
  ">": "Period",
  "?": "Slash",
  "~": "Backquote",
};

const UNSHIFTED_SYMBOLS = {
  "-": "Minus",
  "=": "Equal",
  "[": "BracketLeft",
  "]": "BracketRight",
  "\\": "Backslash",
  ";": "Semicolon",
  "'": "Quote",
  ",": "Comma",
  ".": "Period",
  "/": "Slash",
  "`": "Backquote",
};

let elevationModalOpen = false;

/**
 * Maps a single character to RFB keysym + optional XT scancode key name + Shift flag.
 */
export function charToRfbKeySpec(ch) {
  if (ch === "\n" || ch === "\r") {
    return { keysym: KeyTable.XK_Return, code: "Enter", shift: false };
  }
  if (ch === "\t") {
    return { keysym: KeyTable.XK_Tab, code: "Tab", shift: false };
  }
  if (ch === " ") {
    return { keysym: KeyTable.XK_space, code: "Space", shift: false };
  }
  const cp = ch.codePointAt(0);
  if (cp >= 0x61 && cp <= 0x7a) {
    return { keysym: cp, code: `Key${ch.toUpperCase()}`, shift: false };
  }
  if (cp >= 0x41 && cp <= 0x5a) {
    return { keysym: cp, code: `Key${ch}`, shift: true };
  }
  if (cp >= 0x30 && cp <= 0x39) {
    return { keysym: cp, code: `Digit${ch}`, shift: false };
  }
  if (Object.prototype.hasOwnProperty.call(SHIFTED_SYMBOLS, ch)) {
    return { keysym: cp, code: SHIFTED_SYMBOLS[ch], shift: true };
  }
  if (Object.prototype.hasOwnProperty.call(UNSHIFTED_SYMBOLS, ch)) {
    return { keysym: cp, code: UNSHIFTED_SYMBOLS[ch], shift: false };
  }
  return { keysym: keysymdef.lookup(cp), code: null, shift: false };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Types arbitrary text into a noVNC RFB session as simulated keystrokes (works without
 * SPICE or qemu-guest-agent — including BIOS, GRUB, Linux tty1, and Windows login screens).
 */
export async function autoTypeText(rfb, rawText, { delayMs = 10, signal = null, onProgress = null } = {}) {
  const normalized = String(rawText || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const chars = Array.from(normalized);
  let sent = 0;

  for (let i = 0; i < chars.length; i++) {
    if (signal?.aborted) {
      break;
    }
    const spec = charToRfbKeySpec(chars[i]);
    if (!spec || !spec.keysym) {
      continue;
    }
    if (spec.shift) {
      rfb.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", true);
    }
    rfb.sendKey(spec.keysym, spec.code, true);
    rfb.sendKey(spec.keysym, spec.code, false);
    if (spec.shift) {
      rfb.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", false);
    }
    sent += 1;
    if (typeof onProgress === "function") {
      onProgress(sent, chars.length);
    }
    if (delayMs > 0 && i + 1 < chars.length) {
      await sleep(delayMs);
    }
  }
  return sent;
}

/**
 * Builds a same-origin console WebSocket URL carrying only the panel anti-CSRF token
 * (never upstream PVE tokens, cookies, or vnctickets).
 */
export function buildConsoleWsUrl(wsPath, extraParams = {}) {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const params = new URLSearchParams();
  const csrf = getCsrfToken();
  if (csrf) {
    params.set("csrf", csrf);
  }
  const cid = getActiveClusterId();
  if (cid && !params.has("cluster")) {
    params.set("cluster", cid);
  }
  for (const [k, v] of Object.entries(extraParams || {})) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      params.set(k, String(v).trim());
    }
  }
  const qs = params.toString();
  return `${proto}//${window.location.host}${wsPath}${qs ? `?${qs}` : ""}`;
}

/**
 * Shared Just-In-Time Proxmox VE Ticket Elevation modal (Mode B Appliance / 4401 TICKET_REQUIRED).
 * Scrubs credential fields immediately on submission and refreshes /api/auth/status.
 */
export function openTicketElevationModal({
  subtitle = "Caches a 2-hour server-side PVEAuthCookie for Node Shell & LXC/Serial Consoles.",
  onElevated = null,
  onCancel = null,
} = {}) {
  if (elevationModalOpen) {
    return;
  }
  elevationModalOpen = true;
  let elevatedSucceeded = false;

  const finishSuccess = async () => {
    elevatedSucceeded = true;
    elevationModalOpen = false;
    try {
      const status = await apiGet("/api/auth/status");
      setAuth(status);
    } catch {
      // ignore transient status refresh error
    }
    showToast("PVE session ticket elevated", "ok");
    if (typeof onElevated === "function") {
      onElevated();
    }
  };

  openSchemaModal({
    title: "Elevate Proxmox VE Ticket",
    subtitle,
    width: 460,
    submitLabel: "Elevate Ticket",
    schema: [
      {
        name: "username",
        label: "PVE Username",
        type: "text",
        required: true,
        placeholder: "root@pam",
      },
      {
        name: "password",
        label: "PVE Password",
        type: "password",
        autocomplete: "current-password",
        required: true,
      },
      {
        name: "totp",
        label: "2FA / TOTP Code (if enabled)",
        type: "text",
        autocomplete: "one-time-code",
        placeholder: "Optional 6-digit code",
        advanced: true,
      },
    ],
    initialValues: { username: getState().auth.username || "root@pam" },
    onClose: () => {
      if (!elevatedSucceeded) {
        elevationModalOpen = false;
        if (typeof onCancel === "function") {
          onCancel();
        }
      }
    },
    onSubmit: async (vals) => {
      const username = String(vals.username || "").trim();
      const password = String(vals.password || "");
      const totp = vals.totp ? String(vals.totp).trim() : undefined;
      vals.password = "";
      vals.totp = "";

      const res = await apiPost("/api/auth/elevate-ticket", {
        username,
        password,
        totp: totp || undefined,
      });

      if (res.tfa_required && res.challenge_id) {
        let tfaDone = false;
        openSchemaModal({
          title: "2FA Verification for Ticket Elevation",
          subtitle: "Enter your Proxmox VE 2FA / TOTP code to complete elevation.",
          width: 400,
          submitLabel: "Verify",
          schema: [
            {
              name: "code",
              label: "TOTP Code",
              type: "text",
              autocomplete: "one-time-code",
              required: true,
              placeholder: "123456",
            },
          ],
          onClose: () => {
            if (!tfaDone) {
              elevationModalOpen = false;
              if (typeof onCancel === "function") {
                onCancel();
              }
            }
          },
          onSubmit: async (tfaVals) => {
            const code = String(tfaVals.code || "").trim();
            tfaVals.code = "";
            await apiPost("/api/auth/tfa", {
              challenge_id: res.challenge_id,
              code,
            });
            tfaDone = true;
            await finishSuccess();
          },
        });
        return;
      }

      await finishSuccess();
    },
  });
}

function getXtermTheme() {
  return {
    background: "#0b0f14",
    foreground: "#e6edf3",
    cursor: "#e57000",
    cursorAccent: "#0b0f14",
    selectionBackground: "rgba(229, 112, 0, 0.32)",
    black: "#151c24",
    red: "#f85149",
    green: "#2ea043",
    yellow: "#d29922",
    blue: "#388bfd",
    magenta: "#bc8cff",
    cyan: "#39c5cf",
    white: "#e6edf3",
  };
}

function toggleFullscreen(targetEl) {
  if (!targetEl) return;
  if (document.fullscreenElement === targetEl) {
    document.exitFullscreen?.().catch(() => {});
  } else {
    targetEl.requestFullscreen?.().catch(() => {});
  }
}

/**
 * Mounts an xterm.js terminal connected to Bridge B (/ws/node/.../term, /ws/lxc/.../term, /ws/qemu/.../term).
 */
export function mountXtermConsole(
  container,
  {
    wsPath,
    title = "Terminal",
    extraParams = {},
    clusterId = null,
    targetMeta = null,
    containerMode = "workspace",
    onDetachPip = null,
    onDockBack = null,
    onUserInput = null,
    onFocusConsole = null,
  }
) {
  clear(container);

  const boundClusterId =
    String(clusterId || targetMeta?.clusterId || getActiveClusterId() || getState().fleet?.activeClusterId || "").trim();
  const pinnedMeta = targetMeta ? { ...targetMeta, clusterId: boundClusterId || targetMeta.clusterId } : null;

  const TerminalCtor = window.Terminal;
  const FitAddonCtor = window.FitAddon?.FitAddon;
  if (!TerminalCtor || !FitAddonCtor) {
    container.appendChild(
      el("div", {
        className: "notice error",
        text: "xterm.js vendor assets failed to load (window.Terminal / FitAddon missing).",
      })
    );
    return { kind: "xterm", destroy() {} };
  }

  let ws = null;
  let destroyed = false;
  let retriedAfterElevation = false;
  let fitRaf = null;
  let fitThrottleTimer = null;
  let lastFitAt = 0;
  let lastSentCols = 0;
  let lastSentRows = 0;
  let mode = containerMode || "workspace";
  let detachCb = onDetachPip;
  let dockCb = onDockBack;

  const statusBadgeEl = badge("Connecting...", "info");
  const sizeBadgeEl = badge("80×24");
  const fullscreenBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Fullscreen",
    onClick: () => toggleFullscreen(consoleCard),
  });
  const detachPipBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { consoleAction: "detach-pip" },
    title: "Detach live console into persistent floating Picture-in-Picture window",
    text: "⧉ Detach to PiP",
    onClick: () => {
      if (typeof detachCb === "function") detachCb(handle);
    },
  });
  const dockBackBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { consoleAction: "dock-back" },
    title: "Dock live console back into main workspace",
    text: "↙ Dock back to Workspace",
    onClick: () => {
      if (typeof dockCb === "function") dockCb(handle);
    },
  });
  const snippetsBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { consoleAction: "snippets" },
    title: "Open Command Snippets & 1-Click Playbook Drawer",
    text: ">_ Snippets",
    onClick: () => {
      onFocusConsole?.();
      openSnippetsDrawer();
    },
  });

  let activeConsolePrefs = getEffectivePrefs(getState()?.meta);

  const term = new TerminalCtor({
    cursorBlink: true,
    fontSize: activeConsolePrefs.consoleFontSize || 13,
    fontFamily:
      'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
    scrollback: activeConsolePrefs.consoleScrollback || 5000,
    convertEol: false,
    theme: getXtermTheme(),
  });
  const fitAddon = new FitAddonCtor();
  term.loadAddon(fitAddon);

  function setStatus(label, variant = "") {
    statusBadgeEl.textContent = label;
    statusBadgeEl.className = variant ? `badge badge-${variant}` : "badge";
  }

  function sendJson(obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
    }
  }

  function sendCurrentSize(force = false) {
    const sizeText = `${term.cols}×${term.rows}`;
    if (sizeBadgeEl.textContent !== sizeText) {
      sizeBadgeEl.textContent = sizeText;
    }
    if (!force && term.cols === lastSentCols && term.rows === lastSentRows) {
      return;
    }
    lastSentCols = term.cols;
    lastSentRows = term.rows;
    sendJson({ type: "resize", cols: term.cols, rows: term.rows });
  }

  function runFitNow() {
    fitRaf = null;
    if (destroyed) return;
    lastFitAt = performance.now();
    try {
      fitAddon.fit();
      const sizeText = `${term.cols}×${term.rows}`;
      if (sizeBadgeEl.textContent !== sizeText) {
        sizeBadgeEl.textContent = sizeText;
      }
    } catch {
      // ignore layout race while hidden
    }
  }

  function scheduleFit(immediate = false) {
    if (destroyed) return;
    if (immediate) {
      if (fitThrottleTimer) {
        clearTimeout(fitThrottleTimer);
        fitThrottleTimer = null;
      }
      if (fitRaf === null) {
        fitRaf = requestAnimationFrame(runFitNow);
      }
      return;
    }
    const elapsed = performance.now() - lastFitAt;
    const minInterval = 120;
    if (elapsed >= minInterval && fitRaf === null) {
      fitRaf = requestAnimationFrame(runFitNow);
    } else if (!fitThrottleTimer) {
      fitThrottleTimer = setTimeout(() => {
        fitThrottleTimer = null;
        if (!destroyed && fitRaf === null) {
          fitRaf = requestAnimationFrame(runFitNow);
        }
      }, Math.max(16, minInterval - elapsed));
    }
  }

  function openPasteFallbackModal() {
    let clearFn = null;
    openModal({
      title: "Paste to Terminal",
      subtitle: "Text is sent as UTF-8 input to the active terminal session.",
      width: 500,
      onClose: () => {
        if (clearFn) clearFn();
      },
      renderBody: (bodyEl, modal) => {
        const ta = el("textarea", {
          rows: 5,
          placeholder: "Paste or enter text to send to terminal...",
        });
        bodyEl.appendChild(ta);
        modal._getText = () => ta.value;
        clearFn = () => {
          ta.value = "";
        };
        modal._clear = clearFn;
      },
      actions: [
        { label: "Cancel", variant: "secondary" },
        {
          label: "Send Input",
          variant: "primary",
          onClick: (modal) => {
            const text = modal._getText ? modal._getText() : "";
            if (modal._clear) modal._clear();
            modal.close();
            if (text) {
              sendJson({ type: "input", data: text });
              term.focus();
            }
          },
        },
      ],
    });
  }

  async function handlePasteClick() {
    if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
      try {
        const clip = await navigator.clipboard.readText();
        if (clip) {
          sendJson({ type: "input", data: clip });
          term.focus();
          return;
        }
      } catch {
        // Fall back to explicit paste modal when clipboard permission is denied
      }
    }
    openPasteFallbackModal();
  }

  function connect(isReconnect = false) {
    if (destroyed) return;
    if (ws) {
      try {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        ws.close();
      } catch {
        // ignore
      }
      ws = null;
    }

    if (isReconnect) {
      term.write("\r\n\x1b[33m[Reconnecting...]\x1b[0m\r\n");
    }
    setStatus("Connecting...", "info");

    const wsParams = { ...(extraParams || {}) };
    if (boundClusterId && !wsParams.cluster) {
      wsParams.cluster = boundClusterId;
    }
    const url = buildConsoleWsUrl(wsPath, wsParams);
    const sock = new WebSocket(url);
    sock.binaryType = "arraybuffer";
    ws = sock;

    sock.onopen = () => {
      if (destroyed || ws !== sock) return;
      setStatus("Connected", "ok");
      lastSentCols = 0;
      lastSentRows = 0;
      try {
        fitAddon.fit();
      } catch {
        // ignore
      }
      sendCurrentSize(true);
      term.focus();
    };

    sock.onmessage = (ev) => {
      if (destroyed || ws !== sock) return;
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
      } else if (typeof ev.data === "string") {
        term.write(ev.data);
      }
    };

    sock.onerror = () => {
      if (destroyed || ws !== sock) return;
      setStatus("Error", "err");
    };

    sock.onclose = (ev) => {
      if (destroyed || ws !== sock) return;
      ws = null;

      if (ev.code === 4401 || ev.reason === "TICKET_REQUIRED") {
        setStatus("Ticket Required (4401)", "warn");
        term.write(
          "\r\n\x1b[33m[Proxmox termproxy requires an elevated PVE session ticket.]\x1b[0m\r\n"
        );
        if (!retriedAfterElevation) {
          retriedAfterElevation = true;
          openTicketElevationModal({
            subtitle:
              "Proxmox termproxy requires a PVEAuthCookie ticket. Sign in once to retry this console.",
            onElevated: () => {
              if (!destroyed) {
                connect(true);
              }
            },
            onCancel: () => {
              if (!destroyed) {
                setStatus("Elevation Cancelled", "warn");
              }
            },
          });
        }
        return;
      }

      const safeReason = String(ev.reason || "").replace(/[\x00-\x1f\x7f-\x9f]/g, "");
      const reasonText = safeReason ? ` (${safeReason})` : "";
      setStatus("Disconnected", "warn");
      term.write(`\r\n\x1b[33m[Connection closed${reasonText} — click Reconnect]\x1b[0m\r\n`);
    };
  }

  const toolbar = el(
    "div",
    { className: "console-toolbar" },
    el(
      "div",
      { className: "console-toolbar-group" },
      el("strong", { className: "console-title", text: title }),
      statusBadgeEl,
      sizeBadgeEl
    ),
    el(
      "div",
      { className: "console-toolbar-group" },
      snippetsBtn,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Paste",
        onClick: () => handlePasteClick(),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Clear",
        onClick: () => {
          term.clear();
          term.focus();
        },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Reconnect",
        onClick: () => {
          retriedAfterElevation = false;
          connect(true);
        },
      }),
      detachPipBtn,
      dockBackBtn,
      fullscreenBtn
    )
  );

  const hostEl = el("div", { className: "console-xterm-host" });
  const viewportEl = el("div", { className: "console-viewport" }, hostEl);
  const consoleCard = el(
    "div",
    {
      className: "console-card",
      onPointerdown: () => onFocusConsole?.(),
    },
    toolbar,
    viewportEl
  );

  function syncModeUi() {
    consoleCard.classList.toggle("console-card-compact", mode === "grid" || mode === "pip");
    detachPipBtn.hidden = mode !== "workspace" || typeof detachCb !== "function";
    dockBackBtn.hidden = mode !== "pip" || typeof dockCb !== "function";
    snippetsBtn.hidden = mode === "pip";
    fullscreenBtn.hidden = mode === "pip";
  }

  syncModeUi();
  container.appendChild(consoleCard);

  term.open(hostEl);
  scheduleFit(true);

  const dataDisp = term.onData((data) => {
    sendJson({ type: "input", data });
    if (typeof onUserInput === "function") {
      onUserInput(data);
    }
  });
  const resizeDisp = term.onResize(({ cols, rows }) => {
    const sizeText = `${cols}×${rows}`;
    if (sizeBadgeEl.textContent !== sizeText) {
      sizeBadgeEl.textContent = sizeText;
    }
    if (cols === lastSentCols && rows === lastSentRows) {
      return;
    }
    lastSentCols = cols;
    lastSentRows = rows;
    sendJson({ type: "resize", cols, rows });
  });

  const selDisp =
    typeof term.onSelectionChange === "function"
      ? term.onSelectionChange(() => {
          if (destroyed || !activeConsolePrefs.consoleCopyOnSelect) return;
          try {
            const selected =
              typeof term.getSelection === "function" ? term.getSelection() : "";
            if (selected && navigator?.clipboard?.writeText) {
              navigator.clipboard.writeText(selected).catch(() => {});
            }
          } catch {
            // ignore clipboard permission errors
          }
        })
      : null;

  const unsubPrefs = subscribePrefs((eff) => {
    if (destroyed || !eff) return;
    activeConsolePrefs = eff;
    let needsFit = false;
    try {
      if (term.options && term.options.fontSize !== eff.consoleFontSize) {
        term.options.fontSize = eff.consoleFontSize;
        needsFit = true;
      }
      if (term.options && term.options.scrollback !== eff.consoleScrollback) {
        term.options.scrollback = eff.consoleScrollback;
      }
    } catch {
      // ignore if xterm instance is mid-teardown
    }
    if (needsFit) {
      scheduleFit(true);
    }
  });

  const ro = new ResizeObserver(() => scheduleFit(false));
  ro.observe(viewportEl);

  const onFullscreenChange = () => {
    fullscreenBtn.textContent =
      document.fullscreenElement === consoleCard ? "Exit Fullscreen" : "Fullscreen";
    scheduleFit(true);
  };
  document.addEventListener("fullscreenchange", onFullscreenChange);

  const handle = {
    kind: "xterm",
    element: consoleCard,
    targetMeta: pinnedMeta,
    isConnected() {
      return !destroyed && Boolean(ws && ws.readyState === WebSocket.OPEN);
    },
    fit() {
      scheduleFit(true);
      try {
        term.refresh(0, Math.max(0, term.rows - 1));
      } catch {
        // ignore
      }
    },
    focus() {
      if (!destroyed) term.focus();
    },
    sendTerminalInput(data) {
      if (destroyed || !data) return;
      sendJson({ type: "input", data: String(data) });
    },
    sendText(text, { appendEnter = false } = {}) {
      if (destroyed) return;
      const raw = String(text ?? "");
      if (!raw && !appendEnter) return;
      const payload = appendEnter ? `${raw.replace(/[\r\n]+$/, "")}\r` : raw;
      sendJson({ type: "input", data: payload });
    },
    triggerPasteAction() {
      handlePasteClick();
    },
    sendCtrlAltDel() {
      return false;
    },
    setContainerMode(nextMode, callbacks = {}) {
      mode = nextMode || "workspace";
      if (Object.prototype.hasOwnProperty.call(callbacks, "onDetachPip")) {
        detachCb = callbacks.onDetachPip;
      }
      if (Object.prototype.hasOwnProperty.call(callbacks, "onDockBack")) {
        dockCb = callbacks.onDockBack;
      }
      syncModeUi();
      scheduleFit(true);
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      if (fitRaf !== null) {
        cancelAnimationFrame(fitRaf);
        fitRaf = null;
      }
      if (fitThrottleTimer) {
        clearTimeout(fitThrottleTimer);
        fitThrottleTimer = null;
      }
      document.removeEventListener("fullscreenchange", onFullscreenChange);
      ro.disconnect();
      unsubPrefs();
      selDisp?.dispose?.();
      dataDisp.dispose();
      resizeDisp.dispose();
      if (ws) {
        try {
          ws.onopen = null;
          ws.onmessage = null;
          ws.onclose = null;
          ws.onerror = null;
          ws.close();
        } catch {
          // ignore
        }
        ws = null;
      }
      term.dispose();
    },
  };

  connect(false);

  return handle;
}

/**
 * Mounts a noVNC graphical console connected to Bridge A (/ws/qemu/:node/:vmid/vnc)
 * with Clipboard Auto-Typer, Special Keys, Scale toggle, PiP detach, Snippets, and Fullscreen support.
 */
export function mountNoVncConsole(
  container,
  {
    node,
    vmid,
    title = "QEMU VNC",
    clusterId = null,
    targetMeta = null,
    containerMode = "workspace",
    onDetachPip = null,
    onDockBack = null,
    onUserKeyEvent = null,
    onFocusConsole = null,
  }
) {
  clear(container);

  const boundClusterId =
    String(clusterId || targetMeta?.clusterId || getActiveClusterId() || getState().fleet?.activeClusterId || "").trim();
  const pinnedMeta = targetMeta ? { ...targetMeta, clusterId: boundClusterId || targetMeta.clusterId } : null;

  let rfb = null;
  let rawWs = null;
  let lastCloseEvent = null;
  let destroyed = false;
  let scaleEnabled = true;
  let retriedAfterElevation = false;
  let activeAutoTypeAbort = null;
  let autoTypeQueue = Promise.resolve();
  let mode = containerMode || "workspace";
  let detachCb = onDetachPip;
  let dockCb = onDockBack;

  const statusBadgeEl = badge("Connecting...", "info");
  const desktopBadgeEl = badge("noVNC");
  const typingBadgeEl = el("span", { className: "badge badge-info", hidden: true });
  const stopTypingBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-danger",
    text: "Stop Typing",
    hidden: true,
    onClick: () => {
      if (activeAutoTypeAbort) {
        activeAutoTypeAbort.abort();
      }
    },
  });

  const scaleBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    text: "Scale: On",
    onClick: () => {
      scaleEnabled = !scaleEnabled;
      scaleBtn.textContent = scaleEnabled ? "Scale: On" : "Scale: 1:1";
      scaleBtn.className = `btn btn-sm ${scaleEnabled ? "btn-primary" : "btn-secondary"}`;
      if (rfb) {
        rfb.scaleViewport = scaleEnabled;
      }
    },
  });

  const fullscreenBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Fullscreen",
    onClick: () => toggleFullscreen(consoleCard),
  });
  const detachPipBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { consoleAction: "detach-pip" },
    title: "Detach live noVNC console into persistent floating Picture-in-Picture window",
    text: "⧉ Detach to PiP",
    onClick: () => {
      if (typeof detachCb === "function") detachCb(handle);
    },
  });
  const dockBackBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { consoleAction: "dock-back" },
    title: "Dock live noVNC console back into main workspace",
    text: "↙ Dock back to Workspace",
    onClick: () => {
      if (typeof dockCb === "function") dockCb(handle);
    },
  });
  const snippetsBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { consoleAction: "snippets" },
    title: "Open Command Snippets & 1-Click Playbook Drawer",
    text: ">_ Snippets",
    onClick: () => {
      onFocusConsole?.();
      openSnippetsDrawer();
    },
  });

  function setStatus(label, variant = "") {
    statusBadgeEl.textContent = label;
    statusBadgeEl.className = variant ? `badge badge-${variant}` : "badge";
  }

  function enqueueAutoType(text, { silent = false } = {}) {
    if (!text || destroyed) return Promise.resolve(0);
    autoTypeQueue = autoTypeQueue
      .catch(() => {})
      .then(() => runAutoType(text, { silent }));
    return autoTypeQueue;
  }

  async function runAutoType(text, { silent = false } = {}) {
    if (!rfb || destroyed) {
      if (!silent) showToast("Connect to VNC before auto-typing", "warn");
      return 0;
    }
    if (!text) return 0;
    if (activeAutoTypeAbort) {
      activeAutoTypeAbort.abort();
    }
    const ctrl = new AbortController();
    activeAutoTypeAbort = ctrl;
    typingBadgeEl.hidden = false;
    stopTypingBtn.hidden = false;
    typingBadgeEl.textContent = `Typing 0/${Array.from(text).length}...`;

    let typingRaf = null;
    let pendingTypingText = "";
    try {
      const count = await autoTypeText(rfb, text, {
        delayMs: 10,
        signal: ctrl.signal,
        onProgress: (done, total) => {
          pendingTypingText = `Typing ${done}/${total}...`;
          if (typingRaf === null) {
            typingRaf = requestAnimationFrame(() => {
              typingRaf = null;
              if (!destroyed && typingBadgeEl.textContent !== pendingTypingText) {
                typingBadgeEl.textContent = pendingTypingText;
              }
            });
          }
        },
      });
      if (typingRaf !== null) {
        cancelAnimationFrame(typingRaf);
        typingRaf = null;
      }
      if (!destroyed && !silent) {
        if (ctrl.signal.aborted) {
          showToast(`Auto-Type cancelled after ${count} keystrokes`, "warn");
        } else {
          showToast(`Auto-typed ${count} keystrokes into VM ${vmid}`, "ok");
        }
      }
      return count;
    } finally {
      if (activeAutoTypeAbort === ctrl) {
        activeAutoTypeAbort = null;
      }
      typingBadgeEl.hidden = true;
      stopTypingBtn.hidden = true;
      if (rfb && !destroyed && !silent) {
        rfb.focus();
      }
    }
  }

  function openAutoTypeModal(prefill = "") {
    let scrubFn = null;
    openModal({
      title: "Paste as Keystrokes (Auto-Type)",
      subtitle:
        "Sends text directly as RFB keyboard events — works at BIOS, GRUB, TTY, and Windows login screens without SPICE or Guest Agent.",
      width: 520,
      renderBody: (bodyEl, modal) => {
        const inputEl = el("textarea", {
          rows: 5,
          placeholder: "Paste or type text / command / password to send as keystrokes...",
          value: prefill,
        });
        const maskCheck = el("input", {
          type: "checkbox",
          onChange: () => {
            inputEl.style.webkitTextSecurity = maskCheck.checked ? "disc" : "";
          },
        });
        const enterCheck = el("input", { type: "checkbox" });

        bodyEl.append(
          el("div", { className: "field" }, el("label", { text: "Text to Auto-Type" }), inputEl),
          el(
            "div",
            { className: "actions-row", style: { marginTop: "10px" } },
            el("label", { className: "sf-checkbox-row" }, enterCheck, "Press Enter at end"),
            el("label", { className: "sf-checkbox-row" }, maskCheck, "Mask input")
          )
        );
        modal._read = () => ({
          text: inputEl.value,
          appendEnter: enterCheck.checked,
        });
        scrubFn = () => {
          inputEl.value = "";
        };
        modal._scrub = scrubFn;
      },
      onClose: () => {
        if (scrubFn) scrubFn();
      },
      actions: [
        {
          label: "Cancel",
          variant: "secondary",
          onClick: (modal) => {
            if (modal._scrub) modal._scrub();
            modal.close();
          },
        },
        {
          label: "Send Keystrokes",
          variant: "primary",
          onClick: (modal) => {
            const payload = modal._read ? modal._read() : { text: "", appendEnter: false };
            if (modal._scrub) modal._scrub();
            modal.close();
            const fullText = payload.appendEnter ? `${payload.text}\n` : payload.text;
            if (fullText) {
              runAutoType(fullText);
            }
          },
        },
      ],
    });
  }

  async function handlePasteAsKeystrokes() {
    if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
      try {
        const text = await navigator.clipboard.readText();
        if (text && text.length > 0) {
          await runAutoType(text);
          return;
        }
      } catch {
        // Clipboard permission denied or unavailable; open interactive Auto-Type modal
      }
    }
    openAutoTypeModal("");
  }

  function sendCombo(keys) {
    if (!rfb) return;
    for (const [ks, code] of keys) {
      rfb.sendKey(ks, code, true);
    }
    for (let i = keys.length - 1; i >= 0; i--) {
      const [ks, code] = keys[i];
      rfb.sendKey(ks, code, false);
    }
    rfb.focus();
  }

  const specialKeysMenu = el("div", { className: "dropdown-menu", role: "menu", hidden: true });
  const specialItems = [
    { label: "Ctrl + Alt + Del", run: () => rfb?.sendCtrlAltDel() },
    {
      label: "Ctrl + Alt + F1 (TTY1)",
      run: () =>
        sendCombo([
          [KeyTable.XK_Control_L, "ControlLeft"],
          [KeyTable.XK_Alt_L, "AltLeft"],
          [KeyTable.XK_F1, "F1"],
        ]),
    },
    {
      label: "Ctrl + Alt + F2 (TTY2)",
      run: () =>
        sendCombo([
          [KeyTable.XK_Control_L, "ControlLeft"],
          [KeyTable.XK_Alt_L, "AltLeft"],
          [KeyTable.XK_F2, "F2"],
        ]),
    },
    {
      label: "Ctrl + Alt + F7 (GUI)",
      run: () =>
        sendCombo([
          [KeyTable.XK_Control_L, "ControlLeft"],
          [KeyTable.XK_Alt_L, "AltLeft"],
          [KeyTable.XK_F7, "F7"],
        ]),
    },
    {
      label: "Escape",
      run: () => sendCombo([[KeyTable.XK_Escape, "Escape"]]),
    },
  ];
  for (const item of specialItems) {
    specialKeysMenu.appendChild(
      el("button", {
        type: "button",
        className: "dropdown-item",
        role: "menuitem",
        text: item.label,
        onClick: () => {
          specialKeysMenu.hidden = true;
          item.run();
        },
      })
    );
  }

  const specialKeysBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Keys ▾",
    onClick: (ev) => {
      ev.stopPropagation();
      specialKeysMenu.hidden = !specialKeysMenu.hidden;
    },
  });
  const specialKeysWrap = el(
    "div",
    { className: "console-menu-wrap" },
    specialKeysBtn,
    specialKeysMenu
  );

  const onDocClick = (ev) => {
    if (
      !specialKeysMenu.hidden &&
      (typeof ev.target?.closest !== "function" || !ev.target.closest(".console-menu-wrap"))
    ) {
      specialKeysMenu.hidden = true;
    }
  };
  document.addEventListener("click", onDocClick);

  const toolbar = el(
    "div",
    { className: "console-toolbar" },
    el(
      "div",
      { className: "console-toolbar-group" },
      el("strong", { className: "console-title", text: title }),
      statusBadgeEl,
      desktopBadgeEl,
      typingBadgeEl,
      stopTypingBtn
    ),
    el(
      "div",
      { className: "console-toolbar-group" },
      snippetsBtn,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Paste as Keystrokes (Auto-Type)",
        title: "Read clipboard and type characters via RFB key events (no Guest Agent required)",
        onClick: () => handlePasteAsKeystrokes(),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Type Text...",
        title: "Open Auto-Type text dialog",
        onClick: () => openAutoTypeModal(""),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Ctrl+Alt+Del",
        onClick: () => {
          if (rfb) {
            rfb.sendCtrlAltDel();
            showToast(`Sent Ctrl+Alt+Del to VM ${vmid}`, "info");
          }
        },
      }),
      specialKeysWrap,
      scaleBtn,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Reconnect",
        onClick: () => {
          retriedAfterElevation = false;
          connect();
        },
      }),
      detachPipBtn,
      dockBackBtn,
      fullscreenBtn
    )
  );

  const screenHostEl = el("div", { className: "console-novnc-host" });
  const viewportEl = el("div", { className: "console-viewport" }, screenHostEl);
  const consoleCard = el(
    "div",
    {
      className: "console-card",
      onPointerdown: () => onFocusConsole?.(),
    },
    toolbar,
    viewportEl
  );

  function syncModeUi() {
    consoleCard.classList.toggle("console-card-compact", mode === "grid" || mode === "pip");
    detachPipBtn.hidden = mode !== "workspace" || typeof detachCb !== "function";
    dockBackBtn.hidden = mode !== "pip" || typeof dockCb !== "function";
    snippetsBtn.hidden = mode === "pip";
    fullscreenBtn.hidden = mode === "pip";
  }

  syncModeUi();
  container.appendChild(consoleCard);

  // Intercept paste events on the console viewport when focused so Ctrl+V auto-types cleanly
  const onPaste = (ev) => {
    if (destroyed || !rfb) return;
    if (ev.target && ev.target.closest("input, textarea")) return;
    const pasted = ev.clipboardData?.getData("text");
    if (pasted) {
      ev.preventDefault();
      enqueueAutoType(pasted);
    }
  };
  viewportEl.addEventListener("paste", onPaste);

  const onKeydown = (ev) => {
    if (destroyed || typeof onUserKeyEvent !== "function") return;
    if (ev.target && ev.target.closest && ev.target.closest("input, textarea, select")) return;
    onUserKeyEvent(ev);
  };
  viewportEl.addEventListener("keydown", onKeydown);

  const onFullscreenChange = () => {
    fullscreenBtn.textContent =
      document.fullscreenElement === consoleCard ? "Exit Fullscreen" : "Fullscreen";
  };
  document.addEventListener("fullscreenchange", onFullscreenChange);

  const ro = new ResizeObserver(() => {
    if (!destroyed && rfb && scaleEnabled) {
      rfb.scaleViewport = false;
      rfb.scaleViewport = true;
    }
  });
  ro.observe(viewportEl);

  function disconnectCurrent() {
    if (activeAutoTypeAbort) {
      activeAutoTypeAbort.abort();
      activeAutoTypeAbort = null;
    }
    if (rfb) {
      try {
        rfb.disconnect();
      } catch {
        // ignore
      }
      rfb = null;
    }
    if (rawWs) {
      try {
        rawWs.close();
      } catch {
        // ignore
      }
      rawWs = null;
    }
    clear(screenHostEl);
  }

  function connect() {
    if (destroyed) return;
    disconnectCurrent();
    lastCloseEvent = null;
    setStatus("Connecting...", "info");

    const wsPath = `/ws/qemu/${encodeURIComponent(node)}/${vmid}/vnc`;
    const wsUrl = buildConsoleWsUrl(wsPath, boundClusterId ? { cluster: boundClusterId } : {});
    const sock = new WebSocket(wsUrl);
    rawWs = sock;

    sock.addEventListener("close", (ev) => {
      if (rawWs === sock) {
        lastCloseEvent = { code: ev.code, reason: ev.reason || "" };
      }
    });

    const instance = new RFB(screenHostEl, sock, { shared: true });
    instance.scaleViewport = scaleEnabled;
    instance.resizeSession = false;
    instance.background = "#0b0f14";
    rfb = instance;

    instance.addEventListener("connect", () => {
      if (destroyed || rfb !== instance) return;
      setStatus("Connected", "ok");
      instance.focus();
    });

    instance.addEventListener("desktopname", (ev) => {
      if (destroyed || rfb !== instance) return;
      if (ev.detail?.name) {
        desktopBadgeEl.textContent = ev.detail.name;
      }
    });

    instance.addEventListener("disconnect", (ev) => {
      if (destroyed || rfb !== instance) return;
      const closeCode = lastCloseEvent?.code || 0;
      const closeReason = lastCloseEvent?.reason || "";

      if (closeCode === 4401 || closeReason === "TICKET_REQUIRED") {
        setStatus("Ticket Required (4401)", "warn");
        if (!retriedAfterElevation) {
          retriedAfterElevation = true;
          openTicketElevationModal({
            subtitle: "Sign in with Proxmox VE credentials to elevate ticket and reconnect VNC.",
            onElevated: () => {
              if (!destroyed) {
                connect();
              }
            },
          });
        }
        return;
      }

      if (ev.detail?.clean) {
        setStatus("Disconnected", "warn");
      } else {
        setStatus(closeReason ? `Closed: ${closeReason}` : "Disconnected", "err");
      }
    });
  }

  function sendBroadcastInputToRfb(rawData) {
    if (!rfb || destroyed || !rawData) return;
    const str = String(rawData);
    if (str === "\r" || str === "\n") {
      sendCombo([[KeyTable.XK_Return, "Enter"]]);
      return;
    }
    if (str === "\x7f" || str === "\x08") {
      sendCombo([[KeyTable.XK_BackSpace, "Backspace"]]);
      return;
    }
    if (str === "\t") {
      sendCombo([[KeyTable.XK_Tab, "Tab"]]);
      return;
    }
    if (str === "\x1b") {
      sendCombo([[KeyTable.XK_Escape, "Escape"]]);
      return;
    }
    if (str === "\x03") {
      sendCombo([
        [KeyTable.XK_Control_L, "ControlLeft"],
        [0x63, "KeyC"],
      ]);
      return;
    }
    if (str === "\x1b[A") {
      sendCombo([[KeyTable.XK_Up, "ArrowUp"]]);
      return;
    }
    if (str === "\x1b[B") {
      sendCombo([[KeyTable.XK_Down, "ArrowDown"]]);
      return;
    }
    if (str === "\x1b[C") {
      sendCombo([[KeyTable.XK_Right, "ArrowRight"]]);
      return;
    }
    if (str === "\x1b[D") {
      sendCombo([[KeyTable.XK_Left, "ArrowLeft"]]);
      return;
    }
    if (str.length === 1) {
      const spec = charToRfbKeySpec(str);
      if (spec && spec.keysym) {
        if (spec.shift) rfb.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", true);
        rfb.sendKey(spec.keysym, spec.code, true);
        rfb.sendKey(spec.keysym, spec.code, false);
        if (spec.shift) rfb.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", false);
      }
      return;
    }
    enqueueAutoType(str, { silent: true });
  }

  const handle = {
    kind: "novnc",
    element: consoleCard,
    targetMeta: pinnedMeta,
    isConnected() {
      return !destroyed && Boolean(rawWs && rawWs.readyState === WebSocket.OPEN);
    },
    fit() {
      if (!destroyed && rfb && scaleEnabled) {
        rfb.scaleViewport = false;
        rfb.scaleViewport = true;
      }
    },
    focus() {
      if (!destroyed && rfb) rfb.focus();
    },
    sendBroadcastInput(data) {
      sendBroadcastInputToRfb(data);
    },
    sendText(text, { appendEnter = false } = {}) {
      if (destroyed) return;
      const raw = String(text ?? "");
      if (!raw && !appendEnter) return;
      const payload = appendEnter ? `${raw.replace(/[\r\n]+$/, "")}\n` : raw;
      enqueueAutoType(payload, { silent: true });
    },
    triggerPasteAction() {
      handlePasteAsKeystrokes();
    },
    sendCtrlAltDel() {
      if (!destroyed && rfb) {
        rfb.sendCtrlAltDel();
        return true;
      }
      return false;
    },
    setContainerMode(nextMode, callbacks = {}) {
      mode = nextMode || "workspace";
      if (Object.prototype.hasOwnProperty.call(callbacks, "onDetachPip")) {
        detachCb = callbacks.onDetachPip;
      }
      if (Object.prototype.hasOwnProperty.call(callbacks, "onDockBack")) {
        dockCb = callbacks.onDockBack;
      }
      syncModeUi();
      this.fit();
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      ro.disconnect();
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("fullscreenchange", onFullscreenChange);
      viewportEl.removeEventListener("paste", onPaste);
      viewportEl.removeEventListener("keydown", onKeydown);
      disconnectCurrent();
    },
  };

  connect();

  return handle;
}

function renderPipDetachedPlaceholder(hostEl, titleText, { onReconnectFresh = null } = {}) {
  clear(hostEl);
  hostEl.appendChild(
    el(
      "div",
      { className: "card console-pip-placeholder" },
      el("h3", {
        className: "card-title",
        text: `${titleText} is detached in Picture-in-Picture (PiP)`,
      }),
      el("p", {
        className: "muted",
        text: "The live WebSocket session remains connected outside the workspace while you navigate across tabs.",
      }),
      el(
        "div",
        { className: "actions-row" },
        el("button", {
          type: "button",
          className: "btn btn-primary",
          text: "Dock back to Workspace",
          onClick: () => dockPipToWorkspace(),
        }),
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Focus PiP Window",
          onClick: () => focusPipWindow(),
        }),
        typeof onReconnectFresh === "function"
          ? el("button", {
              type: "button",
              className: "btn btn-secondary",
              text: "Open New Session Here",
              onClick: () => onReconnectFresh(),
            })
          : null
      )
    )
  );
}

/**
 * Downloads a one-time SPICE `.vv` virt-viewer file from the dedicated panel endpoint.
 * Never buffers or stores SPICE tickets in localStorage or persistent DOM.
 */
export async function downloadSpiceVvFile({ node, guestType, vmid }) {
  const headers = new Headers();
  const csrf = getCsrfToken();
  if (csrf) headers.set("X-Panel-CSRF", csrf);
  const cid = getActiveClusterId();
  if (cid) headers.set("X-Cluster-Id", cid);

  const resp = await fetch(
    `/api/nodes/${encodeURIComponent(node)}/guests/${encodeURIComponent(guestType)}/${encodeURIComponent(vmid)}/spiceproxy`,
    {
      method: "POST",
      headers,
      credentials: "same-origin",
    }
  );
  if (!resp.ok) {
    const errPayload = await resp.json().catch(() => ({}));
    throw new Error(errPayload?.error?.message || `SPICE launch failed (HTTP ${resp.status})`);
  }
  const vvText = await resp.text();
  if (!vvText.includes("[virt-viewer]")) {
    throw new Error("Invalid SPICE .vv response payload");
  }
  const blob = new Blob([vvText], { type: "application/x-virt-viewer; charset=utf-8" });
  const blobUrl = URL.createObjectURL(blob);
  try {
    const link = el("a", {
      href: blobUrl,
      download: `pve-spice-${vmid}.vv`,
      style: { display: "none" },
    });
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } finally {
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }
  showToast(t("spice.downloaded", { vmid }), "ok");
  return vvText;
}

function buildSpiceDownloadButton(guest) {
  const btn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { consoleSpice: "1" },
    title: "Download one-time SPICE virt-viewer (.vv) connection file",
    text: t("spice.downloadVv"),
    onClick: async () => {
      btn.disabled = true;
      try {
        await downloadSpiceVvFile({
          node: guest.node,
          guestType: guest.type,
          vmid: guest.vmid,
        });
      } catch (err) {
        showToast(`SPICE download failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
      }
    },
  });
  return btn;
}

/**
 * Unified workspace console view for Nodes (xterm.js), LXC Containers (xterm.js),
 * and QEMU VMs (noVNC graphical display + Serial xterm.js mode switcher + SPICE .vv launcher).
 * Supports zero-drop Picture-in-Picture detach & dock-back via console-dock.js.
 */
export function mountResourceConsole(container, target) {
  clear(container);
  let childCleanup = null;
  let destroyed = false;
  let unsubPip = null;

  const setChild = (handle) => {
    if (childCleanup) {
      if (childCleanup === handle) return;
      childCleanup.destroy();
      childCleanup = null;
    }
    if (destroyed) {
      handle?.destroy?.();
      return;
    }
    childCleanup = handle;
    setActiveWorkspaceConsole(handle || null);
  };

  const activeClusterId =
    String(getActiveClusterId() || getState().fleet?.activeClusterId || "default").trim() || "default";

  if (target.kind === "node") {
    const nodeName = target.node;
    const resourceKey = `${activeClusterId}::node/${nodeName}:shell:term`;
    const title = `Node Shell — ${nodeName}`;
    const targetMeta = {
      clusterId: activeClusterId,
      targetType: "node",
      mode: "term",
      node: nodeName,
      vmid: null,
      name: nodeName,
      label: title,
    };

    const detachCurrent = (liveHandle) => {
      if (!liveHandle) return;
      // Transfer ownership to PiP so route teardown never closes this WebSocket
      childCleanup = null;
      setActiveWorkspaceConsole(null);
      detachToPip(liveHandle, {
        clusterId: activeClusterId,
        resourceKey,
        resourceId: `node/${nodeName}`,
        tab: "shell",
        title,
      });
      renderPipDetachedPlaceholder(container, title, {
        onReconnectFresh: () => mountNodeFresh(),
      });
    };

    const attachDocked = (dockedHandle) => {
      clear(container);
      container.appendChild(dockedHandle.element);
      dockedHandle.setContainerMode?.("workspace", {
        onDetachPip: detachCurrent,
        onDockBack: null,
      });
      setChild(dockedHandle);
      requestAnimationFrame(() => {
        dockedHandle.fit?.();
        dockedHandle.focus?.();
      });
    };

    const mountNodeFresh = () => {
      setChild(
        mountXtermConsole(container, {
          wsPath: `/ws/node/${encodeURIComponent(nodeName)}/term`,
          title,
          targetMeta,
          containerMode: "workspace",
          onDetachPip: detachCurrent,
        })
      );
    };

    const docked = claimPendingDockSession(resourceKey);
    if (docked?.handle) {
      attachDocked(docked.handle);
    } else if (getPipForResource(resourceKey)) {
      renderPipDetachedPlaceholder(container, title, {
        onReconnectFresh: () => mountNodeFresh(),
      });
    } else {
      mountNodeFresh();
    }

    unsubPip = subscribePipState(() => {
      if (destroyed) return;
      const incoming = claimPendingDockSession(resourceKey);
      if (incoming?.handle) {
        attachDocked(incoming.handle);
      } else if (!childCleanup && !getPipForResource(resourceKey)) {
        mountNodeFresh();
      }
    });

    return {
      destroy() {
        destroyed = true;
        if (unsubPip) unsubPip();
        setChild(null);
      },
    };
  }

  // Guest (QEMU or LXC)
  let guest = target.guest;
  let activeMounted = false;
  if (!guest) {
    container.appendChild(el("div", { className: "notice error", text: "Guest not found." }));
    return { update() {}, destroy() {} };
  }

  if (guest.template) {
    container.appendChild(
      el("div", {
        className: "notice",
        text: `Templates (${guest.type.toUpperCase()} ${guest.vmid}) do not have an active console. Clone this template to start a guest.`,
      })
    );
    return { update() {}, destroy() {} };
  }

  function mountActiveGuestConsole() {
    if (activeMounted) return;
    activeMounted = true;
    clear(container);

    if (guest.type === "lxc") {
      const lxcBar = el(
        "div",
        { className: "console-mode-switch" },
        el("span", { className: "badge badge-info", text: "LXC Terminal (xterm.js)" }),
        buildSpiceDownloadButton(guest)
      );
      const lxcHost = el("div", { className: "console-inner-host" });
      container.append(lxcBar, lxcHost);

      const resourceKey = `${activeClusterId}::${guest.id}:console:term`;
      const title = `LXC ${guest.vmid} (${guest.name || guest.id})`;
      const targetMeta = {
        clusterId: activeClusterId,
        targetType: "lxc",
        mode: "term",
        node: guest.node,
        vmid: guest.vmid,
        name: guest.name || guest.id,
        label: title,
      };

      const detachLxc = (liveHandle) => {
        if (!liveHandle) return;
        childCleanup = null;
        setActiveWorkspaceConsole(null);
        detachToPip(liveHandle, {
          clusterId: activeClusterId,
          resourceKey,
          resourceId: guest.id,
          tab: "console",
          title,
        });
        renderPipDetachedPlaceholder(lxcHost, title, {
          onReconnectFresh: () => mountLxcFresh(),
        });
      };

      const attachDockedLxc = (dockedHandle) => {
        clear(lxcHost);
        lxcHost.appendChild(dockedHandle.element);
        dockedHandle.setContainerMode?.("workspace", {
          onDetachPip: detachLxc,
          onDockBack: null,
        });
        setChild(dockedHandle);
        requestAnimationFrame(() => {
          dockedHandle.fit?.();
          dockedHandle.focus?.();
        });
      };

      const mountLxcFresh = () => {
        setChild(
          mountXtermConsole(lxcHost, {
            wsPath: `/ws/lxc/${encodeURIComponent(guest.node)}/${guest.vmid}/term`,
            title,
            targetMeta,
            containerMode: "workspace",
            onDetachPip: detachLxc,
          })
        );
      };

      const docked = claimPendingDockSession(resourceKey);
      if (docked?.handle) {
        attachDockedLxc(docked.handle);
      } else if (getPipForResource(resourceKey)) {
        renderPipDetachedPlaceholder(lxcHost, title, {
          onReconnectFresh: () => mountLxcFresh(),
        });
      } else {
        mountLxcFresh();
      }

      unsubPip = subscribePipState(() => {
        if (destroyed) return;
        const incoming = claimPendingDockSession(resourceKey);
        if (incoming?.handle) {
          attachDockedLxc(incoming.handle);
        } else if (!childCleanup && !getPipForResource(resourceKey)) {
          mountLxcFresh();
        }
      });
      return;
    }

    // QEMU VM: switcher between noVNC (default) and Serial Terminal (xterm.js)
    const vncKey = `${activeClusterId}::${guest.id}:console:vnc`;
    const serialKey = `${activeClusterId}::${guest.id}:console:serial`;
    const vncTitle = `VM ${guest.vmid} (${guest.name || guest.id})`;
    const serialTitle = `VM ${guest.vmid} Serial (${guest.name || guest.id})`;

    const pendingSerial = claimPendingDockSession(serialKey);
    const pendingVnc = pendingSerial ? null : claimPendingDockSession(vncKey);
    const initialMode =
      pendingSerial || getPipForResource(serialKey) ? "serial" : "vnc";

    let mode = initialMode;
    const modeBar = el("div", { className: "console-mode-switch" });
    const innerHost = el("div", { className: "console-inner-host" });
    container.append(modeBar, innerHost);

    const detachQemu = (liveHandle, qMode) => {
      if (!liveHandle) return;
      const rKey = qMode === "serial" ? serialKey : vncKey;
      const t = qMode === "serial" ? serialTitle : vncTitle;
      childCleanup = null;
      setActiveWorkspaceConsole(null);
      detachToPip(liveHandle, {
        clusterId: activeClusterId,
        resourceKey: rKey,
        resourceId: guest.id,
        tab: "console",
        qemuMode: qMode,
        title: t,
      });
      renderPipDetachedPlaceholder(innerHost, t, {
        onReconnectFresh: () => renderMode(qMode, { forceFresh: true }),
      });
    };

    const attachDockedQemu = (dockedHandle, qMode) => {
      clear(innerHost);
      innerHost.appendChild(dockedHandle.element);
      dockedHandle.setContainerMode?.("workspace", {
        onDetachPip: (h) => detachQemu(h, qMode),
        onDockBack: null,
      });
      setChild(dockedHandle);
      requestAnimationFrame(() => {
        dockedHandle.fit?.();
        dockedHandle.focus?.();
      });
    };

    function renderMode(nextMode, { preclaimed = null, forceFresh = false } = {}) {
      mode = nextMode;
      clear(modeBar);
      const launcherMenu = el(
        "select",
        {
          className: "console-launcher-select",
          dataset: { consoleLauncherSelect: "1" },
          "aria-label": t("spice.menuLabel"),
          onChange: async (ev) => {
            const val = ev.target.value;
            if (val === "spice") {
              ev.target.value = mode;
              try {
                await downloadSpiceVvFile({
                  node: guest.node,
                  guestType: guest.type,
                  vmid: guest.vmid,
                });
              } catch (err) {
                showToast(`SPICE download failed: ${err.message}`, "err");
              }
              return;
            }
            if (val !== mode) {
              renderMode(val);
            }
          },
        },
        el("option", { value: "vnc", text: t("spice.novnc"), selected: mode === "vnc" }),
        el("option", { value: "serial", text: t("spice.serial"), selected: mode === "serial" }),
        el("option", { value: "spice", text: t("spice.downloadVv") })
      );
      modeBar.append(
        el("button", {
          type: "button",
          className: `btn btn-sm ${mode === "vnc" ? "btn-primary" : "btn-secondary"}`,
          text: t("spice.novnc"),
          onClick: () => {
            if (mode !== "vnc") renderMode("vnc");
          },
        }),
        el("button", {
          type: "button",
          className: `btn btn-sm ${mode === "serial" ? "btn-primary" : "btn-secondary"}`,
          text: t("spice.serial"),
          onClick: () => {
            if (mode !== "serial") renderMode("serial");
          },
        }),
        buildSpiceDownloadButton(guest),
        launcherMenu
      );

      const rKey = mode === "serial" ? serialKey : vncKey;
      const titleText = mode === "serial" ? serialTitle : vncTitle;
      const docked = preclaimed || claimPendingDockSession(rKey);
      if (docked?.handle) {
        attachDockedQemu(docked.handle, mode);
        return;
      }
      if (!forceFresh && getPipForResource(rKey)) {
        setChild(null);
        renderPipDetachedPlaceholder(innerHost, titleText, {
          onReconnectFresh: () => renderMode(mode, { forceFresh: true }),
        });
        return;
      }

      if (mode === "vnc") {
        setChild(
          mountNoVncConsole(innerHost, {
            node: guest.node,
            vmid: guest.vmid,
            title: vncTitle,
            targetMeta: {
              targetType: "qemu",
              mode: "vnc",
              node: guest.node,
              vmid: guest.vmid,
              name: guest.name || guest.id,
              label: vncTitle,
            },
            containerMode: "workspace",
            onDetachPip: (h) => detachQemu(h, "vnc"),
          })
        );
      } else {
        setChild(
          mountXtermConsole(innerHost, {
            wsPath: `/ws/qemu/${encodeURIComponent(guest.node)}/${guest.vmid}/term`,
            title: serialTitle,
            extraParams: { serial: "serial0" },
            targetMeta: {
              targetType: "qemu",
              mode: "serial",
              node: guest.node,
              vmid: guest.vmid,
              name: guest.name || guest.id,
              label: serialTitle,
            },
            containerMode: "workspace",
            onDetachPip: (h) => detachQemu(h, "serial"),
          })
        );
      }
    }

    renderMode(initialMode, { preclaimed: pendingSerial || pendingVnc });

    unsubPip = subscribePipState(() => {
      if (destroyed) return;
      const incSerial = claimPendingDockSession(serialKey);
      if (incSerial?.handle) {
        renderMode("serial", { preclaimed: incSerial });
        return;
      }
      const incVnc = claimPendingDockSession(vncKey);
      if (incVnc?.handle) {
        renderMode("vnc", { preclaimed: incVnc });
        return;
      }
      const curKey = mode === "serial" ? serialKey : vncKey;
      if (!childCleanup && !getPipForResource(curKey)) {
        renderMode(mode, { forceFresh: true });
      }
    });
  }

  const hasPipOrPending =
    guest.type === "lxc"
      ? Boolean(getPipForResource(`${activeClusterId}::${guest.id}:console:term`))
      : Boolean(
          getPipForResource(`${activeClusterId}::${guest.id}:console:vnc`) ||
            getPipForResource(`${activeClusterId}::${guest.id}:console:serial`)
        );

  if (guest.status !== "running" && !hasPipOrPending) {
    const startBtn = el("button", {
      type: "button",
      className: "btn btn-primary",
      text: `Start ${guest.type.toUpperCase()} ${guest.vmid} & Open Console`,
      onClick: async () => {
        startBtn.disabled = true;
        startBtn.textContent = "Starting...";
        try {
          const res = await apiPost(
            `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/status/start`,
            {}
          );
          const upid = res?.data;
          showToast(`Started ${guest.type.toUpperCase()} ${guest.vmid}`, "ok");
          if (typeof upid === "string" && upid.startsWith("UPID:")) {
            openTaskInDrawer(upid);
          }
          if (!destroyed) {
            mountActiveGuestConsole();
          }
        } catch (err) {
          showToast(`Failed to start ${guest.vmid}: ${err.message}`, "err");
          startBtn.disabled = false;
          startBtn.textContent = `Start ${guest.type.toUpperCase()} ${guest.vmid} & Open Console`;
        }
      },
    });

    container.appendChild(
      el(
        "div",
        { className: "card console-stopped-state" },
        el("h3", {
          className: "card-title",
          text: `${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.id}) is currently stopped`,
        }),
        el("p", {
          className: "muted",
          text: "Start the guest on Proxmox VE to attach a live console session.",
        }),
        el(
          "div",
          { className: "actions-row" },
          startBtn,
          el("button", {
            type: "button",
            className: "btn btn-secondary",
            text: "Connect Anyway",
            onClick: () => mountActiveGuestConsole(),
          })
        )
      )
    );
  } else {
    mountActiveGuestConsole();
  }

  return {
    update(nextTarget) {
      if (destroyed || !nextTarget?.guest) return;
      guest = nextTarget.guest;
      if (!activeMounted && guest.status === "running") {
        mountActiveGuestConsole();
      }
    },
    destroy() {
      destroyed = true;
      if (unsubPip) unsubPip();
      setChild(null);
    },
  };
}

registerConsoleFactories({ mountXtermConsole, mountNoVncConsole });

/**
 * Stage 11 / S5 — Reusable Headless Microsoft Edge Browser QA Automation Suite.
 *
 * Zero npm / zero external dependencies (uses Node.js built-in WebSocket & fetch over CDP).
 *
 * Usage:
 *   node scripts/qa-browser.mjs              # Runs against target/release/pve-panel.exe --mock-pve
 *   node scripts/qa-browser.mjs --dev        # Runs with --dev-web-dir ./web
 *   node scripts/qa-browser.mjs --port 18007 # Custom loopback port (default: ephemeral free port)
 *   node scripts/qa-browser.mjs --port 18090 --brand-title "Proxmox Deck" --binary "<temp>\\pve-panel.exe" --cwd "<temp>"
 *
 * Guarantees:
 * - Drives login, every Datacenter/Node/QEMU/LXC/Storage/Tag/Pool screen & tab/sub-tab,
 *   key modals, 6-Step Create VM & 5-Step Create LXC wizards, noVNC + xterm.js consoles,
 *   bottom UPID Task Drawer, Ctrl+K Command Palette, and Logout teardown.
 * - Asserts: 0 console errors, 0 page/runtime exceptions, 0 unhandled rejections,
 *   window.__xss === null across injection probes, 0 unexpected 4xx/5xx HTTP responses,
 *   and 0 horizontal overflow across 1366x768, 1920x1080, and 390x844 viewports.
 * - Always cleans up headless Edge, temp profile dir, and pve-panel.exe via taskkill.
 */

import { execSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const SUPPORTED_LOCALES = new Set(["en", "vi"]);
const IS_CI = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
const CI_TIMEOUT_MULTIPLIER = IS_CI ? 2 : 1;

const LOCALE_EXPECT = {
  en: {
    searchPrompt: "Search or run command",
    remember7: "Keep me signed in for 7 days",
    remember14: "Keep me signed in for 14 days",
    settingsSave: "Save & Apply",
    settingsReset: "Reset Preferences",
    treeServer: "Server View",
    treeTag: "Tag View",
    treePool: "Pool View",
    serialBtn: "Serial",
    qgaRunCommand: "Run Command",
    qgaTrim: "Trim Filesystems",
    qgaFstrimToast: "Filesystem trim completed on VM 100",
    spiceToast: "Downloaded SPICE launcher pve-spice-100.vv",
    ociPullBtn: "Pull OCI / Docker Image",
    mappingsUsbTab: "USB Mappings",
    pbsVerified: "Verified",
    pbsUnverified: "Unverified",
    pbsStale: "Stale",
    pbsUnprotected: "Unprotected",
    advisoryTitle: "Security Update Required",
    sensorTempPrefix: "Thermal:",
    sensorPowerPrefix: "Power:",
    sensorDetailsPrefix: "Sensors (",
    pveumLoginToggle: "Need an API token? 1-Click pveum Setup",
    pveumFleetToggle: "1-Click pveum API Token Command",
    pveumPresets: { auditor: "Read-Only", operator: "Operator", admin: "Admin" },
    pveumAdminWarn: "Least-privilege warning",
    pveumErrUsername: "Invalid username",
    pveumErrRealm: "Invalid realm",
    pveumCopied: "Copied!",
    tooManyAttempts: "Too many failed login attempts",
    twoMinutes: "2 minutes",
    rootPamHint: "Tip: Proxmox root normally uses the Linux PAM realm",
    retryInPrefix: "Retry in ",
  },
  vi: {
    searchPrompt: "Tìm kiếm hoặc chạy lệnh",
    remember7: "Duy trì đăng nhập trong 7 ngày",
    remember14: "Duy trì đăng nhập trong 14 ngày",
    settingsSave: "Lưu & Áp dụng",
    settingsReset: "Đặt lại mặc định",
    treeServer: "Theo máy chủ",
    treeTag: "Theo thẻ",
    treePool: "Theo nhóm tài nguyên",
    serialBtn: "Thiết bị đầu cuối nối tiếp",
    qgaRunCommand: "Chạy lệnh",
    qgaTrim: "Cắt gọn đĩa",
    qgaFstrimToast: "Đã hoàn tất cắt gọn đĩa trên VM 100",
    spiceToast: "Đã tải tệp khởi chạy SPICE pve-spice-100.vv",
    ociPullBtn: "Kéo ảnh OCI / Docker",
    mappingsUsbTab: "Ánh xạ USB",
    pbsVerified: "Đã xác minh",
    pbsUnverified: "Chưa xác minh",
    pbsStale: "Quá hạn > 7 ngày",
    pbsUnprotected: "Chưa bảo vệ",
    advisoryTitle: "Yêu cầu cập nhật bảo mật",
    sensorTempPrefix: "Nhiệt độ:",
    sensorPowerPrefix: "Công suất:",
    sensorDetailsPrefix: "Cảm biến (",
    pveumLoginToggle: "Cần API token? Tạo lệnh pveum 1-chạm",
    pveumFleetToggle: "Tạo lệnh API Token pveum 1-chạm",
    pveumPresets: { auditor: "Chỉ đọc", operator: "Vận hành", admin: "Quản trị" },
    pveumAdminWarn: "Cảnh báo đặc quyền tối thiểu",
    pveumErrUsername: "Tên người dùng không hợp lệ",
    pveumErrRealm: "Realm không hợp lệ",
    pveumCopied: "Đã sao chép!",
    tooManyAttempts: "Quá nhiều lần đăng nhập thất bại",
    twoMinutes: "2 phút",
    rootPamHint: "Mẹo: Tài khoản root của Proxmox thường dùng miền Linux PAM",
    retryInPrefix: "Thử lại sau ",
  },
};

function parseCliArgs(argv) {
  const opts = {
    dev: false,
    port: null,
    binary: null,
    brandTitle: null,
    cwd: null,
    locale: "en",
    locales: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dev" || a === "--dev-web-dir") {
      opts.dev = true;
    } else if (a === "--port" && argv[i + 1]) {
      opts.port = Number(argv[++i]);
    } else if (a === "--binary" && argv[i + 1]) {
      opts.binary = argv[++i];
    } else if (a === "--brand-title" && argv[i + 1] !== undefined) {
      opts.brandTitle = argv[++i];
    } else if (a === "--cwd" && argv[i + 1]) {
      opts.cwd = argv[++i];
    } else if (a === "--locale" && argv[i + 1]) {
      opts.locale = String(argv[++i]).trim().toLowerCase();
    } else if (a === "--locales" && argv[i + 1]) {
      opts.locales = String(argv[++i])
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    }
  }
  const requested = opts.locales && opts.locales.length > 0 ? opts.locales : [opts.locale];
  for (const loc of requested) {
    if (!SUPPORTED_LOCALES.has(loc)) {
      throw new Error(`Unsupported locale '${loc}' (supported: en, vi)`);
    }
  }
  return opts;
}

const spawnedPanelPids = new Set();

function trackPanelProc(proc) {
  if (proc?.pid) {
    spawnedPanelPids.add(proc.pid);
    proc.once("exit", () => {
      spawnedPanelPids.delete(proc.pid);
    });
  }
  return proc;
}

function killSpawnedPanels() {
  for (const pid of Array.from(spawnedPanelPids)) {
    killPidTree(pid);
    spawnedPanelPids.delete(pid);
  }
}

function killPidTree(pid) {
  if (!pid) return;
  if (process.platform === "win32") {
    try {
      execSync(`taskkill /F /PID ${pid} /T 2>nul`, {
        shell: "cmd.exe",
        stdio: "ignore",
      });
    } catch {
      // ignore if already exited
    }
  } else {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // ignore
    }
  }
}

function findEdgeBinary() {
  const candidates = [
    process.env.EDGE_BIN,
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    path.join(
      process.env.LOCALAPPDATA || "",
      "Microsoft",
      "Edge",
      "Application",
      "msedge.exe"
    ),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  throw new Error(
    "Microsoft Edge (msedge.exe) not found. Set EDGE_BIN to override."
  );
}

function findPanelBinary(override, preferDev = false) {
  if (override) {
    const resolved = path.resolve(REPO_ROOT, override);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Panel binary not found at ${resolved}`);
    }
    return resolved;
  }
  const rel = path.join(REPO_ROOT, "target", "release", "pve-panel.exe");
  const dbg = path.join(REPO_ROOT, "target", "debug", "pve-panel.exe");
  const hasRel = fs.existsSync(rel);
  const hasDbg = fs.existsSync(dbg);
  if (preferDev && hasDbg && hasRel) {
    return fs.statSync(dbg).mtimeMs >= fs.statSync(rel).mtimeMs ? dbg : rel;
  }
  if (preferDev && hasDbg) return dbg;
  if (hasRel) return rel;
  if (hasDbg) return dbg;
  throw new Error(
    "No pve-panel.exe binary found under target/release or target/debug. Build first with cargo build."
  );
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForHttpOk(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs * CI_TIMEOUT_MULTIPLIER;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
      lastErr = new Error(`HTTP ${res.status} from ${url}`);
    } catch (e) {
      lastErr = e;
    }
    await sleep(150);
  }
  throw new Error(
    `Timed out waiting for ${url}: ${lastErr?.message || "unreachable"}`
  );
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      ws.addEventListener("open", () => resolve());
      ws.addEventListener("error", (ev) =>
        reject(new Error(`CDP WS error: ${ev.message || "connection failed"}`))
      );
      ws.addEventListener("message", (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id !== undefined) {
          const entry = this.pending.get(msg.id);
          if (entry) {
            this.pending.delete(msg.id);
            if (msg.error) {
              entry.reject(
                new Error(
                  `CDP ${entry.method} failed: ${msg.error.message || JSON.stringify(msg.error)}`
                )
              );
            } else {
              entry.resolve(msg.result);
            }
          }
        } else if (msg.method) {
          const list = this.listeners.get(msg.method);
          if (list) {
            for (const fn of list) fn(msg.params);
          }
        }
      });
      ws.addEventListener("close", () => {
        for (const [, entry] of this.pending) {
          entry.reject(new Error("CDP WebSocket closed"));
        }
        this.pending.clear();
      });
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) {
      this.listeners.set(method, []);
    }
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      const text =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        "JS evaluation exception";
      throw new Error(`Page eval error: ${text}`);
    }
    return res.result?.value;
  }

  async waitFor(fnExpr, label, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs * CI_TIMEOUT_MULTIPLIER;
    while (Date.now() < deadline) {
      const val = await this.evalJs(`(() => { return (${fnExpr}); })()`);
      if (val) return val;
      await sleep(100);
    }
    throw new Error(`Timed out waiting for: ${label}`);
  }

  async clickSelector(selector, label = selector) {
    await this.waitFor(
      `Boolean(document.querySelector(${JSON.stringify(selector)}))`,
      `selector ${label}`
    );
    const ok = await this.evalJs(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
      el.click();
      return true;
    })()`);
    if (!ok) throw new Error(`Failed to click ${label}`);
    await sleep(120);
  }

  async clickButtonByText(text, scopeSelector = "body", exact = true) {
    const ok = await this.evalJs(`(() => {
      const scope = document.querySelector(${JSON.stringify(scopeSelector)}) || document;
      const btns = Array.from(scope.querySelectorAll("button")).filter(
        (b) => !b.hidden && !b.disabled && b.offsetParent !== null
      );
      const target = ${JSON.stringify(text)};
      const match = btns.find((b) => {
        const t = (b.textContent || "").trim();
        return ${exact ? "t === target" : "t.includes(target)"};
      });
      if (!match) return false;
      match.scrollIntoView({ block: "nearest", inline: "nearest" });
      match.click();
      return true;
    })()`);
    if (!ok) {
      throw new Error(
        `Button ${exact ? "=" : "~"} '${text}' not found in ${scopeSelector}`
      );
    }
    await sleep(140);
  }

  async tryClickButtonByText(text, scopeSelector = "body", exact = false) {
    const ok = await this.evalJs(`(() => {
      const scope = document.querySelector(${JSON.stringify(scopeSelector)}) || document;
      const btns = Array.from(scope.querySelectorAll("button")).filter(
        (b) => !b.hidden && !b.disabled && b.offsetParent !== null
      );
      const target = ${JSON.stringify(text)};
      const match = btns.find((b) => {
        const t = (b.textContent || "").trim();
        return ${exact ? "t === target" : "t.includes(target)"};
      });
      if (!match) return false;
      match.scrollIntoView({ block: "nearest", inline: "nearest" });
      match.click();
      return true;
    })()`);
    if (ok) await sleep(150);
    return ok;
  }

  async closeAllModals() {
    for (let i = 0; i < 6; i++) {
      const hadModal = await this.evalJs(`(() => {
        const backs = document.querySelectorAll("#modal-root .modal-backdrop");
        if (backs.length === 0) return false;
        const top = backs[backs.length - 1];
        const closeBtn = top.querySelector('button[aria-label="Close dialog"]');
        if (closeBtn) {
          closeBtn.click();
        } else {
          document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
        }
        return true;
      })()`);
      if (!hadModal) break;
      await sleep(100);
    }
  }

  async setViewport(width, height, mobile = false) {
    await this.send("Emulation.setDeviceMetricsOverride", {
      width,
      height,
      deviceScaleFactor: 1,
      mobile,
    });
    await sleep(160);
  }

  close() {
    try {
      this.ws?.close();
    } catch {
      // ignore
    }
  }
}

async function runSingleLocaleSuite(opts, targetLocale = "en") {
  const L = LOCALE_EXPECT[targetLocale];
  if (!L) {
    throw new Error(`Unsupported locale: ${targetLocale}`);
  }
  if (opts.cwd && opts.dev) {
    throw new Error("--cwd cannot be combined with --dev / --dev-web-dir");
  }
  const edgeBin = findEdgeBinary();
  const panelBin = findPanelBinary(opts.binary, opts.dev);
  const expectedBrandTitle =
    opts.brandTitle !== null ? opts.brandTitle : "PVE Panel";
  const spawnCwd = opts.cwd
    ? path.resolve(REPO_ROOT, opts.cwd)
    : opts.binary
      ? path.dirname(panelBin)
      : REPO_ROOT;
  if (!fs.existsSync(spawnCwd)) {
    throw new Error(`Working directory not found at ${spawnCwd}`);
  }

  const panelPort = opts.port || (await getFreePort());
  const cdpPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${panelPort}`;
  const edgeProfileDir = fs.mkdtempSync(
    path.join(os.tmpdir(), "pve-panel-qa11-edge-")
  );
  const panelDataDir = fs.mkdtempSync(
    path.join(os.tmpdir(), "pve-panel-qa11-data-")
  );

  let panelProc = null;
  let edgeProc = null;
  let cdp = null;

  const cleanup = () => {
    try {
      cdp?.close();
    } catch {
      // ignore
    }
    if (edgeProc?.pid) {
      killPidTree(edgeProc.pid);
      edgeProc = null;
    }
    if (panelProc?.pid) {
      killPidTree(panelProc.pid);
      spawnedPanelPids.delete(panelProc.pid);
      panelProc = null;
    }
    killSpawnedPanels();
    try {
      fs.rmSync(edgeProfileDir, { recursive: true, force: true });
    } catch {
      // ignore transient Windows profile lock
    }
    try {
      fs.rmSync(panelDataDir, { recursive: true, force: true });
    } catch {
      // ignore transient Windows file lock
    }
  };

  const onSigint = () => {
    cleanup();
    process.exit(130);
  };
  const onSigterm = () => {
    cleanup();
    process.exit(143);
  };
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);

  const consoleErrors = [];
  const pageErrors = [];
  const httpErrors = [];
  const networkFailures = [];
  const overflowFailures = [];
  const viewportChecks = { "1366x768": 0, "1920x1080": 0, "390x844": 0 };
  const w43GeometryChecks = { "1366x768": 0, "1920x1080": 0, "390x844": 0 };
  const visitedScreens = [];
  const executedActions = [];
  let leakAuditReport = null;
  let w36StressAuditReport = null;

  try {
    // 1. Start pve-panel --mock-pve
    const panelArgs = [
      "--mock-pve",
      "--listen",
      `127.0.0.1:${panelPort}`,
      "--data-dir",
      panelDataDir,
    ];
    if (opts.brandTitle !== null) {
      panelArgs.push("--brand-title", opts.brandTitle);
    }
    if (opts.dev && !opts.cwd) {
      panelArgs.push("--dev-web-dir", path.join(REPO_ROOT, "web"));
    }
    panelProc = trackPanelProc(
      spawn(panelBin, panelArgs, {
        cwd: spawnCwd,
        stdio: ["ignore", "pipe", "pipe"],
      })
    );
    await waitForHttpOk(`${baseUrl}/api/meta`, 15000);

    // 2. Launch headless Microsoft Edge with CDP
    edgeProc = spawn(
      edgeBin,
      [
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        `--remote-debugging-port=${cdpPort}`,
        `--user-data-dir=${edgeProfileDir}`,
        "--window-size=1366,768",
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "ignore"] }
    );

    const targetsResp = await waitForHttpOk(
      `http://127.0.0.1:${cdpPort}/json/list`,
      15000
    );
    let targets = await targetsResp.json();
    let pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    if (!pageTarget) {
      const created = await fetch(`http://127.0.0.1:${cdpPort}/json/new?about:blank`, {
        method: "PUT",
      });
      pageTarget = await created.json();
    }
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("Could not obtain CDP page target WebSocket URL");
    }

    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.connect();

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable");
    try {
      await cdp.send("Browser.setDownloadBehavior", {
        behavior: "allow",
        downloadPath: panelDataDir,
      });
    } catch {
      try {
        await cdp.send("Page.setDownloadBehavior", {
          behavior: "allow",
          downloadPath: panelDataDir,
        });
      } catch {
        // ignore if unsupported by Edge version
      }
    }
    try {
      await cdp.send("Browser.grantPermissions", {
        permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
        origin: baseUrl,
      });
    } catch {
      // ignore if unsupported by Edge version
    }
    await cdp.setViewport(1366, 768, false);

    // Inject locale seed, XSS canary, unhandledrejection monitor, native DOM/memory leak tracker,
    // and deterministic headless Notification mock
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `
        (() => {
          const targetLocale = ${JSON.stringify(targetLocale)};
          try {
            if (targetLocale === "en") {
              localStorage.removeItem("pve_panel_locale");
            } else {
              localStorage.setItem("pve_panel_locale", targetLocale);
            }
          } catch {
            // ignore storage errors on about:blank
          }
        })();
        window.__xss = null;
        window.__unhandledRejections = [];
        window.__capturedNotifications = [];
        window.__capturedClipboard = [];
        (() => {
          const mockClipboard = {
            writeText: (txt) => {
              window.__capturedClipboard.push(String(txt ?? ""));
              return Promise.resolve();
            },
            readText: () =>
              Promise.reject(new DOMException("Clipboard read disabled in headless QA", "NotAllowedError")),
          };
          try {
            Object.defineProperty(navigator, "clipboard", {
              value: mockClipboard,
              configurable: true,
            });
          } catch {
            // ignore if non-configurable
          }
        })();
        window.addEventListener("unhandledrejection", (ev) => {
          window.__unhandledRejections.push(String(ev.reason?.stack || ev.reason || "unhandledrejection"));
        });
        (() => {
          class MockNotification {
            static permission = "default";
            static requestPermission() {
              MockNotification.permission = "granted";
              return Promise.resolve("granted");
            }
            constructor(title, options = {}) {
              this.title = String(title || "");
              this.body = String(options?.body || "");
              this.tag = options?.tag || "";
              this.onclick = null;
              window.__capturedNotifications.push({
                title: this.title,
                body: this.body,
                tag: this.tag,
                icon: options?.icon || "",
              });
            }
            close() {}
          }
          try {
            Object.defineProperty(window, "Notification", {
              value: MockNotification,
              configurable: true,
              writable: true,
            });
          } catch {
            window.Notification = MockNotification;
          }
        })();

        // Stage W6: Native API interception for automated DOM, listener, observer, timer, WS & SSE leak audit
        (() => {
          let nextWsId = 1;
          const wsRecords = [];
          const OrigWebSocket = window.WebSocket;
          function TrackedWebSocket(url, protocols) {
            const sock =
              protocols !== undefined
                ? new OrigWebSocket(url, protocols)
                : new OrigWebSocket(url);
            const rec = {
              id: nextWsId++,
              url: String(url || ""),
              sock,
              openCount: 0,
              closeCount: 0,
              closedAt: null,
            };
            wsRecords.push(rec);
            sock.addEventListener("open", () => {
              rec.openCount += 1;
            });
            sock.addEventListener("close", () => {
              rec.closeCount += 1;
              rec.closedAt = Date.now();
            });
            return sock;
          }
          TrackedWebSocket.prototype = OrigWebSocket.prototype;
          TrackedWebSocket.CONNECTING = OrigWebSocket.CONNECTING;
          TrackedWebSocket.OPEN = OrigWebSocket.OPEN;
          TrackedWebSocket.CLOSING = OrigWebSocket.CLOSING;
          TrackedWebSocket.CLOSED = OrigWebSocket.CLOSED;
          window.WebSocket = TrackedWebSocket;

          const esRecords = [];
          const OrigEventSource = window.EventSource;
          function TrackedEventSource(url, config) {
            const es =
              config !== undefined
                ? new OrigEventSource(url, config)
                : new OrigEventSource(url);
            esRecords.push({ url: String(url || ""), es });
            return es;
          }
          TrackedEventSource.prototype = OrigEventSource.prototype;
          TrackedEventSource.CONNECTING = OrigEventSource.CONNECTING;
          TrackedEventSource.OPEN = OrigEventSource.OPEN;
          TrackedEventSource.CLOSED = OrigEventSource.CLOSED;
          window.EventSource = TrackedEventSource;

          let roCreatedCount = 0;
          const activeRoSet = new Set();
          const OrigResizeObserver = window.ResizeObserver;
          if (typeof OrigResizeObserver === "function") {
            class TrackedResizeObserver extends OrigResizeObserver {
              constructor(cb) {
                super(cb);
                roCreatedCount += 1;
                this._qaTargets = new Set();
              }
              observe(target, options) {
                if (target) {
                  this._qaTargets.add(target);
                  activeRoSet.add(this);
                }
                return options !== undefined ? super.observe(target, options) : super.observe(target);
              }
              unobserve(target) {
                if (target) this._qaTargets.delete(target);
                if (this._qaTargets.size === 0) activeRoSet.delete(this);
                return super.unobserve(target);
              }
              disconnect() {
                this._qaTargets.clear();
                activeRoSet.delete(this);
                return super.disconnect();
              }
            }
            window.ResizeObserver = TrackedResizeObserver;
          }

          const activeIntervals = new Map();
          const origSetInterval = window.setInterval.bind(window);
          const origClearInterval = window.clearInterval.bind(window);
          window.setInterval = (fn, delay, ...args) => {
            const id = origSetInterval(fn, delay, ...args);
            activeIntervals.set(id, Number(delay) || 0);
            return id;
          };
          window.clearInterval = (id) => {
            activeIntervals.delete(id);
            return origClearInterval(id);
          };

          const activeTimeouts = new Map();
          const origSetTimeout = window.setTimeout.bind(window);
          const origClearTimeout = window.clearTimeout.bind(window);
          window.setTimeout = (fn, delay, ...args) => {
            let id;
            const wrapped =
              typeof fn === "function"
                ? (...cbArgs) => {
                    activeTimeouts.delete(id);
                    return fn(...cbArgs);
                  }
                : fn;
            id = origSetTimeout(wrapped, delay, ...args);
            activeTimeouts.set(id, Number(delay) || 0);
            return id;
          };
          window.clearTimeout = (id) => {
            activeTimeouts.delete(id);
            return origClearTimeout(id);
          };

          function trackListeners(target) {
            const map = new Map(); // type -> Map<fn, Set<boolean>>
            const origAdd = target.addEventListener.bind(target);
            const origRemove = target.removeEventListener.bind(target);
            const toCapture = (opts) =>
              typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
            const addEntry = (type, fn, cap) => {
              if (!fn) return;
              let byFn = map.get(type);
              if (!byFn) {
                byFn = new Map();
                map.set(type, byFn);
              }
              let caps = byFn.get(fn);
              if (!caps) {
                caps = new Set();
                byFn.set(fn, caps);
              }
              caps.add(cap);
            };
            const delEntry = (type, fn, cap) => {
              const byFn = map.get(type);
              if (!byFn) return;
              const caps = byFn.get(fn);
              if (!caps) return;
              caps.delete(cap);
              if (caps.size === 0) byFn.delete(fn);
              if (byFn.size === 0) map.delete(type);
            };
            target.addEventListener = (type, fn, opts) => {
              const cap = toCapture(opts);
              if (opts && typeof opts === "object" && opts.once && typeof fn === "function") {
                const onceWrap = (...args) => {
                  delEntry(type, fn, cap);
                  return fn.apply(target, args);
                };
                addEntry(type, fn, cap);
                return origAdd(type, onceWrap, opts);
              }
              addEntry(type, fn, cap);
              return origAdd(type, fn, opts);
            };
            target.removeEventListener = (type, fn, opts) => {
              delEntry(type, fn, toCapture(opts));
              return origRemove(type, fn, opts);
            };
            return () => {
              let count = 0;
              for (const byFn of map.values()) {
                for (const caps of byFn.values()) count += caps.size;
              }
              return count;
            };
          }

          const getWinListenerCount = trackListeners(window);
          const getDocListenerCount = trackListeners(document);

          window.__qaLeakSnapshot = () => {
            const openWsList = wsRecords
              .filter((r) => r.sock.readyState === 0 || r.sock.readyState === 1)
              .map((r) => ({
                id: r.id,
                url: r.url,
                readyState: r.sock.readyState,
                openCount: r.openCount,
                closeCount: r.closeCount,
              }));
            let detachedRoTargets = 0;
            for (const ro of activeRoSet) {
              for (const t of ro._qaTargets) {
                if (t && t.isConnected === false) {
                  detachedRoTargets += 1;
                }
              }
            }
            const activeEsCount = esRecords.filter((r) => r.es.readyState !== 2).length;
            return {
              wsCreatedCount: wsRecords.length,
              activeWsCount: openWsList.length,
              openWsList,
              esCreatedCount: esRecords.length,
              activeEsCount,
              roCreatedCount,
              activeRoCount: activeRoSet.size,
              detachedRoTargets,
              activeIntervalCount: activeIntervals.size,
              activeTimeoutCount: activeTimeouts.size,
              winListenerCount: getWinListenerCount(),
              docListenerCount: getDocListenerCount(),
            };
          };
        })();
      `,
    });

    cdp.on("Runtime.consoleAPICalled", (params) => {
      if (params.type === "error") {
        const text = (params.args || [])
          .map((a) => a.value ?? a.description ?? "")
          .join(" ");
        consoleErrors.push(text);
      }
    });
    cdp.on("Runtime.exceptionThrown", (params) => {
      const desc =
        params.exceptionDetails?.exception?.description ||
        params.exceptionDetails?.text ||
        "Runtime.exceptionThrown";
      pageErrors.push(desc);
    });
    cdp.on("Log.entryAdded", (params) => {
      if (params.entry?.level === "error") {
        consoleErrors.push(`[Log] ${params.entry.text}`);
      }
    });
    cdp.on("Network.responseReceived", (params) => {
      const status = params.response?.status || 0;
      const url = params.response?.url || "";
      if (status >= 400 && url.startsWith(baseUrl)) {
        httpErrors.push(`${status} ${url}`);
      }
    });
    cdp.on("Network.loadingFailed", (params) => {
      if (params.canceled) return; // Ignore legitimate AbortController tab cancellations
      networkFailures.push(
        `${params.type || "req"}: ${params.errorText || "failed"}`
      );
    });

    const checkOverflow = async (label, viewportName) => {
      if (Object.prototype.hasOwnProperty.call(viewportChecks, viewportName)) {
        viewportChecks[viewportName] += 1;
      }
      const m = await cdp.evalJs(`(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth
      }))()`);
      if (m.scrollWidth > m.innerWidth) {
        overflowFailures.push(
          `${viewportName} [${label}]: scrollWidth=${m.scrollWidth} > innerWidth=${m.innerWidth}`
        );
      }
    };

    const assertNoXss = async (stage) => {
      const val = await cdp.evalJs("window.__xss");
      if (val !== null) {
        throw new Error(`XSS probe executed at ${stage}: window.__xss=${val}`);
      }
    };

    const selectTreeResource = async (resourceId) => {
      const sel = `.tree-row[data-resource-id="${resourceId}"]`;
      await cdp.clickSelector(sel, `tree ${resourceId}`);
      await sleep(160);
    };

    const clickWorkspaceTab = async (tabId, label = tabId) => {
      await cdp.waitFor(
        `Boolean(document.querySelector(".ws-tabs button.ws-tab"))`,
        `workspace primary tabs for ${label}`
      );
      const primaryOk = await cdp.evalJs(`(() => {
        const target = ${JSON.stringify(tabId)};
        const btns = Array.from(document.querySelectorAll(".ws-tabs button.ws-tab"));
        const primary = btns.find((b) => {
          if (b.dataset.tabId === target || b.dataset.groupId === target) return true;
          const children = (b.dataset.childTabs || "").split(",").filter(Boolean);
          return children.includes(target);
        });
        if (!primary) return false;
        if (!primary.classList.contains("active")) {
          primary.scrollIntoView({ block: "nearest", inline: "nearest" });
          primary.click();
        }
        return true;
      })()`);
      if (!primaryOk) {
        throw new Error(`Workspace tab '${tabId}' (${label}) not found in .ws-tabs`);
      }
      await sleep(75);
      await cdp.evalJs(`(() => {
        const target = ${JSON.stringify(tabId)};
        const sub = document.querySelector('.ws-subtabs:not([hidden]) button.ws-subtab[data-subtab-id="' + target + '"]');
        if (sub && !sub.classList.contains("active")) {
          sub.scrollIntoView({ block: "nearest", inline: "nearest" });
          sub.click();
        }
      })()`);
      await sleep(140);
    };

    const verifyTabBarsGeometry = async (
      viewportName,
      contextLabel,
      { isDatacenter = false } = {}
    ) => {
      if (Object.prototype.hasOwnProperty.call(w43GeometryChecks, viewportName)) {
        w43GeometryChecks[viewportName] += 1;
      }
      const m = await cdp.evalJs(`(() => {
        let hasWebkitScrollbarRule = false;
        try {
          for (const sheet of Array.from(document.styleSheets)) {
            let rules;
            try {
              rules = sheet.cssRules;
            } catch {
              continue;
            }
            for (const rule of Array.from(rules || [])) {
              const sel = rule.selectorText || "";
              if (
                sel.includes(".ws-tabs::-webkit-scrollbar") &&
                sel.includes(".ws-subtabs::-webkit-scrollbar") &&
                (rule.style?.display === "none" || rule.style?.height === "0px")
              ) {
                hasWebkitScrollbarRule = true;
                break;
              }
            }
            if (hasWebkitScrollbarRule) break;
          }
        } catch {
          // ignore cross-origin stylesheet errors
        }

        const inspectBar = (barEl, btnSelector) => {
          if (!barEl || barEl.hidden) {
            return { visible: false };
          }
          const st = getComputedStyle(barEl);
          const btns = Array.from(barEl.querySelectorAll(btnSelector)).filter(
            (b) => !b.hidden && b.getClientRects().length > 0
          );
          let overlapPair = null;
          let wrappedBtn = null;
          const rects = btns.map((b) => {
            const r = b.getBoundingClientRect();
            const bst = getComputedStyle(b);
            const range = document.createRange();
            range.selectNodeContents(b);
            const textRects = Array.from(range.getClientRects()).filter(
              (tr) => tr.width > 0.5 && tr.height > 0.5
            );
            const rangeHeight = range.getBoundingClientRect().height;
            const lh = parseFloat(bst.lineHeight) || 20;
            const info = {
              text: (b.textContent || "").trim(),
              left: r.left,
              right: r.right,
              whiteSpace: bst.whiteSpace,
              scrollHeight: b.scrollHeight,
              clientHeight: b.clientHeight,
              textLineCount: textRects.length,
              rangeHeight: Math.round(rangeHeight * 10) / 10,
              maxSingleLineHeight: Math.round(Math.max(lh * 1.5, 24) * 10) / 10,
            };
            if (
              !wrappedBtn &&
              (info.whiteSpace !== "nowrap" ||
                info.scrollHeight > info.clientHeight + 1 ||
                info.textLineCount > 1 ||
                info.rangeHeight > info.maxSingleLineHeight)
            ) {
              wrappedBtn = info;
            }
            return info;
          });
          for (let i = 1; i < rects.length; i++) {
            if (rects[i].left < rects[i - 1].right - 1) {
              overlapPair = { prev: rects[i - 1], cur: rects[i] };
              break;
            }
          }
          return {
            visible: true,
            count: btns.length,
            scrollbarWidth: st.scrollbarWidth,
            whiteSpace: st.whiteSpace,
            scrollHeightDelta: barEl.offsetHeight - barEl.clientHeight,
            fitsRow: barEl.scrollWidth <= barEl.clientWidth + 1,
            scrollWidth: barEl.scrollWidth,
            clientWidth: barEl.clientWidth,
            overlapPair,
            wrappedBtn,
          };
        };

        return {
          hasWebkitScrollbarRule,
          docScrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          tabs: inspectBar(document.querySelector(".ws-tabs"), "button.ws-tab"),
          subtabs: inspectBar(document.querySelector(".ws-subtabs"), "button.ws-subtab"),
        };
      })()`);

      if (!m.hasWebkitScrollbarRule) {
        throw new Error(
          `W4-3 [${viewportName} ${contextLabel}] missing ::-webkit-scrollbar hidden CSS rule for .ws-tabs/.ws-subtabs`
        );
      }
      if (m.docScrollWidth > m.innerWidth) {
        throw new Error(
          `W4-3 [${viewportName} ${contextLabel}] page horizontal overflow while rendering tab bars: ${m.docScrollWidth} > ${m.innerWidth}`
        );
      }
      if (m.tabs.visible) {
        if (
          m.tabs.scrollbarWidth !== "none" ||
          m.tabs.whiteSpace !== "nowrap" ||
          m.tabs.scrollHeightDelta > 1 ||
          m.tabs.overlapPair ||
          m.tabs.wrappedBtn
        ) {
          throw new Error(
            `W4-3 [${viewportName} ${contextLabel}] .ws-tabs geometry violation: ${JSON.stringify(m.tabs)}`
          );
        }
        if (isDatacenter) {
          if (m.tabs.count > 8) {
            throw new Error(
              `W4-3 [${viewportName} ${contextLabel}] Datacenter primary tabs > 8: ${m.tabs.count}`
            );
          }
          if (viewportName !== "390x844" && !m.tabs.fitsRow) {
            throw new Error(
              `W4-3 [${viewportName} ${contextLabel}] Datacenter primary tabs wrapped/overflowed on desktop: ${JSON.stringify(m.tabs)}`
            );
          }
        }
      }
      if (m.subtabs.visible) {
        if (
          m.subtabs.scrollbarWidth !== "none" ||
          m.subtabs.whiteSpace !== "nowrap" ||
          m.subtabs.scrollHeightDelta > 1 ||
          m.subtabs.overlapPair ||
          m.subtabs.wrappedBtn
        ) {
          throw new Error(
            `W4-3 [${viewportName} ${contextLabel}] .ws-subtabs geometry violation: ${JSON.stringify(m.subtabs)}`
          );
        }
      }
      return m;
    };

    const verifyW41Layout = async (viewportName, checkDatacenterTabs = false) => {
      if (Object.prototype.hasOwnProperty.call(w43GeometryChecks, viewportName)) {
        w43GeometryChecks[viewportName] += 1;
      }
      const m = await cdp.evalJs(`(() => {
        const topbar = document.getElementById("topbar");
        const topbarRect = topbar?.getBoundingClientRect();
        const topbarStyle = topbar ? getComputedStyle(topbar) : null;
        const leftWrap = topbar?.querySelector(".topbar-left");
        const centerWrap = topbar?.querySelector(".topbar-center");
        const rightWrap = topbar?.querySelector(".topbar-right");
        const centerRect = centerWrap?.getBoundingClientRect();
        const ctrlk = document.getElementById("ctrlk-trigger");
        const ctrlkRect = ctrlk?.getBoundingClientRect();
        const ctrlkStyle = ctrlk ? getComputedStyle(ctrlk) : null;
        const advisor = document.getElementById("advisor-pill");
        const liveDot = document.getElementById("live-conn-dot");

        const visibleKids = (parent) =>
          parent
            ? Array.from(parent.children).filter(
                (el) => !el.hidden && getComputedStyle(el).display !== "none" && el.getClientRects().length > 0
              )
            : [];
        const leftKids = visibleKids(leftWrap);
        const rightKids = visibleKids(rightWrap);
        const leftMaxRight = leftKids.length
          ? Math.max(...leftKids.map((el) => el.getBoundingClientRect().right))
          : 0;
        const rightMinLeft = rightKids.length
          ? Math.min(...rightKids.map((el) => el.getBoundingClientRect().left))
          : window.innerWidth;
        const centerMidX = centerRect ? (centerRect.left + centerRect.right) / 2 : 0;
        const ctrlkMidX = ctrlkRect ? (ctrlkRect.left + ctrlkRect.right) / 2 : 9999;

        const topbarVisibleText = (topbar?.innerText || "").replace(/\\s+/g, " ").trim();

        return {
          topbarDisplay: topbarStyle?.display || "",
          topbarHeight: topbarRect ? Math.round(topbarRect.height * 10) / 10 : 999,
          topbarRight: topbarRect ? Math.round(topbarRect.right * 10) / 10 : 9999,
          docScrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          redundantPresent: Boolean(
            document.getElementById("cluster-status-badge") ||
              document.getElementById("failover-badge") ||
              document.getElementById("sse-badge") ||
              document.getElementById("create-vm-btn") ||
              document.getElementById("create-ct-btn") ||
              document.querySelector("[data-open-blueprints-studio]")
          ),
          liveDotInLeft: Boolean(liveDot && liveDot.closest(".topbar-left")),
          liveDotState: liveDot?.dataset?.sseState || "",
          liveDotHasTitle: Boolean(liveDot?.title && liveDot.getAttribute("aria-label")),
          ctrlkInCenter: Boolean(ctrlk && ctrlk.closest(".topbar-center")),
          ctrlkClientHeight: ctrlk?.clientHeight || 999,
          ctrlkRectHeight: ctrlkRect ? Math.round(ctrlkRect.height * 10) / 10 : 999,
          ctrlkScrollHeightDelta: ctrlk ? ctrlk.scrollHeight - ctrlk.clientHeight : 999,
          ctrlkWhiteSpace: ctrlkStyle?.whiteSpace || "",
          ctrlkLabel: ctrlk?.querySelector(".cmd-trigger-label")?.textContent?.trim() || "",
          ctrlkCenterOffset: Math.round(Math.abs(centerMidX - ctrlkMidX) * 100) / 100,
          leftMaxRight: Math.round(leftMaxRight * 10) / 10,
          ctrlkLeft: ctrlkRect ? Math.round(ctrlkRect.left * 10) / 10 : 0,
          ctrlkRight: ctrlkRect ? Math.round(ctrlkRect.right * 10) / 10 : 0,
          rightMinLeft: Math.round(rightMinLeft * 10) / 10,
          advisorInRight: Boolean(advisor && advisor.closest(".topbar-right")),
          advisorText: (advisor?.textContent || "").trim(),
          advisorCount: Number(advisor?.dataset?.advisorCount || "0"),
          topbarVisibleText,
        };
      })()`);

      if (m.topbarDisplay !== "grid" || m.topbarHeight > 52) {
        throw new Error(`W4-1 [${viewportName}] topbar grid/height violation: ${JSON.stringify(m)}`);
      }
      if (m.docScrollWidth > m.innerWidth || m.topbarRight > m.innerWidth + 1) {
        throw new Error(`W4-1 [${viewportName}] topbar/page horizontal overflow: ${JSON.stringify(m)}`);
      }
      if (m.redundantPresent) {
        throw new Error(`W4-1 [${viewportName}] redundant topbar/header controls still in DOM: ${JSON.stringify(m)}`);
      }
      if (!m.liveDotInLeft || !m.liveDotHasTitle) {
        throw new Error(`W4-1 [${viewportName}] #live-conn-dot missing or lacking tooltip/aria: ${JSON.stringify(m)}`);
      }
      if (
        !m.ctrlkInCenter ||
        m.ctrlkClientHeight > 36 ||
        m.ctrlkRectHeight > 36 ||
        m.ctrlkScrollHeightDelta > 1 ||
        m.ctrlkWhiteSpace !== "nowrap" ||
        !m.ctrlkLabel.includes(L.searchPrompt) ||
        m.ctrlkCenterOffset > 1.5 ||
        m.leftMaxRight > m.ctrlkLeft + 1 ||
        m.rightMinLeft < m.ctrlkRight - 1
      ) {
        throw new Error(`W4-1 [${viewportName}] #ctrlk-trigger centering/overlap/layout violation: ${JSON.stringify(m)}`);
      }
      if (!m.advisorInRight) {
        throw new Error(`W4-1 [${viewportName}] #advisor-pill must be in .topbar-right: ${JSON.stringify(m)}`);
      }
      if (
        /\b(\d+)\s+\1\b/.test(m.topbarVisibleText) ||
        /\bIssues\b/i.test(m.topbarVisibleText)
      ) {
        throw new Error(`W4-1 [${viewportName}] duplicate count or 'Issues' text in visible #topbar: '${m.topbarVisibleText}'`);
      }
      if (/\b(\d+)\s+\1(?:\s+Issues)?\b/i.test(m.advisorText) || /Issues/i.test(m.advisorText)) {
        throw new Error(`W4-1 [${viewportName}] duplicate Advisor badge text: '${m.advisorText}'`);
      }
      if (m.advisorCount > 0 && !/^[⚠✕ℹ]\s*\d+$/.test(m.advisorText)) {
        throw new Error(`W4-1 [${viewportName}] unexpected Advisor badge text for count=${m.advisorCount}: '${m.advisorText}'`);
      }
      if (m.advisorCount === 0 && !/^✓\s*Healthy$/.test(m.advisorText)) {
        throw new Error(`W4-1 [${viewportName}] unexpected healthy Advisor badge text: '${m.advisorText}'`);
      }

      await verifyTabBarsGeometry(
        viewportName,
        checkDatacenterTabs ? "datacenter" : "workspace",
        { isDatacenter: checkDatacenterTabs }
      );
      return m;
    };

    const verifyTopConsumersGeometry = async (
      viewportName,
      { testKeyboardRowNav = false } = {}
    ) => {
      const sortTabs = ["Top CPU", "Top RAM", "Top Disk & Net I/O"];
      for (const tabLabel of sortTabs) {
        await cdp.clickButtonByText(tabLabel, "#workspace .top-consumers-card .dc-subtabs", true);
        await cdp.waitFor(
          `(() => {
            const active = Array.from(document.querySelectorAll("#workspace .top-consumers-card .dc-subtabs button"))
              .find((b) => (b.textContent || "").trim() === ${JSON.stringify(tabLabel)} && b.getAttribute("aria-selected") === "true");
            return Boolean(active) &&
              Boolean(document.querySelector("#workspace .top-consumers-head")) &&
              document.querySelectorAll("#workspace .top-consumers-table .top-consumer-row").length >= 1;
          })()`,
          `W4-3 [${viewportName}] Top-10 sub-tab '${tabLabel}' active & rows mounted`,
          8000
        );
        if (Object.prototype.hasOwnProperty.call(w43GeometryChecks, viewportName)) {
          w43GeometryChecks[viewportName] += 1;
        }
        const tc = await cdp.evalJs(`(() => {
          const cols = ["vmid", "name", "node", "cpu", "mem", "io"];
          const headRow = document.querySelector("#workspace .top-consumers-head");
          const dataRows = Array.from(
            document.querySelectorAll("#workspace .top-consumers-table .top-consumer-row")
          );
          const allRows = [headRow, ...dataRows].filter(Boolean);
          const spread = (arr) =>
            arr.length ? Math.round((Math.max(...arr) - Math.min(...arr)) * 100) / 100 : 999;

          const rowColCountsOk = allRows.every((row) =>
            cols.every((c) => Boolean(row.querySelector('[data-col="' + c + '"]')))
          );
          const colVariance = {};
          if (rowColCountsOk) {
            for (const c of cols) {
              const rects = allRows.map((row) =>
                row.querySelector('[data-col="' + c + '"]').getBoundingClientRect()
              );
              colVariance[c] = {
                leftSpread: spread(rects.map((r) => r.left)),
                widthSpread: spread(rects.map((r) => r.width)),
              };
            }
          }

          const measureDataSelector = (sel) => {
            const els = dataRows.map((row) => row.querySelector(sel));
            const allPresent = els.length > 0 && els.every(Boolean);
            if (!allPresent) return { allPresent: false, count: els.filter(Boolean).length };
            const rects = els.map((e) => e.getBoundingClientRect());
            return {
              allPresent: true,
              count: rects.length,
              leftSpread: spread(rects.map((r) => r.left)),
              widthSpread: spread(rects.map((r) => r.width)),
              rightSpread: spread(rects.map((r) => r.right)),
            };
          };

          const rowsAccessible = dataRows.every(
            (r) =>
              r.getAttribute("role") === "row" &&
              r.tabIndex === 0 &&
              Boolean(r.dataset.guestId) &&
              Boolean((r.getAttribute("aria-label") || "").trim())
          );

          const scrollWrap = document.querySelector("#workspace .top-consumers-scroll");
          const scrollStyle = scrollWrap ? getComputedStyle(scrollWrap) : null;

          return {
            dataRowCount: dataRows.length,
            rowColCountsOk,
            colVariance,
            guestName: measureDataSelector('.tc-col-name .tc-guest-name'),
            nodeBadge: measureDataSelector('.tc-col-node .tc-node-badge'),
            cpuTrack: measureDataSelector('.tc-col-cpu .tc-meter .progress-track[data-tc-track="cpu"]'),
            memTrack: measureDataSelector('.tc-col-mem .tc-meter .progress-track[data-tc-track="mem"]'),
            ioVal: measureDataSelector('.tc-col-io .tc-io-val[data-tc-io-val="1"]'),
            rowsAccessible,
            scrollOverflowX: scrollStyle?.overflowX || "",
            scrollWidth: scrollWrap?.scrollWidth || 0,
            clientWidth: scrollWrap?.clientWidth || 0,
            docScrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
          };
        })()`);

        if (!tc.rowColCountsOk || tc.dataRowCount < 1) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] Top-10 missing data-col cells or rows: ${JSON.stringify(tc)}`
          );
        }
        for (const [col, v] of Object.entries(tc.colVariance)) {
          if (v.leftSpread > 1 || v.widthSpread > 1) {
            throw new Error(
              `W4-3 [${viewportName} ${tabLabel}] Top-10 column '${col}' variance >1px: ${JSON.stringify(v)}`
            );
          }
        }
        for (const [key, item] of [
          ["guestName", tc.guestName],
          ["cpuTrack", tc.cpuTrack],
          ["memTrack", tc.memTrack],
          ["ioVal", tc.ioVal],
        ]) {
          if (!item.allPresent || item.leftSpread > 1 || item.widthSpread > 1) {
            throw new Error(
              `W4-3 [${viewportName} ${tabLabel}] Top-10 sub-element '${key}' alignment variance >1px: ${JSON.stringify(item)}`
            );
          }
        }
        if (!tc.nodeBadge.allPresent || tc.nodeBadge.leftSpread > 1) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] Top-10 node badge left alignment variance >1px: ${JSON.stringify(tc.nodeBadge)}`
          );
        }
        if (tc.ioVal.rightSpread > 1) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] Top-10 I/O value right alignment variance >1px: ${JSON.stringify(tc.ioVal)}`
          );
        }
        if (!tc.rowsAccessible) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] Top-10 rows missing role/tabIndex/aria-label/guestId`
          );
        }
        if (tc.docScrollWidth > tc.innerWidth) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] page horizontal overflow: ${tc.docScrollWidth} > ${tc.innerWidth}`
          );
        }
        if (
          viewportName === "390x844" &&
          (tc.scrollOverflowX !== "auto" || tc.scrollWidth <= tc.clientWidth)
        ) {
          throw new Error(
            `W4-3 [${viewportName} ${tabLabel}] mobile .top-consumers-scroll internal overflow inactive: ${JSON.stringify({
              overflowX: tc.scrollOverflowX,
              scrollWidth: tc.scrollWidth,
              clientWidth: tc.clientWidth,
            })}`
          );
        }
      }

      // Restore Top CPU sub-tab cleanly
      await cdp.clickButtonByText("Top CPU", "#workspace .top-consumers-card .dc-subtabs", true);
      await sleep(80);

      if (testKeyboardRowNav) {
        const targetGuest = await cdp.evalJs(`(() => {
          const row = document.querySelector("#workspace .top-consumers-table .top-consumer-row");
          if (!row) return null;
          const vmid = row.dataset.vmid || "";
          row.focus();
          row.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
          return vmid;
        })()`);
        if (!targetGuest) {
          throw new Error(`W4-3 [${viewportName}] could not keyboard-activate Top-10 row`);
        }
        await cdp.waitFor(
          `(document.querySelector("#workspace .ws-title")?.textContent || "").includes(${JSON.stringify(targetGuest)})`,
          `W4-3 Top-10 keyboard Enter navigated to guest ${targetGuest}`,
          8000
        );
        await selectTreeResource("datacenter");
        await clickWorkspaceTab("summary", "W4-3 return to Datacenter Summary after Top-10 row check");
        await cdp.waitFor(
          `document.querySelectorAll("#workspace .top-consumers-table .top-consumer-row").length >= 1`,
          "W4-3 Datacenter Summary Top-10 restored"
        );
      }
    };

    const verifyTreeMetersAndCheckboxes = async (viewportName) => {
      if (Object.prototype.hasOwnProperty.call(w43GeometryChecks, viewportName)) {
        w43GeometryChecks[viewportName] += 1;
      }
      await cdp.evalJs(`document.activeElement?.blur?.()`);
      await sleep(60);
      const res = await cdp.evalJs(`(() => {
        const cbs = Array.from(document.querySelectorAll("#left-pane input.tree-check"));
        const visibleCbs = cbs.filter(
          (cb) => cb.getClientRects().length > 0 && getComputedStyle(cb).display !== "none"
        );
        const ids = ["node/pve-01", "qemu/100", "lxc/200"];
        const meters = ids.map((id) => {
          const row = document.querySelector('#left-pane .tree-row[data-id="' + id + '"]');
          const m = row ? row.querySelector(".tree-meters") : null;
          const r = m ? m.getBoundingClientRect() : null;
          return {
            id,
            visible: Boolean(m && !m.hidden && r && r.width > 0),
            width: r ? Math.round(r.width * 10) / 10 : 0,
            right: r ? Math.round(r.right * 10) / 10 : 0,
          };
        });
        return { totalCbs: cbs.length, visibleCbCount: visibleCbs.length, meters };
      })()`);
      if (res.totalCbs < 5 || res.visibleCbCount !== 0) {
        throw new Error(
          `W4-3 [${viewportName}] left tree checkboxes must be hidden by default: ${JSON.stringify(res)}`
        );
      }
      for (const item of res.meters) {
        if (!item.visible || Math.abs(item.width - 58) > 1.5) {
          throw new Error(
            `W4-3 [${viewportName}] left tree 58px meter rail violation: ${JSON.stringify(item)}`
          );
        }
      }
      const rights = res.meters.map((i) => i.right);
      if (Math.max(...rights) - Math.min(...rights) > 1) {
        throw new Error(
          `W4-3 [${viewportName}] left tree 58px meter rail right-edge misaligned: ${JSON.stringify(res.meters)}`
        );
      }
    };

    const verifyWorkspaceHeaderButtons = async (label) => {
      const m = await cdp.evalJs(`(() => {
        const btns = Array.from(document.querySelectorAll("#workspace .ws-header .btn")).filter(
          (b) => !b.hidden && b.getClientRects().length > 0
        );
        if (btns.length === 0) return { count: 0, heightSpread: 0, wrapped: false, rowMismatch: false };
        const rects = btns.map((b) => {
          const r = b.getBoundingClientRect();
          const st = getComputedStyle(b);
          return { top: r.top, height: r.height, whiteSpace: st.whiteSpace };
        });
        const heights = rects.map((r) => r.height);
        const heightSpread = Math.max(...heights) - Math.min(...heights);
        const wrapped = rects.some((r) => r.whiteSpace !== "nowrap");
        // Buttons on the same visual row (within 10px of each other vertically) must share top within 1px
        let rowMismatch = false;
        for (let i = 0; i < rects.length; i++) {
          for (let j = i + 1; j < rects.length; j++) {
            const dy = Math.abs(rects[i].top - rects[j].top);
            if (dy > 1 && dy < 12) {
              rowMismatch = true;
            }
          }
        }
        return { count: btns.length, heightSpread, wrapped, rowMismatch };
      })()`);
      if (m.heightSpread > 1 || m.wrapped || m.rowMismatch) {
        throw new Error(`W4-2 [${label}] .ws-header .btn alignment violation: ${JSON.stringify(m)}`);
      }
    };

    const verifyW42Layout = async (
      viewportName,
      { testBannerInteractions = false, checkAboveFold = false, testKeyboardRowNav = false } = {}
    ) => {
      if (Object.prototype.hasOwnProperty.call(w43GeometryChecks, viewportName)) {
        w43GeometryChecks[viewportName] += 1;
      }
      await cdp.waitFor(
        `document.querySelectorAll("#workspace .dc-kpi-grid .kpi-card").length === 5 &&
         Boolean(document.querySelector('#workspace .advisor-summary-banner[data-advisor-scope="cluster"]')) &&
         Boolean(document.querySelector("#workspace .top-consumers-head")) &&
         document.querySelectorAll("#workspace .top-consumers-table .top-consumer-row").length >= 1`,
        `W4-2 [${viewportName}] Datacenter Summary KPIs, Advisor banner, and Top-10 grid mounted`,
        10000
      );

      const m = await cdp.evalJs(`(() => {
        const wsBody = document.querySelector("#workspace .ws-body");
        const wsStyle = wsBody ? getComputedStyle(wsBody) : null;

        // Resolve theme CSS variables (--ok, --warn, --err) to computed RGB strings
        const resolveVarRgb = (cssVar) => {
          const probe = document.createElement("span");
          probe.style.position = "fixed";
          probe.style.visibility = "hidden";
          probe.style.backgroundColor = "var(" + cssVar + ")";
          document.body.appendChild(probe);
          const rgb = getComputedStyle(probe).backgroundColor;
          probe.remove();
          return rgb;
        };
        const themeRgb = {
          ok: resolveVarRgb("--ok"),
          warn: resolveVarRgb("--warn"),
          err: resolveVarRgb("--err"),
        };

        // 1. KPI cards symmetry, 4px bars, inverted Quorum & Guests health + computed RGB
        const kpiCards = Array.from(document.querySelectorAll("#workspace .dc-kpi-grid .kpi-card"));
        const kpiMetrics = kpiCards.map((c) => {
          const r = c.getBoundingClientRect();
          const lbl = c.querySelector(".kpi-label")?.getBoundingClientRect();
          const val = c.querySelector(".kpi-value")?.getBoundingClientRect();
          const sub = c.querySelector(".kpi-sub")?.getBoundingClientRect();
          const track = c.querySelector(".kpi-progress.progress-track");
          const trackRect = track?.getBoundingClientRect();
          const fill = track?.querySelector(".progress-fill");
          const fillRect = fill?.getBoundingClientRect();
          const fillBg = fill ? getComputedStyle(fill).backgroundColor : "";
          const fillVariant = fill?.classList.contains("err")
            ? "err"
            : fill?.classList.contains("warn")
              ? "warn"
              : fill?.classList.contains("ok")
                ? "ok"
                : "";
          return {
            kpi: c.dataset.kpi || "",
            health: c.dataset.health || "",
            fillVariant,
            fillWidth: fill?.style?.width || "",
            fillBg,
            fillRectWidth: fillRect ? Math.round(fillRect.width * 10) / 10 : -1,
            trackRectWidth: trackRect ? Math.round(trackRect.width * 10) / 10 : -1,
            valueText: (c.querySelector(".kpi-value")?.textContent || "").trim(),
            top: r.top,
            height: r.height,
            hasAllParts: Boolean(lbl && val && sub && track && fill),
            labelTop: lbl?.top ?? -1,
            valueTop: val?.top ?? -1,
            subTop: sub?.top ?? -1,
            barTop: trackRect?.top ?? -1,
            barHeight: trackRect?.height ?? -1,
          };
        });

        // 2. Advisor Summary Banner
        const banner = document.querySelector('#workspace .advisor-summary-banner[data-advisor-scope="cluster"]');
        const hasExpandedAdvisorWall = Boolean(document.querySelector("#workspace .advisor-card"));
        const bannerRect = banner?.getBoundingClientRect();
        const toggleBtn = banner?.querySelector(".advisor-banner-toggle");
        const expandBtn = banner?.querySelector(".advisor-banner-expand");
        const detailsEl = banner?.querySelector(".advisor-banner-details");
        const bannerText = (toggleBtn?.textContent || "").trim();
        const bannerVisibleText = (banner?.innerText || "").replace(/\\s+/g, " ").trim();
        const breakdownText = (banner?.querySelector(".advisor-banner-breakdown")?.textContent || "").trim();

        // 3. Above-the-fold coordinates
        const headRow = document.querySelector("#workspace .top-consumers-head");
        const dataRows = Array.from(document.querySelectorAll("#workspace .top-consumers-table .top-consumer-row"));
        const tasksDrawerTop = document.getElementById("tasks-drawer")?.getBoundingClientRect()?.top ?? window.innerHeight;
        const nodesGridRect = document.querySelector("#workspace .dc-nodes-grid")?.getBoundingClientRect();
        const hogsHeaderRect = document.querySelector("#workspace .top-consumers-card > .card-header")?.getBoundingClientRect();
        const headRowRect = headRow?.getBoundingClientRect();
        const firstDataRowRect = dataRows[0]?.getBoundingClientRect();

        return {
          themeRgb,
          wsPadding: wsStyle
            ? [wsStyle.paddingTop, wsStyle.paddingRight, wsStyle.paddingBottom, wsStyle.paddingLeft]
            : [],
          wsGap: wsStyle ? wsStyle.rowGap : "",
          kpiMetrics,
          hasExpandedAdvisorWall,
          bannerCollapsed: banner?.dataset?.collapsed || "",
          bannerCount: Number(banner?.dataset?.advisorCount || "0"),
          bannerHeight: bannerRect ? Math.round(bannerRect.height * 10) / 10 : 999,
          toggleAria: toggleBtn?.getAttribute("aria-expanded") || "",
          expandAria: expandBtn?.getAttribute("aria-expanded") || "",
          detailsHidden: Boolean(detailsEl?.hidden),
          bannerText,
          bannerVisibleText,
          breakdownText,
          docScrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          tasksDrawerTop,
          nodesBottom: nodesGridRect?.bottom ?? 9999,
          hogsHeaderBottom: hogsHeaderRect?.bottom ?? 9999,
          headRowBottom: headRowRect?.bottom ?? 9999,
          firstDataRowBottom: firstDataRowRect?.bottom ?? 9999,
        };
      })()`);

      if (m.kpiMetrics.length !== 5) {
        throw new Error(`W4-2 [${viewportName}] expected 5 KPI cards, got ${m.kpiMetrics.length}`);
      }
      for (const k of m.kpiMetrics) {
        if (!k.hasAllParts || Math.abs(k.barHeight - 4) > 1 || k.health !== k.fillVariant) {
          throw new Error(`W4-2 [${viewportName}] KPI card DOM/4px bar/health mismatch: ${JSON.stringify(k)}`);
        }
      }
      const quorumCard = m.kpiMetrics.find((k) => k.kpi === "quorum");
      if (
        !quorumCard ||
        quorumCard.health !== "ok" ||
        quorumCard.fillVariant !== "ok" ||
        quorumCard.fillWidth !== "100%" ||
        Math.abs(quorumCard.fillRectWidth - quorumCard.trackRectWidth) > 1.5 ||
        !m.themeRgb.ok ||
        quorumCard.fillBg !== m.themeRgb.ok ||
        quorumCard.fillBg === m.themeRgb.err
      ) {
        throw new Error(
          `W4-2 [${viewportName}] Quorum KPI must be green --ok RGB at 100% width: ${JSON.stringify({ quorumCard, themeRgb: m.themeRgb })}`
        );
      }
      const guestsCard = m.kpiMetrics.find((k) => k.kpi === "guests");
      const guestsMatch = /^(\d+)\s*\/\s*(\d+)$/.exec(guestsCard?.valueText || "");
      if (!guestsCard || !guestsMatch) {
        throw new Error(`W4-2 [${viewportName}] Running Guests KPI missing or malformed: ${JSON.stringify(guestsCard)}`);
      }
      const runG = Number(guestsMatch[1]);
      const totG = Number(guestsMatch[2]);
      const expectedGuestsHealth = totG === 0 || runG === 0 ? "err" : runG >= totG ? "ok" : "warn";
      const expectedGuestsPct = totG > 0 ? Math.round((runG / totG) * 100) : 0;
      const expectedGuestsRgb = m.themeRgb[expectedGuestsHealth];
      if (
        guestsCard.health !== expectedGuestsHealth ||
        guestsCard.fillWidth !== `${expectedGuestsPct}%` ||
        guestsCard.fillBg !== expectedGuestsRgb
      ) {
        throw new Error(
          `W4-2 [${viewportName}] Running Guests KPI health/width/RGB mismatch: ${JSON.stringify({
            guestsCard,
            expectedGuestsHealth,
            expectedGuestsPct,
            expectedGuestsRgb,
          })}`
        );
      }

      if (viewportName !== "390x844") {
        // Desktop: all 5 KPIs in 1 row with equal height & aligned internal rows
        const spread = (arr) => Math.max(...arr) - Math.min(...arr);
        if (
          spread(m.kpiMetrics.map((k) => k.top)) > 1 ||
          spread(m.kpiMetrics.map((k) => k.height)) > 1 ||
          spread(m.kpiMetrics.map((k) => k.labelTop)) > 1 ||
          spread(m.kpiMetrics.map((k) => k.valueTop)) > 1 ||
          spread(m.kpiMetrics.map((k) => k.subTop)) > 1 ||
          spread(m.kpiMetrics.map((k) => k.barTop)) > 1
        ) {
          throw new Error(`W4-2 [${viewportName}] KPI row symmetry violation: ${JSON.stringify(m.kpiMetrics)}`);
        }
        // Desktop workspace spacing tokens: 16px outer padding, 12px gap
        if (m.wsPadding.some((p) => p !== "16px") || m.wsGap !== "12px") {
          throw new Error(`W4-2 [${viewportName}] .ws-body spacing mismatch: padding=${JSON.stringify(m.wsPadding)}, gap=${m.wsGap}`);
        }
        if (m.bannerHeight > 56) {
          throw new Error(`W4-2 [${viewportName}] Advisor summary banner too tall when collapsed: ${m.bannerHeight}px`);
        }
      } else {
        // Mobile: same-row KPI cards equal height, 12px padding/gap, no page overflow
        const spread = (arr) => Math.max(...arr) - Math.min(...arr);
        if (spread(m.kpiMetrics.map((k) => k.height)) > 1) {
          throw new Error(`W4-2 [${viewportName}] Mobile KPI heights unequal: ${JSON.stringify(m.kpiMetrics)}`);
        }
        if (m.wsPadding.some((p) => p !== "12px") || m.wsGap !== "12px") {
          throw new Error(`W4-2 [${viewportName}] Mobile .ws-body spacing mismatch: padding=${JSON.stringify(m.wsPadding)}, gap=${m.wsGap}`);
        }
        if (m.docScrollWidth > m.innerWidth) {
          throw new Error(`W4-2 [${viewportName}] Mobile horizontal overflow: ${m.docScrollWidth} > ${m.innerWidth}`);
        }
      }

      if (
        m.hasExpandedAdvisorWall ||
        m.bannerCollapsed !== "true" ||
        m.toggleAria !== "false" ||
        m.expandAria !== "false" ||
        !m.detailsHidden
      ) {
        throw new Error(`W4-2 [${viewportName}] Advisor banner default collapsed state violation: ${JSON.stringify(m)}`);
      }
      if (
        /\b(\d+)\s+\1\b/.test(m.bannerText) ||
        /\b(\d+)\s+\1\b/.test(m.bannerVisibleText) ||
        /\bIssues\b[\s\S]*\bIssues\b/i.test(m.bannerVisibleText)
      ) {
        throw new Error(`W4-2 [${viewportName}] Advisor banner duplicate count/Issues text: '${m.bannerVisibleText}'`);
      }
      if (m.bannerCount > 0 && !/(Storage\/Repo|Guest Config)/.test(m.breakdownText)) {
        throw new Error(`W4-2 [${viewportName}] Advisor banner missing category breakdown: '${m.breakdownText}'`);
      }

      if (checkAboveFold) {
        if (
          m.nodesBottom > m.tasksDrawerTop ||
          m.hogsHeaderBottom > m.tasksDrawerTop ||
          m.headRowBottom > m.tasksDrawerTop ||
          m.firstDataRowBottom > m.tasksDrawerTop
        ) {
          throw new Error(
            `W4-2 [${viewportName}] Node Status Grid or Top-10 Guests pushed below the fold: ${JSON.stringify({
              tasksDrawerTop: m.tasksDrawerTop,
              nodesBottom: m.nodesBottom,
              hogsHeaderBottom: m.hogsHeaderBottom,
              headRowBottom: m.headRowBottom,
              firstDataRowBottom: m.firstDataRowBottom,
            })}`
          );
        }
      }

      await verifyWorkspaceHeaderButtons(`w4-2-${viewportName}-datacenter`);
      await verifyTopConsumersGeometry(viewportName, { testKeyboardRowNav });

      if (testBannerInteractions) {
        await cdp.clickSelector("#workspace .advisor-banner-expand", "W4-2 expand Advisor summary banner");
        await cdp.waitFor(
          `document.querySelector("#workspace .advisor-summary-banner")?.dataset?.collapsed === "false" &&
           document.querySelector("#workspace .advisor-banner-toggle")?.getAttribute("aria-expanded") === "true" &&
           document.querySelector("#workspace .advisor-banner-expand")?.getAttribute("aria-expanded") === "true" &&
           !document.querySelector("#workspace .advisor-banner-details")?.hidden &&
           document.querySelectorAll("#workspace .advisor-banner-details .advisor-banner-item").length >= 1 &&
           document.querySelectorAll("#workspace .advisor-banner-details .advisor-banner-item").length <= 4`,
          "W4-2 Advisor banner expanded with 1..4 compact findings"
        );
        await cdp.clickSelector("#workspace .advisor-banner-toggle", "W4-2 collapse Advisor summary banner");
        await cdp.waitFor(
          `document.querySelector("#workspace .advisor-summary-banner")?.dataset?.collapsed === "true" &&
           document.querySelector("#workspace .advisor-banner-toggle")?.getAttribute("aria-expanded") === "false" &&
           document.querySelector("#workspace .advisor-banner-expand")?.getAttribute("aria-expanded") === "false" &&
           Boolean(document.querySelector("#workspace .advisor-banner-details")?.hidden)`,
          "W4-2 Advisor banner collapsed cleanly"
        );
        await cdp.clickSelector("#workspace .advisor-banner-open", "W4-2 Open Full Advisor from banner");
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace .advisor-card[data-advisor-scope="cluster"]'))`,
          "W4-2 Open Full Advisor navigated to Datacenter -> Advisor tab"
        );
        await clickWorkspaceTab("summary", "W4-2 return to Datacenter Summary after Advisor check");
      }
    };

    const visitAllWorkspaceTabs = async (contextLabel, onTab = null) => {
      const groups = await cdp.evalJs(`(() =>
        Array.from(document.querySelectorAll(".ws-tabs button.ws-tab")).map((b) => ({
          groupId: b.dataset.groupId || b.dataset.tabId,
          children: (b.dataset.childTabs || b.dataset.tabId || "").split(",").filter(Boolean),
        }))
      )()`);
      for (const grp of groups) {
        for (const tabId of grp.children) {
          await clickWorkspaceTab(tabId, `${contextLabel}:${tabId}`);
          await sleep(80);
          visitedScreens.push(`${contextLabel}/${tabId}`);
          await checkOverflow(`${contextLabel}/${tabId}`, "1366x768");
          await verifyTabBarsGeometry("1366x768", `${contextLabel}/${tabId}`, {
            isDatacenter: contextLabel === "datacenter",
          });
          if (onTab) {
            await onTab(tabId);
          }
          await cdp.closeAllModals();
        }
      }
    };

    const visitDcSubTabs = async (prefix) => {
      const labels = await cdp.evalJs(`(() =>
        Array.from(document.querySelectorAll(".dc-subtabs button"))
          .map((b) => (b.textContent || "").trim())
      )()`);
      for (const lbl of labels) {
        await cdp.clickButtonByText(lbl, ".dc-subtabs", true);
        await sleep(180);
        visitedScreens.push(`${prefix}:${lbl}`);
      }
    };

    // =========================================================================
    // Step 1: Load App, Verify Locale & Pre-Login R3 pveum Wizard, & Authenticate
    // =========================================================================
    await cdp.send("Page.navigate", { url: `${baseUrl}/` });
    await cdp.waitFor(
      `document.getElementById("login-form") && !document.getElementById("login-form").hidden &&
       document.documentElement.lang === ${JSON.stringify(targetLocale)}`,
      `login form visible in locale=${targetLocale}`
    );

    const verifyPveumWizardUi = async (
      rootSelector,
      expectedToggleLabel,
      overflowLabel,
      { testCustomValid = true, badField = "username", badValue = "root; rm -rf /", expectedErrNeedle = L.pveumErrUsername } = {}
    ) => {
      const initState = await cdp.evalJs(`(() => {
        const root = document.querySelector(${JSON.stringify(rootSelector)});
        if (!root) return { present: false };
        const toggle = root.querySelector('[data-pveum-toggle="1"]');
        const body = root.querySelector('[data-pveum-body="1"]');
        return {
          present: true,
          collapsed: root.dataset.pveumCollapsed,
          ariaExpanded: toggle?.getAttribute("aria-expanded") || "",
          toggleText: (toggle?.textContent || "").trim(),
          bodyHidden: Boolean(body?.hidden),
        };
      })()`);
      if (
        !initState.present ||
        initState.collapsed !== "true" ||
        initState.ariaExpanded !== "false" ||
        !initState.bodyHidden ||
        !initState.toggleText.includes(expectedToggleLabel)
      ) {
        throw new Error(
          `R3 pveum wizard (${rootSelector}) initial collapsed/locale check failed: ${JSON.stringify(initState)}`
        );
      }

      // Expand wizard
      await cdp.clickSelector(`${rootSelector} [data-pveum-toggle="1"]`, `R3 expand pveum wizard ${rootSelector}`);
      await cdp.waitFor(
        `document.querySelector(${JSON.stringify(rootSelector)})?.dataset?.pveumCollapsed === "false" &&
         !document.querySelector(${JSON.stringify(`${rootSelector} [data-pveum-body="1"]`)})?.hidden`,
        `R3 pveum wizard ${rootSelector} expanded`
      );
      if (overflowLabel) {
        await checkOverflow(overflowLabel, "1366x768");
      }

      // Verify all 3 presets (auditor / operator / admin), localized labels, exact CLI command & admin warning
      const expectedPresets = [
        {
          key: "auditor",
          roles: "PVEAuditor",
          warnVisible: false,
        },
        {
          key: "operator",
          roles: "PVEVMAdmin,PVEDatastoreUser,PVEAuditor",
          warnVisible: false,
        },
        {
          key: "admin",
          roles: "Administrator",
          warnVisible: true,
        },
      ];
      for (const p of expectedPresets) {
        await cdp.clickSelector(
          `${rootSelector} [data-pveum-preset="${p.key}"]`,
          `R3 pveum preset ${p.key} in ${rootSelector}`
        );
        const snap = await cdp.evalJs(`(() => {
          const root = document.querySelector(${JSON.stringify(rootSelector)});
          const btn = root.querySelector(${JSON.stringify(`[data-pveum-preset="${p.key}"]`)});
          const cmd = root.querySelector('[data-pveum-command="1"]');
          const warn = root.querySelector('[data-pveum-admin-warning="1"]');
          const copyBtn = root.querySelector('[data-pveum-copy="1"]');
          return {
            btnText: (btn?.textContent || "").trim(),
            ariaPressed: btn?.getAttribute("aria-pressed") || "",
            cmdText: (cmd?.textContent || "").trim(),
            cmdValid: cmd?.dataset?.valid || "",
            warnHidden: Boolean(warn?.hidden),
            warnText: (warn?.textContent || "").trim(),
            copyDisabled: Boolean(copyBtn?.disabled),
          };
        })()`);
        const expectedCmd = `pveum user token add 'root@pam' 'pvepanel' --privsep 1 && pveum acl modify / --tokens 'root@pam!pvepanel' --roles '${p.roles}'`;
        if (
          snap.btnText !== L.pveumPresets[p.key] ||
          snap.ariaPressed !== "true" ||
          snap.cmdValid !== "1" ||
          snap.cmdText !== expectedCmd ||
          snap.copyDisabled ||
          snap.warnHidden === p.warnVisible ||
          (p.warnVisible && !snap.warnText.includes(L.pveumAdminWarn))
        ) {
          throw new Error(
            `R3 pveum preset '${p.key}' assertion failed in ${rootSelector}: ${JSON.stringify({ snap, expectedCmd })}`
          );
        }
      }

      if (testCustomValid) {
        await cdp.clickSelector(`${rootSelector} [data-pveum-preset="auditor"]`, "R3 pveum auditor custom check");
        await cdp.evalJs(`(() => {
          const root = document.querySelector(${JSON.stringify(rootSelector)});
          const set = (k, v) => {
            const el = root.querySelector('[data-pveum-input="' + k + '"]');
            if (el) {
              el.value = v;
              el.dispatchEvent(new Event("input", { bubbles: true }));
            }
          };
          set("username", "ops.bot");
          set("realm", "pve");
          set("tokenid", "ci_01");
        })()`);
        const customCmd = await cdp.evalJs(
          `(document.querySelector(${JSON.stringify(`${rootSelector} [data-pveum-command="1"]`)})?.textContent || "").trim()`
        );
        const expectedCustom =
          "pveum user token add 'ops.bot@pve' 'ci_01' --privsep 1 && pveum acl modify / --tokens 'ops.bot@pve!ci_01' --roles 'PVEAuditor'";
        if (customCmd !== expectedCustom) {
          throw new Error(`R3 pveum dynamic command mismatch: got '${customCmd}', expected '${expectedCustom}'`);
        }
      }

      // Shell-injection rejection check
      await cdp.evalJs(`(() => {
        const root = document.querySelector(${JSON.stringify(rootSelector)});
        const inp = root.querySelector(${JSON.stringify(`[data-pveum-input="${badField}"]`)});
        if (inp) {
          inp.value = ${JSON.stringify(badValue)};
          inp.dispatchEvent(new Event("input", { bubbles: true }));
        }
      })()`);
      const badState = await cdp.evalJs(`(() => {
        const root = document.querySelector(${JSON.stringify(rootSelector)});
        const err = root.querySelector('[data-pveum-error="1"]');
        const cmd = root.querySelector('[data-pveum-command="1"]');
        const copyBtn = root.querySelector('[data-pveum-copy="1"]');
        return {
          errHidden: Boolean(err?.hidden),
          errText: (err?.textContent || "").trim(),
          cmdText: (cmd?.textContent || "").trim(),
          cmdValid: cmd?.dataset?.valid || "",
          copyDisabled: Boolean(copyBtn?.disabled),
        };
      })()`);
      if (
        badState.errHidden ||
        !badState.errText.includes(expectedErrNeedle) ||
        badState.cmdValid !== "0" ||
        badState.cmdText !== "" ||
        !badState.copyDisabled
      ) {
        throw new Error(
          `R3 pveum shell-injection rejection failed in ${rootSelector}: ${JSON.stringify(badState)}`
        );
      }

      // Restore valid inputs & verify Copy button feedback
      await cdp.evalJs(`(() => {
        const root = document.querySelector(${JSON.stringify(rootSelector)});
        const set = (k, v) => {
          const el = root.querySelector('[data-pveum-input="' + k + '"]');
          if (el) {
            el.value = v;
            el.dispatchEvent(new Event("input", { bubbles: true }));
          }
        };
        set("username", "root");
        set("realm", "pam");
        set("tokenid", "pvepanel");
      })()`);
      await cdp.clickSelector(`${rootSelector} [data-pveum-preset="operator"]`, `R3 restore operator preset ${rootSelector}`);
      await cdp.clickSelector(`${rootSelector} [data-pveum-copy="1"]`, `R3 click copy command ${rootSelector}`);
      await cdp.waitFor(
        `(() => {
          const root = document.querySelector(${JSON.stringify(rootSelector)});
          const st = (root?.querySelector('[data-pveum-copy-status="1"]')?.textContent || "").trim();
          return st.includes(${JSON.stringify(L.pveumCopied)}) || st.length > 0;
        })()`,
        `R3 pveum copy feedback rendered in ${rootSelector}`,
        4000
      );
      const copyFeedback = await cdp.evalJs(`(() => {
        const root = document.querySelector(${JSON.stringify(rootSelector)});
        const clip = window.__capturedClipboard || [];
        return {
          copiedAttr: root?.querySelector('[data-pveum-copy="1"]')?.dataset?.pveumCopied || "",
          statusText: (root?.querySelector('[data-pveum-copy-status="1"]')?.textContent || "").trim(),
          lastCopied: clip.length > 0 ? clip[clip.length - 1] : "",
        };
      })()`);
      const expectedOperatorCmd =
        "pveum user token add 'root@pam' 'pvepanel' --privsep 1 && pveum acl modify / --tokens 'root@pam!pvepanel' --roles 'PVEVMAdmin,PVEDatastoreUser,PVEAuditor'";
      if (
        copyFeedback.copiedAttr !== "1" ||
        !copyFeedback.statusText.includes(L.pveumCopied) ||
        copyFeedback.lastCopied !== expectedOperatorCmd
      ) {
        throw new Error(
          `R3 pveum copy feedback mismatch in ${rootSelector}: ${JSON.stringify(copyFeedback)}`
        );
      }

      // Collapse wizard back cleanly
      await cdp.clickSelector(`${rootSelector} [data-pveum-toggle="1"]`, `R3 collapse pveum wizard ${rootSelector}`);
      await cdp.waitFor(
        `document.querySelector(${JSON.stringify(rootSelector)})?.dataset?.pveumCollapsed === "true"`,
        `R3 pveum wizard ${rootSelector} collapsed`
      );
      await assertNoXss(`r3-pveum-${rootSelector}`);
    };

    // Stage R3 (§6.2): Verify Pre-Login 1-Click pveum Wizard in both EN & VI
    await verifyPveumWizardUi(
      '#login-pveum-mount [data-pveum-wizard="login"]',
      L.pveumLoginToggle,
      "r3-prelogin-pveum-1366",
      {
        testCustomValid: true,
        badField: "username",
        badValue: "root; rm -rf /",
        expectedErrNeedle: L.pveumErrUsername,
      }
    );
    executedActions.push("r3-prelogin-pveum-wizard-presets-validation-copy");

    // Stage S2: Verify accessible "Keep me signed in" checkbox defaults in Local Comfort
    const s2RememberUi = await cdp.evalJs(`(() => {
      const cb = document.getElementById("login-remember");
      const txt = document.getElementById("login-remember-text");
      const lbl = document.querySelector('label[for="login-remember"]');
      return {
        exists: Boolean(cb && txt && lbl),
        visible: Boolean(cb && cb.getClientRects().length > 0),
        checked: Boolean(cb?.checked),
        labelText: (txt?.textContent || "").trim(),
      };
    })()`);
    if (
      !s2RememberUi.exists ||
      !s2RememberUi.visible ||
      !s2RememberUi.checked ||
      !s2RememberUi.labelText.includes(L.remember7)
    ) {
      throw new Error(`S2 login remember-me UI check failed: ${JSON.stringify(s2RememberUi)}`);
    }

    await cdp.evalJs(`(() => {
      const u = document.getElementById("login-username");
      const p = document.getElementById("login-password");
      u.value = "root";
      u.dispatchEvent(new Event("input", { bubbles: true }));
      p.value = "proxmox";
      p.dispatchEvent(new Event("input", { bubbles: true }));
      document.getElementById("login-form").requestSubmit();
    })()`);

    await cdp.waitFor(
      `!document.getElementById("app-shell").hidden &&
       document.getElementById("live-conn-dot")?.dataset?.sseState === "live" &&
       document.querySelectorAll("#left-pane .tree-row").length >= 10`,
      "authenticated app shell + SSE live + populated tree",
      15000
    );
    executedActions.push("login");

    // Stage S2: Inspect CDP cookie persistence & attributes for remember_me=true
    const cdpCookies = await cdp.send("Network.getCookies", { urls: [baseUrl] });
    const sidCookie = (cdpCookies?.cookies || []).find((c) => c.name === "pve_panel_sid");
    const minPersistEpoch = Math.floor(Date.now() / 1000) + 86400 * 6;
    if (
      !sidCookie ||
      !sidCookie.httpOnly ||
      sidCookie.sameSite !== "Strict" ||
      sidCookie.session !== false ||
      Number(sidCookie.expires) < minPersistEpoch
    ) {
      throw new Error(`S2 persistent pve_panel_sid cookie check failed: ${JSON.stringify(sidCookie)}`);
    }
    executedActions.push("s2-remember-me-persistent-cookie-cdp");

    // Wave 4 Stage W4-1: Verify 3-column 48px Top Bar, clean Advisor badge, and grouped <=8 primary tabs
    await cdp.waitFor(
      `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") >= 5`,
      "W4-1 Advisor pill hydrated on login",
      10000
    );
    await verifyW41Layout("1366x768", true);
    // Also check segmented .ws-subtabs strip under Fleet group
    await clickWorkspaceTab("galaxy", "W4-1 check Fleet sub-pills");
    await verifyW41Layout("1366x768", true);
    await clickWorkspaceTab("summary", "W4-1 back to Summary");
    executedActions.push("w4-1-topbar-3col-advisor-and-tabs-1366");

    // Wave 4 Stage W4-2 & W4-3: Verify KPI symmetry/health/4px bars/Quorum --ok RGB, collapsible Advisor banner,
    // above-the-fold Node Grid + Top-10 Guests, 6-column alignment across all 3 Top-10 sort sub-tabs, and workspace spacing at 1366x768
    await verifyW42Layout("1366x768", {
      testBannerInteractions: true,
      checkAboveFold: true,
      testKeyboardRowNav: true,
    });
    executedActions.push("w4-2-kpi-banner-top10-and-spacing-1366");

    // Verify HttpOnly cookie isolation and zero upstream secrets in browser storage
    const secAudit = await cdp.evalJs(`(() => {
      const cookie = document.cookie || "";
      const ls = JSON.stringify(localStorage);
      const ss = JSON.stringify(sessionStorage);
      return {
        hasSidCookie: cookie.includes("pve_panel_sid"),
        hasUpstreamLeak: (cookie + ls + ss).includes("PVEAPIToken") || (cookie + ls + ss).includes("PVEAuthCookie")
      };
    })()`);
    if (secAudit.hasSidCookie) {
      throw new Error("pve_panel_sid cookie must be HttpOnly");
    }
    if (secAudit.hasUpstreamLeak) {
      throw new Error("Upstream PVE secrets leaked into browser storage/cookie");
    }

    // =========================================================================
    // Stage S1: /api/meta Profile, Brand Sync & Runtime Settings Modal QA
    // =========================================================================
    {
      const metaResp = await fetch(`${baseUrl}/api/meta`);
      const expectedCsp =
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:";
      if (
        metaResp.headers.get("content-security-policy") !== expectedCsp ||
        metaResp.headers.get("x-frame-options") !== "SAMEORIGIN" ||
        metaResp.headers.get("x-content-type-options") !== "nosniff" ||
        metaResp.headers.get("referrer-policy") !== "strict-origin-when-cross-origin" ||
        metaResp.headers.get("strict-transport-security") !== null
      ) {
        throw new Error(
          `S2 OWASP response headers check failed on /api/meta: ${JSON.stringify(Object.fromEntries(metaResp.headers.entries()))}`
        );
      }
      const metaJson = await metaResp.json();
      if (
        metaJson.brand_title !== expectedBrandTitle ||
        metaJson.listen?.address !== `127.0.0.1:${panelPort}` ||
        metaJson.public_mode !== false ||
        metaJson.tls_enabled !== false ||
        metaJson.tls_mode !== "disabled" ||
        metaJson.require_tfa !== false ||
        !Array.isArray(metaJson.management_ports) ||
        !metaJson.management_ports.includes(panelPort)
      ) {
        throw new Error(`S1/S2 /api/meta contract violation: ${JSON.stringify(metaJson)}`);
      }

      const brandSync = await cdp.evalJs(`({
        docTitle: document.title,
        authTitle: document.getElementById("auth-title")?.textContent?.trim() || "",
        topbarBrand: document.getElementById("topbar-brand-title")?.textContent?.trim() || "",
      })`);
      if (
        !brandSync.docTitle.startsWith(expectedBrandTitle) ||
        brandSync.authTitle !== expectedBrandTitle ||
        brandSync.topbarBrand !== expectedBrandTitle
      ) {
        throw new Error(`S1 brand title sync mismatch: ${JSON.stringify(brandSync)}`);
      }

      // Open Settings Modal via topbar gear button (#settings-btn)
      const baselineAdvCount = await cdp.evalJs(
        `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0")`
      );
      await cdp.evalJs(`localStorage.setItem("qa_s1_keep_key", "alive")`);
      await cdp.clickSelector("#settings-btn", "S1 open Settings modal via #settings-btn");
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-settings-modal="1"]'))`,
        "S1 Settings modal rendered",
        6000
      );
      const profileText = await cdp.evalJs(
        `document.querySelector('#modal-root .settings-profile-grid')?.textContent || ""`
      );
      const statusRowText = await cdp.evalJs(
        `document.querySelector('#modal-root .settings-status-row')?.textContent || ""`
      );
      if (
        !profileText.includes(`127.0.0.1:${panelPort}`) ||
        !profileText.includes("Local / LAN Comfort") ||
        !profileText.includes(expectedBrandTitle) ||
        !statusRowText.includes(`Active profile: ${expectedBrandTitle} (127.0.0.1:${panelPort})`) ||
        !profileText.includes("Disabled (Plain HTTP)") ||
        !profileText.includes("OWASP + CSP") ||
        !profileText.includes("None configured (direct peer only)") ||
        profileText.includes("Loopback only (0 CIDRs)")
      ) {
        throw new Error(
          `S1/S2 Settings server profile missing expected values: profile=${profileText} status=${statusRowText}`
        );
      }
      await checkOverflow("s1-settings-modal-1366", "1366x768");

      // Close with Escape
      await cdp.send("Input.dispatchKeyEvent", {
        type: "keyDown",
        key: "Escape",
        code: "Escape",
        windowsVirtualKeyCode: 27,
      });
      await cdp.send("Input.dispatchKeyEvent", {
        type: "keyUp",
        key: "Escape",
        code: "Escape",
        windowsVirtualKeyCode: 27,
      });
      await cdp.waitFor(
        `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
        "S1 Settings modal closed via Escape",
        5000
      );

      // Open via Ctrl+K `settings`
      await cdp.clickSelector("#ctrlk-trigger", "S1 open Ctrl+K for settings");
      await cdp.waitFor(`Boolean(document.querySelector(".palette-modal .palette-input"))`, "palette input visible", 5000);
      await cdp.evalJs(`(() => {
        const inp = document.querySelector(".palette-modal .palette-input");
        inp.value = "settings";
        inp.dispatchEvent(new Event("input", { bubbles: true }));
        inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      })()`);
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-settings-modal="1"]'))`,
        "S1 Settings modal opened via Ctrl+K settings",
        6000
      );

      // Lower snapshot age threshold 30 -> 14 and increase console font size 13 -> 16, then Save & Apply
      await cdp.evalJs(`(() => {
        const root = document.querySelector('#modal-root [data-settings-modal="1"]');
        const snap = root.querySelector('input[name="advisorSnapshotAgeDays"]');
        const font = root.querySelector('input[name="consoleFontSize"]');
        snap.value = "14";
        snap.dispatchEvent(new Event("input", { bubbles: true }));
        font.value = "16";
        font.dispatchEvent(new Event("input", { bubbles: true }));
      })()`);
      const saveBtnLabel = await cdp.evalJs(
        `(document.querySelector('#modal-root [data-settings-save="1"]')?.textContent || "").trim()`
      );
      if (saveBtnLabel !== L.settingsSave) {
        throw new Error(`S1/i18n Settings Save button mismatch: got '${saveBtnLabel}', expected '${L.settingsSave}'`);
      }
      await cdp.clickSelector('#modal-root [data-settings-save="1"]', "S1 click Settings Save & Apply");
      await cdp.waitFor(
        `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") > ${baselineAdvCount}`,
        "S1 Advisor pill count increased immediately after lowering snapshot age threshold to 14d",
        6000
      );

      const appliedCheck = await cdp.evalJs(`({
        stored: localStorage.getItem("pve_panel_preferences_v1"),
        cssFont: getComputedStyle(document.documentElement).getPropertyValue("--console-font-size").trim(),
        advCount: Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0"),
      })`);
      const parsedStored = JSON.parse(appliedCheck.stored || "{}");
      if (
        parsedStored.advisorSnapshotAgeDays !== 14 ||
        parsedStored.consoleFontSize !== 16 ||
        appliedCheck.cssFont !== "16px"
      ) {
        throw new Error(`S1 preferences persistence/DOM apply failed: ${JSON.stringify(appliedCheck)}`);
      }

      // Live two-way Theme & Density sync inside Settings Modal
      await cdp.clickSelector('#modal-root [data-settings-theme="light"]', "S1 Settings theme Light");
      await cdp.waitFor(
        `document.documentElement.dataset.theme === "light"`,
        "S1 Settings switched theme to light",
        4000
      );
      await cdp.clickSelector('#modal-root [data-settings-density="compact"]', "S1 Settings density Compact");
      await cdp.waitFor(
        `document.documentElement.dataset.density === "compact"`,
        "S1 Settings switched density to compact",
        4000
      );
      await cdp.clickSelector('#modal-root [data-settings-theme="dark"]', "S1 Settings restore theme Dark");
      await cdp.clickSelector('#modal-root [data-settings-density="comfortable"]', "S1 Settings restore density Comfortable");

      // Reset Preferences restores baseline Advisor count & CSS font without wiping unrelated localStorage keys
      const resetBtnLabel = await cdp.evalJs(
        `(document.querySelector('#modal-root [data-settings-reset-all="1"]')?.textContent || "").trim()`
      );
      if (resetBtnLabel !== L.settingsReset) {
        throw new Error(`S1/i18n Settings Reset button mismatch: got '${resetBtnLabel}', expected '${L.settingsReset}'`);
      }
      await cdp.clickSelector('#modal-root [data-settings-reset-all="1"]', "S1 click Settings Reset Preferences");
      await cdp.waitFor(
        `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") === ${baselineAdvCount}`,
        "S1 Reset Preferences restored baseline Advisor finding count",
        6000
      );
      const resetCheck = await cdp.evalJs(`({
        stored: localStorage.getItem("pve_panel_preferences_v1"),
        unrelated: localStorage.getItem("qa_s1_keep_key"),
        cssFont: getComputedStyle(document.documentElement).getPropertyValue("--console-font-size").trim(),
        langAfterReset: document.documentElement.lang,
      })`);
      if (
        resetCheck.stored !== null ||
        resetCheck.unrelated !== "alive" ||
        resetCheck.cssFont !== "13px" ||
        resetCheck.langAfterReset !== "en"
      ) {
        throw new Error(`S1 Reset Preferences verification failed: ${JSON.stringify(resetCheck)}`);
      }
      // Restore targetLocale when running under non-default locale (resetStoredPrefs intentionally resets locale to "en")
      if (targetLocale !== "en") {
        await cdp.evalJs(`(() => {
          const sel = document.querySelector('#modal-root [data-settings-locale="1"]');
          if (sel) {
            sel.value = ${JSON.stringify(targetLocale)};
            sel.dispatchEvent(new Event("change", { bubbles: true }));
          }
        })()`);
        await cdp.waitFor(
          `document.documentElement.lang === ${JSON.stringify(targetLocale)} &&
           localStorage.getItem("pve_panel_locale") === ${JSON.stringify(targetLocale)}`,
          `restore target locale=${targetLocale} after Settings Reset Preferences`,
          4000
        );
      }
      await cdp.evalJs(`localStorage.removeItem("qa_s1_keep_key")`);
      await cdp.closeAllModals();
      executedActions.push("s1-settings-modal-prefs-advisor-live-sync");
    }

    // =========================================================================
    // Step 2: Topbar Controls (Theme, Density, User Menu) & Tree Views
    // =========================================================================
    await cdp.clickSelector("#theme-toggle", "theme toggle light");
    await cdp.clickSelector("#theme-toggle", "theme toggle dark");
    await cdp.clickSelector("#density-toggle", "density compact");
    await cdp.clickSelector("#density-toggle", "density comfortable");
    await cdp.clickSelector("#user-menu-btn", "open user menu");
    await cdp.clickSelector("#user-menu-btn", "close user menu");
    executedActions.push("topbar-controls");

    // Tree views: Tag View, Pool View, Search, Checkbox multi-select
    await cdp.clickButtonByText(L.treeTag, "#left-pane", true);
    await sleep(140);
    const firstTagId = await cdp.evalJs(`(() => {
      const r = document.querySelector('#left-pane .tree-row[data-resource-id^="tag/"]');
      return r ? r.dataset.resourceId : null;
    })()`);
    if (firstTagId) {
      await selectTreeResource(firstTagId);
      visitedScreens.push(`tree/${firstTagId}`);
    }

    await cdp.clickButtonByText(L.treePool, "#left-pane", true);
    await sleep(140);
    const firstPoolId = await cdp.evalJs(`(() => {
      const r = document.querySelector('#left-pane .tree-row[data-resource-id^="pool/"]');
      return r ? r.dataset.resourceId : null;
    })()`);
    if (firstPoolId) {
      await selectTreeResource(firstPoolId);
      visitedScreens.push(`tree/${firstPoolId}`);
    }

    await cdp.clickButtonByText(L.treeServer, "#left-pane", true);
    await sleep(140);

    // Filter search & clear + checkbox selection bar
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#left-pane input[type="search"]');
      inp.value = "100";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await sleep(120);
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#left-pane input[type="search"]');
      inp.value = "";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await sleep(120);

    // W4-2: Checkboxes hidden by default -> Select mode toggle -> selection works -> toggle off hides unchecked
    await cdp.evalJs(`document.activeElement?.blur?.()`);
    await sleep(60);
    const defaultHiddenCheck = await cdp.evalJs(`(() => {
      const cbs = Array.from(document.querySelectorAll("#left-pane input.tree-check"));
      const visible = cbs.filter((cb) => cb.getClientRects().length > 0 && getComputedStyle(cb).display !== "none");
      return { total: cbs.length, visibleCount: visible.length };
    })()`);
    if (defaultHiddenCheck.total < 5 || defaultHiddenCheck.visibleCount !== 0) {
      throw new Error(`W4-2 tree checkboxes must be hidden by default: ${JSON.stringify(defaultHiddenCheck)}`);
    }

    await cdp.clickSelector("#left-pane button.tree-select-toggle", "W4-2 enable tree Select mode");
    const selectModeOnCheck = await cdp.evalJs(`(() => {
      const btn = document.querySelector("#left-pane button.tree-select-toggle");
      const checkableCbs = Array.from(document.querySelectorAll("#left-pane input.tree-check:not([hidden])"));
      const visibleCount = checkableCbs.filter((cb) => cb.getClientRects().length > 0).length;
      const dcCb = document.querySelector('#left-pane .tree-row[data-resource-id="datacenter"] input.tree-check');
      return {
        ariaPressed: btn?.getAttribute("aria-pressed"),
        hasClass: document.getElementById("left-pane")?.classList.contains("tree-select-mode"),
        checkableCount: checkableCbs.length,
        visibleCount,
        dcHidden: !dcCb || dcCb.getClientRects().length === 0,
      };
    })()`);
    if (
      selectModeOnCheck.ariaPressed !== "true" ||
      !selectModeOnCheck.hasClass ||
      selectModeOnCheck.visibleCount !== selectModeOnCheck.checkableCount ||
      !selectModeOnCheck.dcHidden
    ) {
      throw new Error(`W4-2 tree Select mode ON check failed: ${JSON.stringify(selectModeOnCheck)}`);
    }

    await cdp.evalJs(`(() => {
      const cb = document.querySelector('#left-pane .tree-row[data-resource-id="qemu/100"] input.tree-check');
      if (cb) cb.click();
    })()`);
    await cdp.waitFor(
      `!document.querySelector(".tree-selection-bar").hidden`,
      "tree selection bar visible"
    );

    // Toggle Select mode OFF -> checked qemu/100 stays visible, unchecked rows hide again
    await cdp.clickSelector("#left-pane button.tree-select-toggle", "W4-2 disable tree Select mode");
    await cdp.evalJs(`document.activeElement?.blur?.()`);
    await sleep(60);
    const selectModeOffWithChecked = await cdp.evalJs(`(() => {
      const btn = document.querySelector("#left-pane button.tree-select-toggle");
      const q100 = document.querySelector('#left-pane .tree-row[data-resource-id="qemu/100"] input.tree-check');
      const l200 = document.querySelector('#left-pane .tree-row[data-resource-id="lxc/200"] input.tree-check');
      return {
        ariaPressed: btn?.getAttribute("aria-pressed"),
        q100Visible: Boolean(q100 && q100.getClientRects().length > 0),
        l200Hidden: Boolean(l200 && l200.getClientRects().length === 0),
      };
    })()`);
    if (
      selectModeOffWithChecked.ariaPressed !== "false" ||
      !selectModeOffWithChecked.q100Visible ||
      !selectModeOffWithChecked.l200Hidden
    ) {
      throw new Error(`W4-2 tree Select mode OFF check failed: ${JSON.stringify(selectModeOffWithChecked)}`);
    }

    await cdp.clickButtonByText("Clear", ".tree-selection-bar", true);
    await cdp.evalJs(`document.activeElement?.blur?.()`);
    await sleep(60);
    const afterClearHidden = await cdp.evalJs(`(() => {
      const visible = Array.from(document.querySelectorAll("#left-pane input.tree-check")).filter(
        (cb) => cb.getClientRects().length > 0
      );
      return visible.length;
    })()`);
    if (afterClearHidden !== 0) {
      throw new Error(`W4-2 tree checkboxes must hide after Clear selection, found ${afterClearHidden} visible`);
    }

    // Wave 2 U7 + Wave 4 W4-2: Verify 58px aligned right-rail CPU/RAM micro-bars & surgical SSE updates
    const treeMeterCheck = await cdp.evalJs(`(() => {
      const ids = ["node/pve-01", "qemu/100", "lxc/200"];
      window.__qaTreeRowRef = document.querySelector('#left-pane .tree-row[data-id="qemu/100"]');
      window.__qaSnapVerBefore = window.__pvePanelPerf?.getPerfStats?.()?.snapshotVersion || 0;
      return ids.map((id) => {
        const row = document.querySelector('#left-pane .tree-row[data-id="' + id + '"]');
        const meters = row ? row.querySelector(".tree-meters") : null;
        const mRect = meters ? meters.getBoundingClientRect() : null;
        const fillEls = meters ? Array.from(meters.querySelectorAll(".tree-meter-fill")) : [];
        const colored = fillEls.every((f) =>
          f.classList.contains("ok") || f.classList.contains("warn") || f.classList.contains("err")
        );
        return {
          id,
          hasRow: Boolean(row),
          visibleMeters: Boolean(meters && !meters.hidden),
          width: mRect ? Math.round(mRect.width * 10) / 10 : 0,
          right: mRect ? Math.round(mRect.right * 10) / 10 : 0,
          fills: fillEls.length,
          colored,
        };
      });
    })()`);
    for (const item of treeMeterCheck) {
      if (
        !item.hasRow ||
        !item.visibleMeters ||
        item.fills !== 2 ||
        !item.colored ||
        Math.abs(item.width - 58) > 1.5
      ) {
        throw new Error(`U7/W4-2 tree 58px micro-meters check failed: ${JSON.stringify(item)}`);
      }
    }
    const meterRights = treeMeterCheck.map((i) => i.right);
    if (Math.max(...meterRights) - Math.min(...meterRights) > 1) {
      throw new Error(`W4-2 tree micro-meters right rail misaligned across depths: ${JSON.stringify(treeMeterCheck)}`);
    }
    await cdp.waitFor(
      `(window.__pvePanelPerf?.getPerfStats?.()?.snapshotVersion || 0) > window.__qaSnapVerBefore`,
      "U7 SSE telemetry tick advanced snapshotVersion",
      8000
    );
    const treeSurgicalOk = await cdp.evalJs(
      `document.querySelector('#left-pane .tree-row[data-id="qemu/100"]') === window.__qaTreeRowRef`
    );
    if (!treeSurgicalOk) {
      throw new Error("U7 tree micro-bars failed surgical in-place reconciliation (DOM row recreated on SSE tick)");
    }
    executedActions.push("tree-views-selection-and-u7-microbars");

    // =========================================================================
    // Step 3: Datacenter Context (ALL 10 Tabs + Sub-Tabs + Modals + XSS + Token)
    // =========================================================================
    await selectTreeResource("datacenter");
    await visitAllWorkspaceTabs("datacenter", async (tabId) => {
      if (tabId === "matrix") {
        // Wave 3 W3-1: Verify Basalt 3D Prism Datacenter Matrix end-to-end
        await cdp.waitFor(
          `Boolean(document.querySelector("#workspace canvas.prism-canvas")) &&
           (window.__pvePanelDiagnostics?.()?.prism3d?.activeInstances || 0) === 1 &&
           (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.nodeCount || 0) === 2 &&
           (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.prismCount || 0) >= 12`,
          "W3-1 Basalt 3D Prism Matrix canvas mounted with 2 node islands and >=12 prisms",
          10000
        );

        // Switch across all 4 metric modes
        for (const mode of ["cpu", "memory", "io", "allocated"]) {
          await cdp.clickSelector(
            `#workspace button[data-prism-metric="${mode}"]`,
            `W3-1 metric mode ${mode}`
          );
          await sleep(100);
          const activeMode = await cdp.evalJs(
            `window.__pvePanelDiagnostics().prism3d.instances[0]?.metricMode`
          );
          if (activeMode !== mode) {
            throw new Error(`W3-1 metric mode switch failed: expected ${mode}, got ${activeMode}`);
          }
        }

        // Trigger Demo Migration/Backup Pulse -> glowing parabolic arcs & active RAF
        await cdp.clickSelector(
          '#workspace button[data-prism-action="demo-pulse"]',
          "W3-1 trigger Demo Migration/Backup Pulse"
        );
        await cdp.waitFor(
          `(window.__pvePanelDiagnostics().prism3d.instances[0]?.activeArcCount || 0) >= 2 &&
           window.__pvePanelDiagnostics().prism3d.rafActive === true`,
          "W3-1 Demo Pulse activated >=2 3D particle arcs & RAF loop",
          6000
        );

        // Hover over VM 100 prism -> verify floating HUD telemetry card
        const hoverRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const diag = window.__pvePanelDiagnostics().prism3d.instances[0];
          const p100 = diag.projectedPrisms.find((p) => p.id === "qemu/100");
          if (!p100) return { ok: false, reason: "missing qemu/100" };
          canvas.dispatchEvent(new PointerEvent("pointermove", {
            pointerId: 1,
            pointerType: "mouse",
            clientX: rect.left + p100.topCenterX,
            clientY: rect.top + p100.topCenterY,
            bubbles: true,
          }));
          const hud = document.querySelector('#workspace [data-prism-hud="1"]');
          return {
            ok: Boolean(hud && !hud.hidden && (hud.textContent || "").includes("k8s-cp-01")),
            hudText: hud?.textContent || "",
          };
        })()`);
        if (!hoverRes.ok) {
          throw new Error(`W3-1 hover HUD check failed: ${JSON.stringify(hoverRes)}`);
        }

        // Click LXC 200 prism -> verify Quick Inspector + all quick action buttons + Open Floating PiP Console
        const clickRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const diag = window.__pvePanelDiagnostics().prism3d.instances[0];
          const p200 = diag.projectedPrisms.find((p) => p.id === "lxc/200");
          if (!p200) return { ok: false, reason: "missing lxc/200" };
          const cx = rect.left + p200.topCenterX;
          const cy = rect.top + p200.topCenterY;
          canvas.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 2, button: 0, pointerType: "mouse", clientX: cx, clientY: cy, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointerup", { pointerId: 2, button: 0, pointerType: "mouse", clientX: cx, clientY: cy, bubbles: true }));
          const insp = document.querySelector('#workspace [data-prism-inspector="1"]');
          const hasPower = Boolean(insp?.querySelector('[data-prism-inspector-action="power"]'));
          const hasJump = Boolean(insp?.querySelector('[data-prism-inspector-action="jump"]'));
          const hasPip = Boolean(insp?.querySelector('[data-prism-inspector-action="pip"]'));
          const hasMigrate = Boolean(insp?.querySelector('[data-prism-inspector-action="migrate"]'));
          return {
            ok: Boolean(
              insp &&
              !insp.hidden &&
              (insp.textContent || "").includes("edge-proxy") &&
              hasPower &&
              hasJump &&
              hasPip &&
              hasMigrate
            ),
            hasPower,
            hasJump,
            hasPip,
            hasMigrate,
            inspText: insp?.textContent || "",
          };
        })()`);
        if (!clickRes.ok) {
          throw new Error(`W3-1 click Quick Inspector failed: ${JSON.stringify(clickRes)}`);
        }

        // Launch Floating PiP Console directly from Quick Inspector, then close it cleanly
        await cdp.clickSelector(
          '#workspace [data-prism-inspector-action="pip"]',
          "W3-1 open Floating PiP Console from 3D Quick Inspector"
        );
        await cdp.waitFor(
          `Boolean(document.querySelector("#pip-console-root .pip-window .xterm"))`,
          "W3-1 Floating PiP Console opened over 3D Matrix",
          10000
        );
        await cdp.clickSelector(
          '#pip-console-root [data-pip-action="close"]',
          "W3-1 close Floating PiP Console"
        );
        await sleep(160);

        // 3D Drag-to-Migrate: drag VM 100 from pve-01 onto pve-02 Basalt Island -> opens Migrate Modal with What-If
        const dragRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const diag = window.__pvePanelDiagnostics().prism3d.instances[0];
          const p100 = diag.projectedPrisms.find((p) => p.id === "qemu/100");
          const isl2 = diag.projectedIslands.find((i) => i.node === "pve-02");
          if (!p100 || !isl2) return { ok: false, reason: "missing qemu/100 or pve-02" };
          const sx = rect.left + p100.topCenterX;
          const sy = rect.top + p100.topCenterY;
          const tx = rect.left + isl2.screenX;
          const ty = rect.top + isl2.screenY;
          canvas.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 3, button: 0, pointerType: "mouse", clientX: sx, clientY: sy, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointermove", { pointerId: 3, button: 0, pointerType: "mouse", clientX: (sx + tx) * 0.5, clientY: (sy + ty) * 0.5, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointermove", { pointerId: 3, button: 0, pointerType: "mouse", clientX: tx, clientY: ty, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointerup", { pointerId: 3, button: 0, pointerType: "mouse", clientX: tx, clientY: ty, bubbles: true }));
          return { ok: true };
        })()`);
        if (!dragRes.ok) {
          throw new Error(`W3-1 3D Drag-to-Migrate dispatch failed: ${JSON.stringify(dragRes)}`);
        }
        await cdp.waitFor(
          `Boolean(document.querySelector("#modal-root .modal-dialog")) &&
           (document.querySelector("#modal-root .modal-dialog")?.textContent || "").includes("Migrate QEMU 100") &&
           Boolean(document.querySelector("#modal-root .whatif-panel")) &&
           (document.querySelector("#modal-root select")?.value || "") === "pve-02"`,
          "W3-1 3D Drag-to-Migrate opened Migrate Wizard pre-populated with VM 100 -> pve-02 + What-If",
          8000
        );
        await cdp.closeAllModals();

        // v0.2.0 G1: Verify Living Stellar Cosmos default lens, reactor suns, moonlets, asteroids & storage arcs
        const cosmosInit = await cdp.evalJs(`(() => {
          const inst = window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0] || null;
          return {
            lens: inst?.lens || "",
            rendererBackend: inst?.rendererBackend || "",
            reactorSunCount: inst?.reactorSunCount || 0,
            storageArcCount: inst?.storageArcCount || 0,
            moonletCount: inst?.moonletCount || 0,
            asteroidCount: inst?.asteroidCount || 0,
            hasStageCosmosClass: Boolean(document.querySelector("#workspace .prism-stage.is-lens-cosmos")),
          };
        })()`);
        if (
          cosmosInit.lens !== "cosmos" ||
          !["webgl2", "canvas2d"].includes(cosmosInit.rendererBackend) ||
          cosmosInit.reactorSunCount !== 2 ||
          cosmosInit.storageArcCount < 1 ||
          cosmosInit.asteroidCount < 1 ||
          !cosmosInit.hasStageCosmosClass
        ) {
          throw new Error(`v0.2.0 Stellar Cosmos default lens init failed: ${JSON.stringify(cosmosInit)}`);
        }

        // Fit Scene & v0.2.0 Camera / Right-Drag Pan / Stationary Radial Menu / Zoom-to-Cursor / Fly-To Lock / HUD / Fullscreen / Lens Switch
        await cdp.clickSelector('#workspace button[data-prism-action="fit"]', "W3-1 Fit Scene");
        await sleep(160);

        // 1. Right-drag pan suppresses contextmenu AND does NOT open radial actions menu
        const rightDragRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const before = window.__pvePanelDiagnostics().prism3d.instances[0].camera;
          const sx = rect.left + rect.width * 0.5;
          const sy = rect.top + rect.height * 0.5;
          canvas.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 21, button: 2, buttons: 2, pointerType: "mouse", clientX: sx, clientY: sy, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointermove", { pointerId: 21, button: 2, buttons: 2, pointerType: "mouse", clientX: sx + 84, clientY: sy + 36, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointerup", { pointerId: 21, button: 2, buttons: 0, pointerType: "mouse", clientX: sx + 84, clientY: sy + 36, bubbles: true }));
          const ctxEv = new MouseEvent("contextmenu", { button: 2, clientX: sx + 84, clientY: sy + 36, bubbles: true, cancelable: true });
          canvas.dispatchEvent(ctxEv);
          const afterInst = window.__pvePanelDiagnostics().prism3d.instances[0];
          const panDelta = Math.hypot(
            afterInst.camera.targetX - before.targetX,
            afterInst.camera.targetY - before.targetY,
            afterInst.camera.targetZ - before.targetZ
          );
          return {
            panDelta,
            contextMenuPrevented: ctxEv.defaultPrevented,
            radialMenuOpen: afterInst.radialMenuOpen,
          };
        })()`);
        if (
          !(rightDragRes.panDelta > 5) ||
          !rightDragRes.contextMenuPrevented ||
          rightDragRes.radialMenuOpen !== false
        ) {
          throw new Error(`v0.2.0 right-drag pan check failed: ${JSON.stringify(rightDragRes)}`);
        }

        // 2. Stationary right-click on VM 100 opens Radial Actions Menu and suppresses browser contextmenu
        await cdp.clickSelector('#workspace button[data-prism-action="fit"]', "v0.2.0 Fit before radial check");
        await sleep(140);
        const radialRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const diag = window.__pvePanelDiagnostics().prism3d.instances[0];
          const p100 = diag.projectedPrisms.find((p) => p.id === "qemu/100");
          if (!p100) return { ok: false, reason: "missing qemu/100" };
          const cx = rect.left + p100.topCenterX;
          const cy = rect.top + p100.topCenterY;
          canvas.dispatchEvent(new PointerEvent("pointerdown", { pointerId: 22, button: 2, buttons: 2, pointerType: "mouse", clientX: cx, clientY: cy, bubbles: true }));
          canvas.dispatchEvent(new PointerEvent("pointerup", { pointerId: 22, button: 2, buttons: 0, pointerType: "mouse", clientX: cx, clientY: cy, bubbles: true }));
          const ctxEv = new MouseEvent("contextmenu", { button: 2, clientX: cx, clientY: cy, bubbles: true, cancelable: true });
          canvas.dispatchEvent(ctxEv);
          const afterInst = window.__pvePanelDiagnostics().prism3d.instances[0];
          const radialEl = document.querySelector('#workspace [data-prism-radial="1"]');
          const actionCount = radialEl ? radialEl.querySelectorAll("button[data-prism-radial-action]").length : 0;
          return {
            ok: Boolean(ctxEv.defaultPrevented && afterInst.radialMenuOpen && radialEl && !radialEl.hidden && actionCount >= 4),
            contextMenuPrevented: ctxEv.defaultPrevented,
            radialMenuOpen: afterInst.radialMenuOpen,
            radialTargetId: afterInst.radialMenuTargetId,
            actionCount,
          };
        })()`);
        if (!radialRes.ok) {
          throw new Error(`v0.2.0 stationary right-click Radial Actions Menu failed: ${JSON.stringify(radialRes)}`);
        }
        await cdp.evalJs(`document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`);
        await sleep(80);
        const radialClosed = await cdp.evalJs(`window.__pvePanelDiagnostics().prism3d.instances[0].radialMenuOpen === false`);
        if (!radialClosed) {
          throw new Error("v0.2.0 Radial Actions Menu did not close on Escape");
        }

        // 3. Wheel zoom-to-cursor
        const zoomRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const before = window.__pvePanelDiagnostics().prism3d.instances[0].camera;
          canvas.dispatchEvent(new WheelEvent("wheel", {
            deltaY: -240,
            clientX: rect.left + rect.width * 0.78,
            clientY: rect.top + rect.height * 0.25,
            bubbles: true,
            cancelable: true,
          }));
          const after = window.__pvePanelDiagnostics().prism3d.instances[0].camera;
          return {
            beforeZoom: before.zoom,
            afterZoom: after.zoom,
            panShift: Math.hypot(after.panX - before.panX, after.panY - before.panY),
          };
        })()`);
        if (!(zoomRes.afterZoom > zoomRes.beforeZoom)) {
          throw new Error(`v0.2.0 wheel zoom-to-cursor failed: ${JSON.stringify(zoomRes)}`);
        }

        // 4. Double-click Fly-To target lock + Lock HUD + Escape unlock
        await cdp.clickSelector('#workspace button[data-prism-action="fit"]', "v0.2.0 Fit before Fly-To");
        await sleep(140);
        const flyRes = await cdp.evalJs(`(() => {
          const canvas = document.querySelector("#workspace canvas.prism-canvas");
          const rect = canvas.getBoundingClientRect();
          const diag = window.__pvePanelDiagnostics().prism3d.instances[0];
          const p100 = diag.projectedPrisms.find((p) => p.id === "qemu/100");
          if (!p100) return { ok: false, reason: "missing qemu/100" };
          canvas.dispatchEvent(new MouseEvent("dblclick", {
            clientX: rect.left + p100.topCenterX,
            clientY: rect.top + p100.topCenterY,
            bubbles: true,
          }));
          const afterInst = window.__pvePanelDiagnostics().prism3d.instances[0];
          const lockHud = document.querySelector('#workspace [data-prism-lock-hud="1"]');
          return {
            ok: Boolean(
              afterInst.flyToTargetId === "qemu/100" &&
              lockHud &&
              !lockHud.hidden &&
              (lockHud.textContent || "").includes("k8s-cp-01")
            ),
            flyToTargetId: afterInst.flyToTargetId,
            lockText: lockHud?.textContent || "",
          };
        })()`);
        if (!flyRes.ok) {
          throw new Error(`v0.2.0 double-click Fly-To target lock failed: ${JSON.stringify(flyRes)}`);
        }
        await cdp.evalJs(`document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`);
        await sleep(100);
        const unlockedOk = await cdp.evalJs(`(() => {
          const inst = window.__pvePanelDiagnostics().prism3d.instances[0];
          const lockHud = document.querySelector('#workspace [data-prism-lock-hud="1"]');
          return inst.flyToTargetId === null && Boolean(lockHud?.hidden);
        })()`);
        if (!unlockedOk) {
          throw new Error("v0.2.0 Escape did not unlock Fly-To target lock");
        }

        // 5. H HUD Toggle & Theater/Native Fullscreen Toggle
        const hudFsRes = await cdp.evalJs(`(() => {
          document.dispatchEvent(new KeyboardEvent("keydown", { key: "h", bubbles: true }));
          const hiddenState = window.__pvePanelDiagnostics().prism3d.instances[0].hudVisible;
          const hasHiddenClass = Boolean(document.querySelector("#workspace .prism-matrix-root.is-hud-hidden"));
          document.dispatchEvent(new KeyboardEvent("keydown", { key: "h", bubbles: true }));
          const restoredState = window.__pvePanelDiagnostics().prism3d.instances[0].hudVisible;
          return { hiddenState, hasHiddenClass, restoredState };
        })()`);
        if (hudFsRes.hiddenState !== false || !hudFsRes.hasHiddenClass || hudFsRes.restoredState !== true) {
          throw new Error(`v0.2.0 H HUD toggle failed: ${JSON.stringify(hudFsRes)}`);
        }

        await cdp.clickSelector('#workspace button[data-prism-action="fullscreen"]', "v0.2.0 enter Fullscreen");
        await sleep(120);
        const fsEntered = await cdp.evalJs(`window.__pvePanelDiagnostics().prism3d.instances[0].fullscreen === true`);
        if (!fsEntered) {
          throw new Error("v0.2.0 Fullscreen toggle did not enter native or theater fullscreen");
        }
        await cdp.clickSelector('#workspace button[data-prism-action="fullscreen"]', "v0.2.0 exit Fullscreen");
        await sleep(120);
        const fsExited = await cdp.evalJs(`window.__pvePanelDiagnostics().prism3d.instances[0].fullscreen === false`);
        if (!fsExited) {
          throw new Error("v0.2.0 Fullscreen toggle did not exit cleanly");
        }

        // 6. Stellar Cosmos <-> Basalt Cyber-Grid Lens Switcher
        await cdp.clickSelector('#workspace button[data-prism-lens="basalt"]', "v0.2.0 switch to Basalt Cyber-Grid lens");
        await sleep(120);
        const basaltOk = await cdp.evalJs(`
          window.__pvePanelDiagnostics().prism3d.instances[0].lens === "basalt" &&
          Boolean(document.querySelector("#workspace .prism-stage.is-lens-basalt"))
        `);
        if (!basaltOk) {
          throw new Error("v0.2.0 switch to Basalt Cyber-Grid lens failed");
        }
        await cdp.clickSelector('#workspace button[data-prism-lens="cosmos"]', "v0.2.0 switch back to Stellar Cosmos lens");
        await sleep(120);
        const cosmosBackOk = await cdp.evalJs(`
          window.__pvePanelDiagnostics().prism3d.instances[0].lens === "cosmos" &&
          Boolean(document.querySelector("#workspace .prism-stage.is-lens-cosmos"))
        `);
        if (!cosmosBackOk) {
          throw new Error("v0.2.0 switch back to Stellar Cosmos lens failed");
        }

        await cdp.clickSelector('#workspace button[data-prism-action="fit"]', "v0.2.0 Fit before sleep check");
        await cdp.clickSelector('#workspace button[data-prism-action="autorotate"]', "W3-1 enable Auto-Rotate");
        await cdp.clickSelector('#workspace button[data-prism-action="autorotate"]', "W3-1 disable Auto-Rotate");

        // Verify dirty-threshold sleep when Energy Arcs & Auto-Rotate are off
        await cdp.clickSelector('#workspace button[data-prism-action="particles"]', "W3-1 pause Energy Arcs for sleep check");
        await cdp.waitFor(
          `window.__pvePanelDiagnostics().prism3d.rafActive === false &&
           window.__pvePanelDiagnostics().prism3d.instances[0]?.sleeping === true`,
          "W3-1 dirty-threshold sleep stopped RAF when idle & settled",
          6000
        );
        await cdp.clickSelector('#workspace button[data-prism-action="particles"]', "W3-1 re-enable Energy Arcs");

        executedActions.push("w3-1-basalt-3d-matrix-hud-pip-drag-migrate-and-sleep");
        executedActions.push("v020-stellar-cosmos-lens-camera-radial-flyto-fullscreen-hud");
      } else if (tabId === "advisor") {
        // Immediately after switching away from Datacenter -> 3D Matrix, assert rafActive === false!
        const afterLeave = await cdp.evalJs(`window.__pvePanelDiagnostics().prism3d`);
        if (afterLeave.rafActive !== false || afterLeave.activeInstances !== 0) {
          throw new Error(`W3-1 RAF lifecycle violation after leaving 3D Matrix: ${JSON.stringify(afterLeave)}`);
        }
        executedActions.push("w3-1-raf-stopped-on-navigate-away");
      } else if (tabId === "storage") {
        if (await cdp.tryClickButtonByText("Add Storage", "#workspace")) {
          await cdp.closeAllModals();
        }
      } else if (tabId === "backup" || tabId === "ha" || tabId === "sdn") {
        await visitDcSubTabs(`datacenter/${tabId}`);
      } else if (tabId === "topology") {
        // Wave 2 U1: Verify Cluster Network & SDN SVG Topology Map across all 5 layers
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-layer="nic"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-layer="bond"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-layer="bridge"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-layer="vlan"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-layer="guest"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg path.topo-edge-flow')) &&
           (Boolean(document.querySelector('#workspace svg.topo-svg path.topo-edge-flow.is-flowing')) ||
            window.matchMedia("(prefers-reduced-motion: reduce)").matches)`,
          "U1 Cluster SVG Topology rendered all 5 layers + flow lines",
          20000
        );
        const topoCheck = await cdp.evalJs(`(() => {
          const guestNode = document.querySelector('#workspace svg.topo-svg g.topo-node[data-node-id="guest:qemu/100"]');
          if (!guestNode) return { ok: false, reason: "missing guest:qemu/100" };
          guestNode.dispatchEvent(new MouseEvent("mouseenter", { bubbles: true }));
          const highlightedCount = document.querySelectorAll("#workspace svg.topo-svg .is-highlighted").length;
          guestNode.dispatchEvent(new MouseEvent("mouseleave", { bubbles: true }));
          guestNode.dispatchEvent(new MouseEvent("click", { bubbles: true }));
          const inspectorOpen = Boolean(document.querySelector('#workspace [data-topo-inspector]:not([hidden])'));
          const inspectorText = document.querySelector('#workspace [data-topo-inspector]')?.textContent || "";
          return { ok: highlightedCount >= 5 && inspectorOpen && inspectorText.includes("k8s-cp-01"), highlightedCount, inspectorOpen };
        })()`);
        if (!topoCheck.ok) {
          throw new Error(`U1 Cluster Topology hover/inspector failed: ${JSON.stringify(topoCheck)}`);
        }
        await cdp.clickButtonByText("Fit to Screen", "#workspace", true);
        await cdp.clickSelector('#workspace button[data-topo-node-filter="pve-01"]', "filter topology pve-01");
        await sleep(160);
        await cdp.clickSelector('#workspace button[data-topo-node-filter="all"]', "filter topology all");
        await sleep(160);
        executedActions.push("u1-cluster-topology-svg");
      } else if (tabId === "firewall") {
        // Wave 3 W3-3: Verify Datacenter Firewall Packet Tracer mounted, dry-run presets & verdicts
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace .fwsim-card[data-fw-sim-scope="datacenter"]'))`,
          "W3-3 Datacenter Firewall Packet Tracer mounted",
          8000
        );
        await cdp.evalJs(`(() => {
          const cb = document.querySelector('#workspace .fwsim-card input[name="fwsim_assume_enabled"]');
          if (cb && !cb.checked) cb.click();
        })()`);
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="ssh"]', "W3-3 DC SSH preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "ACCEPT" &&
           document.querySelectorAll('#workspace .fwsim-pipeline .fwsim-hop').length >= 4`,
          "W3-3 DC Packet Tracer SSH preset rendered ACCEPT & evaluation hops",
          8000
        );
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="rdp"]', "W3-3 DC RDP preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "REJECT" &&
           Boolean(document.querySelector('#workspace [data-fw-quick-allow="1"]'))`,
          "W3-3 DC Packet Tracer RDP preset rendered REJECT & Quick-Create Allow Rule",
          8000
        );
        executedActions.push("w3-3-datacenter-packet-tracer");

        await visitDcSubTabs("datacenter/firewall");
        // Switch to Aliases & inject XSS probe in comment
        await cdp.clickButtonByText("Aliases", ".dc-subtabs", false);
        await sleep(160);
        if (await cdp.tryClickButtonByText("Alias", "#workspace")) {
          await cdp.evalJs(`(() => {
            const dlg = document.querySelector("#modal-root .modal-dialog");
            if (!dlg) return;
            const setVal = (name, val) => {
              const inp = dlg.querySelector('[name="' + name + '"]');
              if (inp) {
                inp.value = val;
                inp.dispatchEvent(new Event("input", { bubbles: true }));
              }
            };
            setVal("name", "qa11-xss-alias");
            setVal("cidr", "10.99.11.0/24");
            setVal("comment", '<img src=x onerror="window.__xss=\\'fw_alias\\'"><svg onload="window.__xss=\\'fw_svg\\'">');
          })()`);
          await cdp.tryClickButtonByText("Create", "#modal-root");
          await sleep(250);
          await assertNoXss("firewall-alias");
          executedActions.push("firewall-alias-xss-probe");
        }
      } else if (tabId === "access") {
        await visitDcSubTabs("datacenter/access");
        // Switch to API Tokens, create one-time token, verify secret scrubbed on modal close
        await cdp.clickButtonByText("API Tokens", ".dc-subtabs", false);
        await sleep(180);
        if (await cdp.tryClickButtonByText("Create", "#workspace")) {
          await cdp.evalJs(`(() => {
            const dlg = document.querySelector("#modal-root .modal-dialog");
            if (!dlg) return;
            const tid = dlg.querySelector('[name="tokenid"]');
            if (tid) {
              tid.value = "qa11browser";
              tid.dispatchEvent(new Event("input", { bubbles: true }));
            }
            const cmt = dlg.querySelector('[name="comment"]');
            if (cmt) {
              cmt.value = "Browser QA one-time token";
              cmt.dispatchEvent(new Event("input", { bubbles: true }));
            }
          })()`);
          await cdp.tryClickButtonByText("Create", "#modal-root");
          await sleep(300);
          const oneTimeSecret = await cdp.evalJs(`(() => {
            const el = document.querySelector("#modal-root .modal-dialog code, #modal-root .modal-dialog input[readonly], #modal-root .modal-dialog .mono");
            return el ? (el.value || el.textContent || "").trim() : "";
          })()`);
          await cdp.closeAllModals();
          if (oneTimeSecret && oneTimeSecret.length >= 24) {
            const stillInDom = await cdp.evalJs(
              `document.body.textContent.includes(${JSON.stringify(oneTimeSecret)})`
            );
            if (stillInDom) {
              throw new Error("One-time API token secret was not scrubbed from DOM on modal close");
            }
          }
          executedActions.push("api-token-onetime-scrub");
        }

        // Stage M1: Switch to MCP Keys sub-tab, create operator key, verify one-time pvep_ secret scrubbed on close, then revoke
        await cdp.clickButtonByText("MCP Keys", ".dc-subtabs", false);
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace [data-mcp-tokens-panel="1"]'))`,
          "M1 MCP Keys panel rendered in Datacenter Access Control",
          6000
        );
        await cdp.clickButtonByText("+ Create MCP Key", "#workspace", true);
        await cdp.waitFor(
          `Boolean(document.querySelector('#modal-root [data-mcp-create-modal="1"]'))`,
          "M1 Create MCP Key modal visible",
          5000
        );
        await cdp.evalJs(`(() => {
          const root = document.querySelector('#modal-root [data-mcp-create-modal="1"]');
          const nameInp = root.querySelector('input[name="name"]');
          const scopeSel = root.querySelector('select[name="scope"]');
          if (nameInp) {
            nameInp.value = "qa-mcp-op";
            nameInp.dispatchEvent(new Event("input", { bubbles: true }));
          }
          if (scopeSel) {
            scopeSel.value = "operator";
            scopeSel.dispatchEvent(new Event("change", { bubbles: true }));
          }
        })()`);
        await cdp.clickButtonByText("Generate MCP Key", "#modal-root", true);
        await cdp.waitFor(
          `Boolean(document.querySelector('#modal-root [data-mcp-one-time-secret="1"]'))`,
          "M1 one-time MCP token modal visible",
          6000
        );
        const mcpOneTimeSecret = await cdp.evalJs(`(() => {
          const el = document.querySelector('#modal-root [data-mcp-one-time-secret="1"]');
          return el ? (el.textContent || "").trim() : "";
        })()`);
        if (!mcpOneTimeSecret.startsWith("pvep_") || mcpOneTimeSecret.length !== 57) {
          throw new Error(
            `M1 expected 57-char pvep_ one-time MCP token, got length=${mcpOneTimeSecret.length}`
          );
        }
        await cdp.closeAllModals();
        const mcpSecretStillInDom = await cdp.evalJs(
          `document.body.textContent.includes(${JSON.stringify(mcpOneTimeSecret)})`
        );
        if (mcpSecretStillInDom) {
          throw new Error("M1 one-time MCP API key secret was not scrubbed from DOM on modal close");
        }
        // Select created row and revoke it via toolbar button
        await cdp.evalJs(`(() => {
          const rows = Array.from(document.querySelectorAll('#workspace [data-mcp-tokens-panel="1"] tbody tr'));
          const match = rows.find((tr) => (tr.textContent || "").includes("qa-mcp-op"));
          const cb = match?.querySelector('input[type="checkbox"]');
          if (cb && !cb.checked) cb.click();
        })()`);
        await sleep(120);
        await cdp.clickButtonByText("Revoke", "#workspace", true);
        await cdp.waitFor(
          `Boolean(document.querySelector("#modal-root .modal-dialog"))`,
          "M1 revoke MCP key confirm modal visible",
          5000
        );
        await cdp.clickButtonByText("Revoke Key", "#modal-root", true);
        await cdp.waitFor(
          `(() => {
            const rows = Array.from(document.querySelectorAll('#workspace [data-mcp-tokens-panel="1"] tbody tr'));
            const match = rows.find((tr) => (tr.textContent || "").includes("qa-mcp-op"));
            return Boolean(match && (match.textContent || "").includes("Revoked"));
          })()`,
          "M1 MCP key marked Revoked in table",
          6000
        );
        await assertNoXss("m1-mcp-keys-ui");
        executedActions.push("m1-mcp-key-onetime-scrub-and-revoke");
      } else if (tabId === "notifications") {
        await visitDcSubTabs("datacenter/notifications");
      }
    });

    // =========================================================================
    // Step 4: Node pve-01 Context (ALL 13 Tabs + Sub-Tabs + Modals + Shell)
    // =========================================================================
    await selectTreeResource("node/pve-01");
    await verifyWorkspaceHeaderButtons("1366x768-node");
    await visitAllWorkspaceTabs("node/pve-01", async (tabId) => {
      if (tabId === "summary") {
        // Stage R3 (§6.1): Verify Node pve-01 host thermal °C (ok <70°C) & wattage W badges + channel breakdown
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace [data-node-sensor-temp="1"]')) &&
           Boolean(document.querySelector('#workspace [data-node-sensor-power="1"]'))`,
          "R3 Node pve-01 thermal & wattage sensor badges rendered",
          8000
        );
        const pve01Sensors = await cdp.evalJs(`(() => {
          const tempEl = document.querySelector('#workspace [data-node-sensor-temp="1"]');
          const powerEl = document.querySelector('#workspace [data-node-sensor-power="1"]');
          const detailsEl = document.querySelector('#workspace [data-node-sensors-breakdown="1"]');
          const summaryText = (detailsEl?.querySelector("summary")?.textContent || "").trim();
          if (detailsEl) detailsEl.open = true;
          const chips = Array.from(detailsEl?.querySelectorAll(".node-sensor-chip") || []).map((c) =>
            (c.textContent || "").trim()
          );
          return {
            tempVariant: tempEl?.dataset?.sensorVariant || "",
            tempHasOk: Boolean(tempEl?.classList?.contains("badge-ok")),
            tempText: (tempEl?.textContent || "").trim(),
            tempTitle: tempEl?.title || "",
            powerHasInfo: Boolean(powerEl?.classList?.contains("badge-info")),
            powerText: (powerEl?.textContent || "").trim(),
            detailsHidden: Boolean(detailsEl?.hidden),
            summaryText,
            chipCount: chips.length,
            chips,
          };
        })()`);
        if (
          pve01Sensors.tempVariant !== "ok" ||
          !pve01Sensors.tempHasOk ||
          pve01Sensors.tempText !== `${L.sensorTempPrefix} 58.5°C` ||
          !pve01Sensors.tempTitle.includes("Package id 0: 58.5°C") ||
          !pve01Sensors.tempTitle.includes("package-0: 48.7 W") ||
          !pve01Sensors.powerHasInfo ||
          pve01Sensors.powerText !== `${L.sensorPowerPrefix} 64.2 W` ||
          pve01Sensors.detailsHidden ||
          pve01Sensors.summaryText !== `${L.sensorDetailsPrefix}5)` ||
          pve01Sensors.chipCount !== 5
        ) {
          throw new Error(`R3 Node pve-01 sensor badges check failed: ${JSON.stringify(pve01Sensors)}`);
        }
        await checkOverflow("r3-node-sensors-pve01-1366", "1366x768");
        await cdp.evalJs(`(() => {
          const d = document.querySelector('#workspace [data-node-sensors-breakdown="1"]');
          if (d) d.open = false;
        })()`);

        // Wave 2 U7: Verify synced crosshair hover across all 4 Node RRD charts + leave + blur
        await cdp.waitFor(
          `document.querySelectorAll('#workspace canvas[data-sync-group^="node-rrd-"]').length === 4`,
          "4 synced Node RRD charts mounted",
          8000
        );
        const nodeSyncRes = await cdp.evalJs(`(async () => {
          const canvases = Array.from(document.querySelectorAll('#workspace canvas[data-sync-group^="node-rrd-"]'));
          const first = canvases[0];
          const r = first.getBoundingClientRect();
          first.dispatchEvent(new MouseEvent("mousemove", { clientX: r.left + r.width * 0.55, clientY: r.top + r.height * 0.5, bubbles: true }));
          await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)));
          const visibleOnHover = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          first.dispatchEvent(new MouseEvent("mouseleave", { bubbles: true }));
          await new Promise((res) => requestAnimationFrame(res));
          const visibleAfterLeave = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          first.dispatchEvent(new MouseEvent("mousemove", { clientX: r.left + r.width * 0.4, clientY: r.top + r.height * 0.5, bubbles: true }));
          await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)));
          window.dispatchEvent(new Event("blur"));
          await new Promise((res) => requestAnimationFrame(res));
          const visibleAfterBlur = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          return { count: canvases.length, visibleOnHover, visibleAfterLeave, visibleAfterBlur };
        })()`);
        if (
          nodeSyncRes.visibleOnHover !== 4 ||
          nodeSyncRes.visibleAfterLeave !== 0 ||
          nodeSyncRes.visibleAfterBlur !== 0
        ) {
          throw new Error(`U7 Node synced chart crosshair failed: ${JSON.stringify(nodeSyncRes)}`);
        }
        executedActions.push("u7-node-synced-charts");

        // Wave 3 W3-1: Verify Node Summary 3D mini-toggle mounts compact node preview & stops RAF on collapse
        await cdp.clickSelector('#workspace button[data-node-prism-toggle="1"]', "W3-1 open Node Summary 3D preview");
        await cdp.waitFor(
          `Boolean(document.querySelector("#workspace .node-prism-host canvas.prism-canvas")) &&
           window.__pvePanelDiagnostics().prism3d.activeInstances === 1 &&
           window.__pvePanelDiagnostics().prism3d.instances[0]?.nodeCount === 1`,
          "W3-1 Node Summary compact 3D preview rendered pve-01 island",
          8000
        );
        await cdp.clickSelector('#workspace button[data-node-prism-toggle="1"]', "W3-1 hide Node Summary 3D preview");
        await sleep(100);
        const nodePrismOff = await cdp.evalJs(`window.__pvePanelDiagnostics().prism3d`);
        if (nodePrismOff.rafActive !== false || nodePrismOff.activeInstances !== 0) {
          throw new Error(`W3-1 Node Summary 3D toggle off leaked RAF: ${JSON.stringify(nodePrismOff)}`);
        }
        executedActions.push("w3-1-node-summary-3d-toggle");
      } else if (tabId === "shell") {
        await cdp.waitFor(
          `Boolean(document.querySelector("#workspace .xterm")) &&
           (document.querySelector("#workspace .xterm-rows")?.textContent || "").includes("root@pve-01")`,
          "Node Shell xterm.js connected with prompt",
          10000
        );
        executedActions.push("node-shell-xterm");
      } else if (tabId === "system") {
        for (const sub of ["Services", "Journal / Syslog", "DNS, Time & Hostname", "/etc/hosts"]) {
          await cdp.tryClickButtonByText(sub, "#workspace", true);
          await sleep(160);
          visitedScreens.push(`node/pve-01/system:${sub}`);
        }
      } else if (tabId === "network") {
        if (await cdp.tryClickButtonByText("Bridge", "#workspace")) {
          await cdp.closeAllModals();
        }
        // Wave 2 U1: Switch to Node -> Network -> Topology Map and verify node SVG edges, hover & inspector
        await cdp.clickSelector('#workspace button[data-node-net-subtab="topology"]', "node network topology subtab");
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-node-id="bond:pve-01:bond0"]')) &&
           Boolean(document.querySelector('#workspace svg.topo-svg g.topo-node[data-node-id="bridge:pve-01:vmbr0"]')) &&
           document.querySelectorAll('#workspace svg.topo-svg g.topo-edge').length >= 4`,
          "U1 Node pve-01 SVG Topology rendered nodes & edges",
          10000
        );
        const nodeTopoRes = await cdp.evalJs(`(() => {
          const bondNode = document.querySelector('#workspace svg.topo-svg g.topo-node[data-node-id="bond:pve-01:bond0"]');
          bondNode.dispatchEvent(new MouseEvent("mouseenter", { bubbles: true }));
          const highlighted = document.querySelectorAll("#workspace svg.topo-svg .is-highlighted").length;
          bondNode.dispatchEvent(new MouseEvent("mouseleave", { bubbles: true }));
          bondNode.dispatchEvent(new MouseEvent("click", { bubbles: true }));
          const insp = document.querySelector('#workspace [data-topo-inspector]:not([hidden])');
          return {
            ok: highlighted >= 3 && Boolean(insp && (insp.textContent || "").includes("802.3ad")),
            highlighted,
          };
        })()`);
        if (!nodeTopoRes.ok) {
          throw new Error(`U1 Node pve-01 Topology hover/inspector failed: ${JSON.stringify(nodeTopoRes)}`);
        }
        visitedScreens.push("node/pve-01/network:Topology Map");
        await checkOverflow("node/pve-01/network:Topology", "1366x768");
        await cdp.clickSelector('#workspace button[data-node-net-subtab="interfaces"]', "node network interfaces subtab");
        await sleep(160);
        executedActions.push("u1-node-topology-svg");
      } else if (tabId === "disks") {
        for (const sub of ["Physical Disks", "ZFS Pools", "LVM", "LVM-Thin", "Directory", "Ceph"]) {
          await cdp.tryClickButtonByText(sub, "#workspace", true);
          await sleep(160);
          visitedScreens.push(`node/pve-01/disks:${sub}`);
          if (sub === "Physical Disks") {
            if (await cdp.tryClickButtonByText("SMART", "#workspace")) {
              await sleep(200);
              await cdp.closeAllModals();
            }
          }
        }
      } else if (tabId === "apt") {
        // Trigger 1-Click APT Repo Switcher save if present
        if (await cdp.tryClickButtonByText("Save Repo", "#workspace")) {
          await sleep(250);
          executedActions.push("apt-repo-switcher");
        }
      } else if (tabId === "firewall") {
        // Wave 3 W3-3: Node Firewall Packet Tracer -> PVE :8006 management_bypass ACCEPT
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace .fwsim-card[data-fw-sim-scope="node"]'))`,
          "W3-3 Node pve-01 Firewall Packet Tracer mounted",
          8000
        );
        await cdp.evalJs(`(() => {
          const cb = document.querySelector('#workspace .fwsim-card input[name="fwsim_assume_enabled"]');
          if (cb && !cb.checked) cb.click();
        })()`);
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="pve"]', "W3-3 Node PVE :8006 preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "ACCEPT" &&
           document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimReason === "management_bypass"`,
          "W3-3 Node Packet Tracer PVE :8006 rendered management_bypass ACCEPT",
          8000
        );
        executedActions.push("w3-3-node-packet-tracer");
      }
    });

    // =========================================================================
    // Step 5: QEMU VM 100 (ALL 11 Tabs + Notes XSS + noVNC + Serial + Snapshot)
    // =========================================================================
    await selectTreeResource("qemu/100");
    await verifyWorkspaceHeaderButtons("1366x768-guest");
    await visitAllWorkspaceTabs("qemu/100", async (tabId) => {
      if (tabId === "summary") {
        // Wave 2 U7: Verify 4 synced Guest RRD charts (CPU, Memory, Network I/O, Disk I/O)
        await cdp.waitFor(
          `document.querySelectorAll('#workspace canvas[data-sync-group^="guest-rrd-"]').length === 4`,
          "4 synced Guest RRD charts mounted",
          8000
        );
        const guestSyncRes = await cdp.evalJs(`(async () => {
          const first = document.querySelector('#workspace canvas[data-sync-group^="guest-rrd-"]');
          const r = first.getBoundingClientRect();
          first.dispatchEvent(new MouseEvent("mousemove", { clientX: r.left + r.width * 0.5, clientY: r.top + r.height * 0.5, bubbles: true }));
          await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)));
          const visibleOnHover = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          first.dispatchEvent(new MouseEvent("mouseleave", { bubbles: true }));
          await new Promise((res) => requestAnimationFrame(res));
          const visibleAfterLeave = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          return { visibleOnHover, visibleAfterLeave };
        })()`);
        if (guestSyncRes.visibleOnHover !== 4 || guestSyncRes.visibleAfterLeave !== 0) {
          throw new Error(`U7 Guest synced chart crosshair failed: ${JSON.stringify(guestSyncRes)}`);
        }
        executedActions.push("u7-guest-synced-charts");

        if (await cdp.tryClickButtonByText("Edit Notes", "#workspace", true)) {
          await cdp.evalJs(`(() => {
            const ta = document.querySelector('#modal-root textarea[name="description"]');
            if (ta) {
              ta.value = '# QA11 Notes\\n<img src=x onerror="window.__xss=\\'md_img\\'">\\n[bad](javascript:window.__xss=\\'md_link\\')';
              ta.dispatchEvent(new Event("input", { bubbles: true }));
            }
          })()`);
          await cdp.clickButtonByText("Save Notes", "#modal-root", true);
          await sleep(250);
          await assertNoXss("guest-markdown-notes");
          executedActions.push("guest-notes-xss-probe");
        }
      } else if (tabId === "console") {
        // Verify noVNC canvas connects & renders 640x360 framebuffer
        await cdp.waitFor(
          `(() => {
            const c = document.querySelector("#workspace canvas");
            return Boolean(c && c.width >= 320 && c.height >= 200);
          })()`,
          "QEMU noVNC canvas rendered",
          10000
        );
        // Open Auto-Type modal & type text into RFB
        if (await cdp.tryClickButtonByText("Auto-Type", "#workspace")) {
          await cdp.evalJs(`(() => {
            const ta = document.querySelector("#modal-root textarea");
            if (ta) {
              ta.value = "QA11";
              ta.dispatchEvent(new Event("input", { bubbles: true }));
            }
          })()`);
          await cdp.tryClickButtonByText("Type", "#modal-root");
          await sleep(250);
          await cdp.closeAllModals();
          executedActions.push("qemu-novnc-autotype");
        }
        // Switch to Serial Terminal mode & verify xterm.js connects
        if (await cdp.tryClickButtonByText(L.serialBtn, "#workspace")) {
          await cdp.waitFor(
            `Boolean(document.querySelector("#workspace .xterm"))`,
            "QEMU Serial xterm.js mounted",
            10000
          );
          executedActions.push("qemu-serial-xterm");
        }
      } else if (tabId === "hardware") {
        if (await cdp.tryClickButtonByText("PCI", "#workspace")) {
          await sleep(160);
          await cdp.closeAllModals();
        }
      } else if (tabId === "snapshots") {
        // Wave 2 U2: Verify Git-style SVG Snapshot DAG with branching path, HEAD marker & vmstate badge
        await cdp.waitFor(
          `Boolean(document.querySelector("#workspace svg.snap-dag-svg circle")) &&
           Boolean(document.querySelector("#workspace svg.snap-dag-svg path")) &&
           Boolean(document.querySelector("#workspace .snap-dag-row.is-head")) &&
           Boolean(document.querySelector("#workspace .snap-dag-row.is-side-branch"))`,
          "U2 Git-style SVG Snapshot DAG rendered with branch curves, side branch & HEAD row",
          8000
        );
        const dagText = await cdp.evalJs(`document.querySelector("#workspace .snap-dag-rows")?.textContent || ""`);
        if (!dagText.includes("YOU ARE HERE") || !dagText.includes("RAM Included") || !dagText.includes("branch")) {
          throw new Error("U2 Snapshot DAG missing HEAD, branch badge, or vmstate RAM badge");
        }
        executedActions.push("u2-snapshot-dag-svg");

        if (await cdp.tryClickButtonByText("Take Snapshot", "#workspace")) {
          await cdp.evalJs(`(() => {
            const dlg = document.querySelector("#modal-root .modal-dialog");
            if (!dlg) return;
            const n = dlg.querySelector('[name="snapname"]');
            if (n) {
              n.value = "qa11ui";
              n.dispatchEvent(new Event("input", { bubbles: true }));
            }
            const d = dlg.querySelector('[name="description"]');
            if (d) {
              d.value = "Stage 11 Browser QA Snapshot";
              d.dispatchEvent(new Event("input", { bubbles: true }));
            }
          })()`);
          await cdp.tryClickButtonByText("Take Snapshot", "#modal-root");
          await sleep(260);
          executedActions.push("qemu-take-snapshot");
        }
        if (await cdp.tryClickButtonByText("Config", "#workspace")) {
          await sleep(180);
          await cdp.closeAllModals();
        }
      } else if (tabId === "backup") {
        if (await cdp.tryClickButtonByText("Backup Now", "#workspace")) {
          await cdp.closeAllModals();
        }
      } else if (tabId === "firewall") {
        // Wave 3 W3-3: Guest Firewall Packet Tracer (NIC firewall=0 bypass, REJECT, Jump to Rule, Quick-Create Allow Rule, ICMP Ping)
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace .fwsim-card[data-fw-sim-scope="guest"]')) &&
           document.querySelectorAll('#workspace .fwsim-card select[name="fwsim_nic"] option').length >= 2`,
          "W3-3 Guest qemu/100 Firewall Packet Tracer & NIC list mounted",
          8000
        );
        await cdp.evalJs(`(() => {
          const cb = document.querySelector('#workspace .fwsim-card input[name="fwsim_assume_enabled"]');
          if (cb && !cb.checked) cb.click();
          const nicSel = document.querySelector('#workspace .fwsim-card select[name="fwsim_nic"]');
          if (nicSel) {
            nicSel.value = "net1";
            nicSel.dispatchEvent(new Event("change", { bubbles: true }));
          }
        })()`);
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="rdp"]', "W3-3 Guest net1 RDP preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "ACCEPT" &&
           document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimReason === "nic_firewall_disabled"`,
          "W3-3 Guest net1 (firewall=0) produced nic_firewall_disabled ACCEPT bypass",
          8000
        );

        // Switch back to net0 (firewall=1) -> HTTPS :443 preset ACCEPT (#2 web-tier) -> DROP (+blocklist #5) + Jump -> RDP :3389 REJECT (#6) + Jump -> Quick-Create Allow Rule
        await cdp.evalJs(`(() => {
          const nicSel = document.querySelector('#workspace .fwsim-card select[name="fwsim_nic"]');
          if (nicSel) {
            nicSel.value = "net0";
            nicSel.dispatchEvent(new Event("change", { bubbles: true }));
          }
        })()`);
        // HTTPS :443 preset -> ACCEPT via web-tier security group at rule #2
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="https"]', "W3-3 Guest net0 HTTPS :443 preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "ACCEPT" &&
           Boolean(document.querySelector('#workspace button[data-fw-jump-rule="2"]')) &&
           document.querySelectorAll('#workspace .fwsim-pipeline .fwsim-hop').length >= 5`,
          "W3-3 Guest net0 HTTPS :443 rendered ACCEPT at rule #2 (web-tier) with full hop pipeline",
          8000
        );

        // Explicit DROP verdict (+blocklist 203.0.113.200:8080 -> rule #5) + Jump to Winning Rule #5
        await cdp.evalJs(`(() => {
          const src = document.querySelector('#workspace .fwsim-card input[name="fwsim_source_ip"]');
          const port = document.querySelector('#workspace .fwsim-card input[name="fwsim_dest_port"]');
          if (src) {
            src.value = "203.0.113.200";
            src.dispatchEvent(new Event("input", { bubbles: true }));
          }
          if (port) {
            port.value = "8080";
            port.dispatchEvent(new Event("input", { bubbles: true }));
          }
        })()`);
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-sim-run="1"]', "W3-3 Guest net0 simulate DROP (+blocklist)");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "DROP" &&
           Boolean(document.querySelector('#workspace button[data-fw-jump-rule="5"]'))`,
          "W3-3 Guest net0 blocklist packet rendered DROP at rule #5",
          8000
        );
        await cdp.clickSelector('#workspace button[data-fw-jump-rule="5"]', "W3-3 Jump to Winning Rule #5 (DROP)");
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace tbody tr[data-fw-rule-pos="5"].is-fw-winning-rule'))`,
          "W3-3 Winning DROP rule row #5 highlighted with .is-fw-winning-rule",
          6000
        );

        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="rdp"]', "W3-3 Guest net0 RDP preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "REJECT" &&
           Boolean(document.querySelector('#workspace button[data-fw-jump-rule="6"]'))`,
          "W3-3 Guest net0 RDP :3389 rendered REJECT at rule #6",
          8000
        );
        await cdp.clickSelector('#workspace button[data-fw-jump-rule="6"]', "W3-3 Jump to Winning Rule #6");
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace tbody tr[data-fw-rule-pos="6"].is-fw-winning-rule'))`,
          "W3-3 Winning rule row #6 highlighted with .is-fw-winning-rule",
          6000
        );

        // Open Quick-Create Allow Rule modal -> assert prefilled fields -> submit
        await cdp.clickSelector('#workspace button[data-fw-quick-allow="1"]', "W3-3 open Quick-Create Allow Rule");
        await cdp.waitFor(
          `(() => {
            const dlg = document.querySelector("#modal-root .modal-dialog");
            if (!dlg) return false;
            const byLabel = (needle) => {
              for (const f of dlg.querySelectorAll(".sf-field")) {
                const lbl = f.querySelector(".sf-label")?.textContent || "";
                if (lbl.includes(needle)) {
                  return f.querySelector("input, select, textarea")?.value || "";
                }
              }
              return "";
            };
            return (
              byLabel("Action") === "ACCEPT" &&
              byLabel("Dest. Port") === "3389" &&
              byLabel("Source") === "198.51.100.42/32"
            );
          })()`,
          "W3-3 Quick-Create Allow Rule modal prefilled with ACCEPT, dport=3389, source=198.51.100.42/32",
          6000
        );
        await cdp.clickButtonByText("Create Allow Rule", "#modal-root", true);
        await cdp.waitFor(
          `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
          "W3-3 Quick-Create Allow Rule submitted and closed",
          8000
        );

        // ICMP Ping preset -> ACCEPT
        await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="icmp"]', "W3-3 Guest ICMP Ping preset");
        await cdp.waitFor(
          `document.querySelector('#workspace .fwsim-verdict')?.dataset?.fwSimVerdict === "ACCEPT"`,
          "W3-3 Guest ICMP Ping rendered ACCEPT",
          8000
        );
        executedActions.push("w3-3-guest-packet-tracer-jump-and-quick-allow");
      }
    });

    // Open & verify U6 What-If critical (>100%) threshold in Template 9000 Mass-Clone modal
    await selectTreeResource("qemu/9000");
    if (await cdp.tryClickButtonByText("Mass-Clone", "#workspace")) {
      await cdp.waitFor(
        `Boolean(document.querySelector("#modal-root .whatif-panel"))`,
        "U6 Mass-Clone modal mounted What-If simulator"
      );
      await cdp.evalJs(`(() => {
        const cnt = document.querySelector('#modal-root input[type="number"]');
        if (cnt) {
          cnt.value = "12";
          cnt.dispatchEvent(new Event("input", { bubbles: true }));
        }
      })()`);
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root .whatif-warning[data-whatif-warning-level="critical"]'))`,
        "U6 Mass-Clone triggered >100% critical capacity warning banner"
      );
      await cdp.closeAllModals();
      executedActions.push("template-mass-clone-modal-and-u6-critical");
    }

    // =========================================================================
    // Step 6: LXC Container 200 (ALL 11 Tabs + xterm.js Console)
    // =========================================================================
    await selectTreeResource("lxc/200");
    await visitAllWorkspaceTabs("lxc/200", async (tabId) => {
      if (tabId === "console") {
        await cdp.waitFor(
          `Boolean(document.querySelector("#workspace .xterm")) &&
           (document.querySelector("#workspace .xterm-rows")?.textContent || "").includes("edge-proxy")`,
          "LXC 200 xterm.js connected with prompt",
          10000
        );
        executedActions.push("lxc-console-xterm");

        // Wave 2 U3.1 + Stage W6 Automated 50-Switch PiP Persistence & Memory/Leak Audit:
        // Detach LXC 200 live xterm.js console to Floating PiP, switch across 50 tabs/views in a row,
        // verify PiP WS stays alive (0 drops/reopens) + live roundtrip, and assert 0 leaked
        // ResizeObservers, window/document listeners, intervals, SSE EventSources, or store/chart subscribers!
        await cdp.clickSelector('#workspace [data-console-action="detach-pip"]', "detach LXC 200 to PiP");
        await cdp.waitFor(
          `Boolean(document.querySelector("#pip-console-root .pip-window .xterm")) &&
           (document.querySelector("#pip-console-root .pip-window .xterm-rows")?.textContent || "").includes("edge-proxy") &&
           Boolean(document.querySelector("#workspace .console-pip-placeholder"))`,
          "U3.1 PiP window reparented live xterm.js console",
          8000
        );

        // Settle on neutral baseline screen (datacenter/compat) before 50-switch audit
        await selectTreeResource("datacenter");
        await clickWorkspaceTab("compat", "baseline datacenter/compat");
        await sleep(220);

        const auditBefore = await cdp.evalJs(`({
          leak: window.__qaLeakSnapshot(),
          diag: window.__pvePanelDiagnostics(),
        })`);
        const pipWsBefore = auditBefore.leak.openWsList.find((w) =>
          w.url.includes("/ws/lxc/pve-01/200/term")
        );
        if (!pipWsBefore || pipWsBefore.readyState !== 1) {
          throw new Error(`W6 Leak Audit: expected active PiP WS before 50 switches, got ${JSON.stringify(auditBefore)}`);
        }
        if (auditBefore.leak.esCreatedCount !== 1 || auditBefore.leak.activeEsCount !== 1) {
          throw new Error(`W6 Leak Audit: expected exactly 1 SSE EventSource before 50 switches, got ${JSON.stringify(auditBefore.leak)}`);
        }

        // Execute 50 consecutive tab/view switches covering RRD charts, Topology SVG, Treemap,
        // Snapshot DAG, Advisor cards, Live Journal interval start+cleanup, and PiP placeholder
        const switchRoutes = [
          ["datacenter", "summary"],
          ["datacenter", "galaxy"],
          ["datacenter", "matrix"],
          ["datacenter", "blueprints"],
          ["datacenter", "advisor"],
          ["datacenter", "topology"],
          ["datacenter", "bulk"],
          ["datacenter", "storage"],
          ["datacenter", "firewall"],
          ["node/pve-01", "summary"],
          ["node/pve-01", "system"],
          ["node/pve-01", "network"],
          ["node/pve-01", "disks"],
          ["node/pve-01", "apt"],
          ["qemu/100", "summary"],
          ["qemu/100", "hardware"],
          ["qemu/100", "snapshots"],
          ["qemu/100", "timemachine"],
          ["lxc/200", "summary"],
          ["lxc/200", "console"],
          ["storage/pve-01/local-nvme", "summary"],
          ["storage/pve-01/local-nvme", "content"],
        ];

        let lastSelectedRes = "datacenter";
        let testedLiveJournalTimer = false;
        let testedNodeTopoSubtab = false;
        for (let i = 0; i < 50; i++) {
          const [resId, tabId] =
            i === 49 ? ["datacenter", "compat"] : switchRoutes[i % switchRoutes.length];
          if (resId !== lastSelectedRes) {
            await cdp.evalJs(`(() => {
              const row = document.querySelector(${JSON.stringify(`.tree-row[data-resource-id="${resId}"]`)});
              if (row) row.click();
            })()`);
            lastSelectedRes = resId;
            await sleep(55);
          }
          await cdp.evalJs(`(() => {
            const target = ${JSON.stringify(tabId)};
            const btns = Array.from(document.querySelectorAll(".ws-tabs button.ws-tab"));
            const primary = btns.find((b) => {
              if (b.dataset.tabId === target || b.dataset.groupId === target) return true;
              return (b.dataset.childTabs || "").split(",").includes(target);
            });
            if (primary && !primary.classList.contains("active")) primary.click();
            const sub = document.querySelector('.ws-subtabs:not([hidden]) button.ws-subtab[data-subtab-id="' + target + '"]');
            if (sub && !sub.classList.contains("active")) sub.click();
          })()`);
          await sleep(65);

          // On first visit to node/pve-01 system, enable Live (3s) Journal interval so navigating away proves timer teardown
          if (!testedLiveJournalTimer && resId === "node/pve-01" && tabId === "system") {
            testedLiveJournalTimer = true;
            await cdp.tryClickButtonByText("Journal / Syslog", "#workspace", true);
            await sleep(100);
            await cdp.evalJs(`(() => {
              const cb = document.querySelector('#workspace input[type="checkbox"]');
              if (cb && !cb.checked) cb.click();
            })()`);
            await sleep(80);
          }
          // On first visit to node/pve-01 network, open Topology Map subtab so navigating away proves node topology teardown
          if (!testedNodeTopoSubtab && resId === "node/pve-01" && tabId === "network") {
            testedNodeTopoSubtab = true;
            await cdp.evalJs(`document.querySelector('#workspace button[data-node-net-subtab="topology"]')?.click()`);
            await sleep(100);
          }
        }

        await sleep(260);
        const auditAfter = await cdp.evalJs(`({
          leak: window.__qaLeakSnapshot(),
          diag: window.__pvePanelDiagnostics(),
        })`);

        const pipWsAfter = auditAfter.leak.openWsList.find((w) => w.id === pipWsBefore.id);
        const leakChecks = {
          switchesCompleted: 50,
          pipWsAliveSameId: Boolean(pipWsAfter && pipWsAfter.readyState === 1 && pipWsAfter.closeCount === 0),
          wsCreatedDelta: auditAfter.leak.wsCreatedCount - auditBefore.leak.wsCreatedCount,
          esCreatedCount: auditAfter.leak.esCreatedCount,
          activeEsCount: auditAfter.leak.activeEsCount,
          sseConnectCount: auditAfter.diag.store.sseConnectCount,
          storeSubDelta: auditAfter.diag.store.subscriberCount - auditBefore.diag.store.subscriberCount,
          advisorSubDelta: auditAfter.diag.advisor.subscriberCount - auditBefore.diag.advisor.subscriberCount,
          activeRrdChartsAfter: auditAfter.diag.charts.activeRrdCharts,
          chartSyncSubsAfter: auditAfter.diag.charts.syncSubscriberCount,
          prism3dRafAfter: auditAfter.diag.prism3d.rafActive,
          prism3dInstancesAfter: auditAfter.diag.prism3d.activeInstances,
          pipSubsAfter: auditAfter.diag.consoleDock.pipSubscriberCount,
          roDelta: auditAfter.leak.activeRoCount - auditBefore.leak.activeRoCount,
          detachedRoTargets: auditAfter.leak.detachedRoTargets,
          winListenerDelta: auditAfter.leak.winListenerCount - auditBefore.leak.winListenerCount,
          docListenerDelta: auditAfter.leak.docListenerCount - auditBefore.leak.docListenerCount,
          intervalDelta: auditAfter.leak.activeIntervalCount - auditBefore.leak.activeIntervalCount,
        };

        if (
          !leakChecks.pipWsAliveSameId ||
          leakChecks.wsCreatedDelta !== 0 ||
          leakChecks.esCreatedCount !== 1 ||
          leakChecks.activeEsCount !== 1 ||
          leakChecks.sseConnectCount !== 1 ||
          leakChecks.storeSubDelta !== 0 ||
          leakChecks.advisorSubDelta !== 0 ||
          leakChecks.activeRrdChartsAfter !== 0 ||
          leakChecks.chartSyncSubsAfter !== 0 ||
          leakChecks.prism3dRafAfter !== false ||
          leakChecks.prism3dInstancesAfter !== 0 ||
          leakChecks.pipSubsAfter !== 0 ||
          leakChecks.roDelta !== 0 ||
          leakChecks.detachedRoTargets !== 0 ||
          leakChecks.winListenerDelta !== 0 ||
          leakChecks.docListenerDelta !== 0 ||
          leakChecks.intervalDelta !== 0
        ) {
          throw new Error(
            `W6 50-Switch Memory/Leak Audit FAILED: ${JSON.stringify({ leakChecks, before: auditBefore, after: auditAfter })}`
          );
        }

        // Verify bidirectional I/O on the exact same PiP WebSocket after 50 tab switches
        await cdp.clickButtonByText("Paste as Keystrokes", "#pip-console-root .pip-header", true);
        await cdp.waitFor(
          `Boolean(document.querySelector("#modal-root textarea"))`,
          "PiP Paste to Terminal modal opened"
        );
        await cdp.evalJs(`(() => {
          const ta = document.querySelector("#modal-root textarea");
          ta.value = 'echo "W6_PIP_50_OK"\\r';
          ta.dispatchEvent(new Event("input", { bubbles: true }));
        })()`);
        await cdp.clickButtonByText("Send Input", "#modal-root", true);
        await cdp.waitFor(
          `(document.querySelector("#pip-console-root .pip-window .xterm-rows")?.textContent || "").includes("W6_PIP_50_OK")`,
          "W6 PiP WebSocket echoed live output after 50 consecutive tab switches",
          8000
        );

        await cdp.clickSelector('#pip-console-root [data-pip-action="minimize"]', "minimize PiP to pill");
        await cdp.waitFor(
          `Boolean(document.querySelector("#pip-console-root .pip-pill:not([hidden])")) &&
           Boolean(document.querySelector("#pip-console-root .pip-window[hidden]"))`,
          "U3.1 PiP minimized to bottom pill"
        );
        await cdp.clickSelector('#pip-console-root [data-pip-action="restore"]', "restore PiP from pill");
        await cdp.waitFor(
          `Boolean(document.querySelector("#pip-console-root .pip-window:not([hidden])"))`,
          "U3.1 PiP restored from pill"
        );
        await cdp.clickSelector('#pip-console-root [data-pip-action="dock"]', "dock PiP back to workspace");
        await cdp.waitFor(
          `!document.querySelector("#pip-console-root .pip-window") &&
           Boolean(document.querySelector("#workspace .xterm")) &&
           (document.querySelector("#workspace .xterm-rows")?.textContent || "").includes("W6_PIP_50_OK")`,
          "U3.1 PiP docked back to workspace without WS reset",
          8000
        );
        const wsCountAfterDock = await cdp.evalJs("window.__qaLeakSnapshot().wsCreatedCount");
        if (wsCountAfterDock !== auditBefore.leak.wsCreatedCount) {
          throw new Error(`U3.1 Dock-back created unexpected new WS: before=${auditBefore.leak.wsCreatedCount}, after=${wsCountAfterDock}`);
        }
        leakAuditReport = leakChecks;
        executedActions.push("u3-pip-50-switch-leak-audit-minimize-dock");
      }
    });

    // =========================================================================
    // Step 6b: Wave 2 U3.2 Multi-Console Split Grid & Broadcast + U4 Snippets Drawer
    // =========================================================================
    await cdp.clickSelector("#multiconsole-btn", "open Multi-Console Split Grid");
    await cdp.waitFor(
      `document.querySelectorAll("#workspace .mc-pane:not([hidden])").length === 4 &&
       document.querySelectorAll("#workspace .mc-pane .xterm").length >= 2 &&
       Boolean(document.querySelector("#workspace .mc-pane canvas"))`,
      "U3.2 2x2 Multi-Console Grid connected mixed xterm + noVNC panes",
      12000
    );
    visitedScreens.push("multiconsole/grid-2x2");
    await checkOverflow("multiconsole/grid-2x2", "1366x768");

    // Layout switching 1x2 -> 2x2
    await cdp.clickSelector('#workspace [data-mc-layout="1x2"]', "switch grid to 1x2");
    await cdp.waitFor(
      `document.querySelectorAll("#workspace .mc-pane:not([hidden])").length === 2`,
      "U3.2 1x2 grid layout active"
    );
    await cdp.clickSelector('#workspace [data-mc-layout="2x2"]', "switch grid back to 2x2");
    await cdp.waitFor(
      `document.querySelectorAll("#workspace .mc-pane:not([hidden])").length === 4 &&
       document.querySelectorAll("#workspace .mc-pane .xterm-rows").length >= 2`,
      "U3.2 2x2 grid layout restored",
      10000
    );

    // Enable Broadcast Keystrokes Mode -> amber border + badge + broadcast execution
    await cdp.clickSelector('#workspace [data-mc-broadcast-toggle]', "enable Broadcast Keystrokes");
    await cdp.waitFor(
      `Boolean(document.querySelector("#workspace .mc-broadcast-banner:not([hidden])")) &&
       document.querySelectorAll("#workspace .mc-pane.is-broadcast-target").length >= 2 &&
       document.querySelectorAll("#workspace .mc-pane .mc-pane-bcast-badge:not([hidden])").length >= 2`,
      "U3.2 Broadcast Keystrokes warning banner, amber borders & badges active"
    );
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#workspace [data-mc-broadcast-input]');
      inp.value = 'echo "W3_BCAST_UI_OK"';
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await cdp.clickSelector('#workspace [data-mc-broadcast-send]', "send broadcast command");
    await cdp.waitFor(
      `Array.from(document.querySelectorAll("#workspace .mc-pane .xterm-rows"))
         .filter((el) => (el.textContent || "").includes("W3_BCAST_UI_OK")).length >= 2`,
      "U3.2 Broadcast command echoed across >=2 independent xterm panes",
      15000
    );
    executedActions.push("u3-multiconsole-grid-and-broadcast");

    // Wave 2 U4: Open Command Snippets & 1-Click Playbook Drawer, verify 8+ built-ins,
    // test XSS-safe CRUD + {{vmid}}/{{name}}/{{node}}/{{ip}} interpolation + Send + Broadcast
    await cdp.clickSelector('#workspace [data-mc-open-snippets]', "open U4 Snippets Drawer");
    await cdp.waitFor(
      `!document.getElementById("snippets-drawer-root").hidden &&
       document.querySelectorAll("#snippets-drawer-root .snippet-card").length >= 8`,
      "U4 Snippets Drawer opened with >=8 curated built-in snippets"
    );
    const hasCoreBuiltins = await cdp.evalJs(`(() => {
      const txt = document.getElementById("snippets-drawer-root")?.textContent || "";
      return txt.includes("Install & Enable qemu-guest-agent") &&
             txt.includes("Check Listening Ports (ss -tulpn)") &&
             txt.includes("Docker Containers Health");
    })()`);
    if (!hasCoreBuiltins) {
      throw new Error("U4 Snippets Drawer missing expected curated built-in snippets");
    }

    // Create custom snippet with XSS probe title & template variables, then Edit, Send, Broadcast,
    // Export JSON, Delete, Import JSON, and Delete cleanly
    await cdp.clickSelector('#snippets-drawer-root [data-snippet-new]', "open New Snippet modal");
    await cdp.evalJs(`(() => {
      const dlg = document.querySelector("#modal-root .modal-dialog");
      const set = (name, val) => {
        const el = dlg.querySelector('[name="' + name + '"]');
        if (el) {
          el.value = val;
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }
      };
      set("title", '<img src=x onerror="window.__xss=\\'u4_snip\\'">W3 Custom Probe');
      set("category", "Diagnostics");
      set("command", 'echo "W3_SNIP_{{vmid}}_{{name}}_{{node}}_{{ip}}"');
    })()`);
    await cdp.clickButtonByText("Create Snippet", "#modal-root", true);
    await sleep(200);
    await assertNoXss("u4-snippet-create");

    // Find custom snippet & test Edit CRUD
    const customSnipId = await cdp.evalJs(`(() => {
      const cards = Array.from(document.querySelectorAll("#snippets-drawer-root .snippet-card"));
      const hit = cards.find((c) => (c.textContent || "").includes("W3 Custom Probe"));
      return hit ? hit.dataset.snippetId : null;
    })()`);
    if (!customSnipId) {
      throw new Error("U4 custom snippet did not appear in drawer after create");
    }
    await cdp.clickSelector(
      `#snippets-drawer-root [data-snippet-edit="${customSnipId}"]`,
      "edit custom snippet"
    );
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#modal-root .modal-dialog [name="title"]');
      if (inp) {
        inp.value = "W6 Custom Probe Edited";
        inp.dispatchEvent(new Event("input", { bubbles: true }));
      }
    })()`);
    await cdp.clickButtonByText("Save Snippet", "#modal-root", true);
    await cdp.waitFor(
      `(document.getElementById("snippets-drawer-root")?.textContent || "").includes("W6 Custom Probe Edited")`,
      "U4 edited snippet title rendered"
    );

    // Click Send to Active Console & Broadcast on custom snippet
    await cdp.clickSelector(
      `#snippets-drawer-root [data-snippet-send="${customSnipId}"]`,
      "send custom snippet to active console"
    );
    await cdp.waitFor(
      `Array.from(document.querySelectorAll("#workspace .mc-pane .xterm-rows"))
         .some((el) => (el.textContent || "").includes("W3_SNIP_") && !(el.textContent || "").includes("{{node}}"))`,
      "U4 interpolated snippet executed in active console",
      8000
    );
    await cdp.clickSelector(
      `#snippets-drawer-root [data-snippet-broadcast="${customSnipId}"]`,
      "broadcast custom snippet to participating panes"
    );
    await sleep(220);

    // Export JSON (custom only)
    await cdp.clickButtonByText("Export JSON", "#snippets-drawer-root", true);
    await cdp.waitFor(
      `Boolean(document.querySelector("#modal-root textarea"))`,
      "U4 Export JSON modal opened"
    );
    const exportedJson = await cdp.evalJs(`(() => {
      const cb = document.querySelector('#modal-root input[type="checkbox"]');
      if (cb && cb.checked) cb.click();
      return document.querySelector("#modal-root textarea")?.value || "";
    })()`);
    const parsedExport = JSON.parse(exportedJson || "{}");
    if (
      !Array.isArray(parsedExport.snippets) ||
      !parsedExport.snippets.some((s) => s.title === "W6 Custom Probe Edited")
    ) {
      throw new Error(`U4 Export JSON missing custom snippet: ${exportedJson}`);
    }
    await cdp.clickButtonByText("Close", "#modal-root", true);
    await sleep(120);

    // Delete custom snippet
    await cdp.clickSelector(
      `#snippets-drawer-root [data-snippet-delete="${customSnipId}"]`,
      "delete custom snippet before import roundtrip"
    );
    await cdp.clickButtonByText("Delete", "#modal-root", true);
    await cdp.waitFor(
      `!(document.getElementById("snippets-drawer-root")?.textContent || "").includes("W6 Custom Probe Edited")`,
      "U4 custom snippet deleted from drawer"
    );

    // Import JSON roundtrip & verify custom snippet returns, then delete cleanly
    await cdp.clickButtonByText("Import JSON", "#snippets-drawer-root", true);
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root textarea[name="json"]'))`,
      "U4 Import JSON modal opened"
    );
    await cdp.evalJs(`(() => {
      const ta = document.querySelector('#modal-root textarea[name="json"]');
      ta.value = ${JSON.stringify(exportedJson)};
      ta.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await cdp.clickButtonByText("Validate & Import", "#modal-root", true);
    await cdp.waitFor(
      `(document.getElementById("snippets-drawer-root")?.textContent || "").includes("W6 Custom Probe Edited")`,
      "U4 Import JSON restored custom snippet"
    );
    const reimportedId = await cdp.evalJs(`(() => {
      const cards = Array.from(document.querySelectorAll("#snippets-drawer-root .snippet-card"));
      const hit = cards.find((c) => (c.textContent || "").includes("W6 Custom Probe Edited"));
      return hit ? hit.dataset.snippetId : null;
    })()`);
    if (reimportedId) {
      await cdp.clickSelector(
        `#snippets-drawer-root [data-snippet-delete="${reimportedId}"]`,
        "delete re-imported custom snippet"
      );
      await cdp.clickButtonByText("Delete", "#modal-root", true);
      await sleep(160);
    }

    await cdp.clickSelector(
      '#snippets-drawer-root button[aria-label="Close Snippets Drawer"]',
      "close Snippets Drawer"
    );
    await cdp.clickSelector('#workspace [data-mc-broadcast-toggle]', "disable Broadcast Keystrokes");
    executedActions.push("u4-snippets-drawer-crud-import-export-interpolation-broadcast");

    // =========================================================================
    // Step 7: Storage Browser (local + local-nvme U2 Treemap/U7 RRD + pbs-backup)
    // =========================================================================
    await selectTreeResource("storage/pve-01/local-nvme");
    await visitAllWorkspaceTabs("storage/local-nvme", async (tabId) => {
      if (tabId === "summary") {
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace .treemap-tile.is-orphan[data-volid="local-nvme:vm-199-disk-0"]')) &&
           Boolean(document.querySelector("#workspace .treemap-orphan-pill"))`,
          "U2 Storage Treemap rendered with orphan volume & visible orphan badge",
          8000
        );
        const tmCheck = await cdp.evalJs(`(() => {
          const orphanTile = document.querySelector('#workspace .treemap-tile.is-orphan[data-volid="local-nvme:vm-199-disk-0"]');
          const orphanPillText = document.querySelector("#workspace .treemap-orphan-pill")?.textContent || "";
          orphanTile.dispatchEvent(new MouseEvent("mouseenter", { clientX: 200, clientY: 200, bubbles: true }));
          const tipVisible = Boolean(document.querySelector("#workspace .treemap-tooltip:not([hidden])"));
          orphanTile.click();
          return { tipVisible, hasOrphanBadge: orphanPillText.includes("Orphan") };
        })()`);
        await sleep(200);
        const modalOpen = await cdp.evalJs(
          `Boolean(document.querySelector("#modal-root .modal-dialog"))`
        );
        if (!tmCheck.tipVisible || !tmCheck.hasOrphanBadge || !modalOpen) {
          throw new Error(`U2 Storage Treemap interaction failed: ${JSON.stringify({ ...tmCheck, modalOpen })}`);
        }
        await cdp.closeAllModals();
        executedActions.push("u2-storage-treemap-orphan-inspector");

        // U7: Verify Storage RRD synced crosshair charts
        await cdp.waitFor(
          `document.querySelectorAll('#workspace canvas[data-sync-group^="storage-rrd-"]').length === 2`,
          "2 synced Storage RRD charts mounted",
          8000
        );
        const stSyncRes = await cdp.evalJs(`(async () => {
          const first = document.querySelector('#workspace canvas[data-sync-group^="storage-rrd-"]');
          const r = first.getBoundingClientRect();
          first.dispatchEvent(new MouseEvent("mousemove", { clientX: r.left + r.width * 0.5, clientY: r.top + r.height * 0.5, bubbles: true }));
          await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)));
          const visibleOnHover = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          first.dispatchEvent(new MouseEvent("mouseleave", { bubbles: true }));
          await new Promise((res) => requestAnimationFrame(res));
          const visibleAfterLeave = document.querySelectorAll("#workspace .chart-sync-tooltip:not([hidden])").length;
          return { visibleOnHover, visibleAfterLeave };
        })()`);
        if (stSyncRes.visibleOnHover !== 2 || stSyncRes.visibleAfterLeave !== 0) {
          throw new Error(`U7 Storage synced chart crosshair failed: ${JSON.stringify(stSyncRes)}`);
        }
        executedActions.push("u7-storage-synced-charts");
      }
    });

    await selectTreeResource("storage/pve-01/local");
    await verifyWorkspaceHeaderButtons("1366x768-storage");
    await visitAllWorkspaceTabs("storage/local", async (tabId) => {
      if (tabId === "content") {
        for (const btnLabel of ["Upload", "Download from URL", "Template Catalog"]) {
          if (await cdp.tryClickButtonByText(btnLabel, "#workspace")) {
            await sleep(200);
            await cdp.closeAllModals();
          }
        }
      }
    });

    await selectTreeResource("storage/pve-01/pbs-backup");
    await visitAllWorkspaceTabs("storage/pbs-backup", async (tabId) => {
      if (tabId === "backups") {
        // Select first backup row if needed and open PBS File-Restore modal
        await cdp.evalJs(`(() => {
          const cb = document.querySelector('#workspace tbody input[type="checkbox"]');
          if (cb && !cb.checked) cb.click();
        })()`);
        await sleep(120);
        if (await cdp.tryClickButtonByText("File-Restore", "#workspace")) {
          await sleep(250);
          await cdp.closeAllModals();
          executedActions.push("pbs-file-restore-modal");
        }
        if (await cdp.tryClickButtonByText("Restore", "#workspace", true)) {
          await sleep(180);
          await cdp.closeAllModals();
        }
      }
    });

    // =========================================================================
    // Step 8: Wave 2 Stage W4 (U5 Advisor Pill/Panel/Action + U6 What-If in Wizards)
    // =========================================================================
    await cdp.waitFor(
      `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") >= 5`,
      "U5 Top Bar #advisor-pill loaded active cluster advisor findings",
      10000
    );
    await cdp.clickSelector("#advisor-pill", "open U5 Advisor modal");
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root .advisor-finding").length >= 5`,
      "U5 Advisor modal rendered >=5 seeded findings"
    );
    // Dismiss one finding, verify persistence in localStorage, then Restore All
    const countBeforeDismiss = await cdp.evalJs(
      `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0")`
    );
    await cdp.clickSelector("#modal-root [data-advisor-dismiss]", "dismiss first advisor finding");
    await cdp.waitFor(
      `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") === ${countBeforeDismiss - 1} &&
       Boolean(localStorage.getItem("pve_panel_advisor_dismissed_v1"))`,
      "U5 Dismiss persisted to localStorage and decremented pill count"
    );
    await cdp.clickSelector('#modal-root [data-advisor-restore-all="1"]', "restore all dismissed findings");
    await cdp.waitFor(
      `Number(document.getElementById("advisor-pill")?.dataset?.advisorCount || "0") === ${countBeforeDismiss}`,
      "U5 Restore All recovered dismissed finding"
    );
    // Trigger Rule 4 (QEMU Guest Agent Mismatch) 1-click action -> Console + preloaded snippet drawer
    await cdp.clickSelector(
      '#modal-root [data-advisor-action="console-agent-snippet"]',
      "trigger U5 QEMU Guest Agent 1-click Console + Playbook action"
    );
    await cdp.waitFor(
      `!document.getElementById("snippets-drawer-root").hidden &&
       Boolean(document.querySelector('#snippets-drawer-root [data-snippet-id="builtin-qemu-guest-agent"].is-highlighted')) &&
       (document.querySelector("#workspace .ws-title")?.textContent || "").includes("102")`,
      "U5 Agent Mismatch jumped to VM 102 Console and opened highlighted qemu-guest-agent snippet",
      10000
    );
    await cdp.clickSelector(
      '#snippets-drawer-root button[aria-label="Close Snippets Drawer"]',
      "close Snippets Drawer after U5 check"
    );
    executedActions.push("u5-advisor-pill-dismiss-restore-and-agent-fix");

    // Verify Datacenter Overview Compact Advisor Summary Banner & Node Summary Advisor Card
    await selectTreeResource("datacenter");
    await clickWorkspaceTab("summary", "datacenter summary");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace .advisor-summary-banner[data-advisor-scope="cluster"]')) &&
       !document.querySelector('#workspace .advisor-card')`,
      "U5/W4-2 Datacenter Overview compact Advisor Summary Banner rendered (no expanded advisor wall)"
    );
    await selectTreeResource("node/pve-01");
    await clickWorkspaceTab("summary", "node pve-01 summary");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace .advisor-card[data-advisor-scope="node"][data-advisor-node="pve-01"]'))`,
      "U5 Node Summary Advisor card rendered for pve-01"
    );

    // =========================================================================
    // Step 8b: 6-Step Create VM Wizard & 5-Step Create LXC Wizard + U6 What-If Checks
    // =========================================================================
    await cdp.clickSelector('#workspace .ws-header [data-ws-create-vm="1"]', "open Create VM Wizard from Workspace Header");
    await cdp.waitFor(
      `Boolean(document.querySelector("#modal-root .wiz-steps")) &&
       Boolean(document.querySelector("#modal-root .whatif-panel"))`,
      "Create VM wizard & U6 What-If simulator mounted"
    );
    await sleep(250);
    // U6: Verify pve-02 is ★ Best Fit, stacked delta bars exist, and pve-01 shows warning banner
    const whatIfCheck = await cdp.evalJs(`(() => {
      const bestFit = document.querySelector('#modal-root [data-whatif-best-fit="pve-02"]');
      const deltaBars = document.querySelectorAll("#modal-root .whatif-bar-delta").length;
      const warnOnPve01 = Boolean(document.querySelector("#modal-root .whatif-warning"));
      return { hasBestFit: Boolean(bestFit), deltaBars, warnOnPve01 };
    })()`);
    if (!whatIfCheck.hasBestFit || whatIfCheck.deltaBars < 2 || !whatIfCheck.warnOnPve01) {
      throw new Error(`U6 Create VM What-If check failed: ${JSON.stringify(whatIfCheck)}`);
    }
    // Click ★ Use Best Fit (pve-02) -> warning clears!
    await cdp.clickSelector('#modal-root [data-whatif-apply-best="pve-02"]', "apply U6 Best Fit node pve-02");
    await cdp.waitFor(
      `!document.querySelector("#modal-root .whatif-warning")`,
      "U6 switching to Best Fit node pve-02 cleared capacity warning"
    );
    executedActions.push("u6-whatif-create-vm-bestfit-and-warnings");
    // Step 1: General -> fill name
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#modal-root .wiz-body input[type="text"]');
      if (inp) {
        inp.value = "qa11-wiz-vm";
        inp.dispatchEvent(new Event("input", { bubbles: true }));
      }
    })()`);
    await cdp.clickButtonByText("Next →", "#modal-root", true);
    // Step 2: OS / ISO -> select "none" media so wizard advances deterministically
    await cdp.evalJs(`(() => {
      const selects = document.querySelectorAll("#modal-root .wiz-body select");
      if (selects[1]) {
        selects[1].value = "none";
        selects[1].dispatchEvent(new Event("change", { bubbles: true }));
      }
    })()`);
    await sleep(120);
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 3: System
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 4: Disks
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 5: CPU & RAM
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 6: Network & Confirm
    await cdp.clickButtonByText("Create VM", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
      "Create VM wizard submitted and closed",
      10000
    );
    executedActions.push("create-vm-wizard");

    // 5-Step Create LXC Wizard (via Datacenter Workspace Header)
    await selectTreeResource("datacenter");
    await cdp.clickSelector('#workspace .ws-header [data-ws-create-ct="1"]', "open Create LXC Wizard from Workspace Header");
    await cdp.waitFor(
      `Boolean(document.querySelector("#modal-root .wiz-steps")) &&
       Boolean(document.querySelector("#modal-root .whatif-panel"))`,
      "Create LXC wizard & U6 What-If simulator mounted"
    );
    await sleep(300);
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#modal-root .wiz-body input[type="text"]');
      if (inp) {
        inp.value = "qa11-wiz-ct";
        inp.dispatchEvent(new Event("input", { bubbles: true }));
      }
    })()`);
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 2: Template (auto-selected)
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 3: Rootfs
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 4: CPU & RAM
    await cdp.clickButtonByText("Next →", "#modal-root", true); // Step 5: Network & Confirm
    await cdp.clickButtonByText("Create CT", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
      "Create LXC wizard submitted and closed",
      10000
    );
    executedActions.push("create-lxc-wizard");

    // Verify U6 What-If in Migrate modal (source relief + target candidate projection)
    await selectTreeResource("qemu/100");
    await cdp.clickButtonByText("Migrate", "#workspace", true);
    await cdp.waitFor(
      `Boolean(document.querySelector("#modal-root .whatif-panel")) &&
       Boolean(document.querySelector('#modal-root [data-whatif-best-fit="pve-02"]')) &&
       Boolean(document.querySelector("#modal-root .whatif-source-note"))`,
      "U6 Migrate modal rendered What-If source relief & Best Fit pve-02"
    );
    await cdp.closeAllModals();
    executedActions.push("u6-whatif-migrate-modal");

    // =========================================================================
    // Step 8c: Wave 2 Stage W5 (U8 PWA Manifest, SW Registration & Headers, Dynamic Favicon & UPID Bell)
    // =========================================================================
    await cdp.waitFor(
      `window.__pwaNotifyState?.swState === "registered"`,
      "U8 Service Worker /sw.js registered",
      8000
    );
    const pwaAudit = await cdp.evalJs(`(async () => {
      const manifestLink = document.querySelector('link[rel="manifest"]');
      const themeMeta = document.getElementById("theme-color-meta");
      const favLink = document.getElementById("app-favicon");

      const mResp = await fetch("/manifest.webmanifest");
      const mCt = mResp.headers.get("content-type") || "";
      const mJson = await mResp.json();

      const swResp = await fetch("/sw.js");
      const swCt = swResp.headers.get("content-type") || "";
      const swAllowed = swResp.headers.get("service-worker-allowed") || "";
      const swCache = swResp.headers.get("cache-control") || "";

      const swReg = navigator.serviceWorker
        ? await navigator.serviceWorker.getRegistration("/")
        : null;

      const iconResp = await fetch("/icons/icon.svg");
      const iconCt = iconResp.headers.get("content-type") || "";
      const iconText = await iconResp.text();

      let cachedApiUrls = [];
      if (typeof caches !== "undefined") {
        const keys = await caches.keys();
        for (const k of keys) {
          const c = await caches.open(k);
          const reqs = await c.keys();
          for (const r of reqs) {
            const p = new URL(r.url).pathname;
            if (p.startsWith("/api") || p.startsWith("/ws")) {
              cachedApiUrls.push(p);
            }
          }
        }
      }

      return {
        hasManifestLink: manifestLink?.getAttribute("href") === "/manifest.webmanifest",
        hasThemeMeta: Boolean(themeMeta?.getAttribute("content")),
        favHref: favLink?.getAttribute("href") || "",
        favStatus: favLink?.dataset?.faviconStatus || "",
        mStatus: mResp.status,
        mCt,
        mDisplay: mJson?.display,
        mStartUrl: mJson?.start_url,
        swStatus: swResp.status,
        swCt,
        swAllowed,
        swCache,
        swHasRegistration: Boolean(swReg),
        iconStatus: iconResp.status,
        iconCt,
        iconHasSvg: iconText.includes("<svg"),
        swState: window.__pwaNotifyState?.swState || "",
        cachedApiUrls,
      };
    })()`);

    if (
      !pwaAudit.hasManifestLink ||
      !pwaAudit.hasThemeMeta ||
      pwaAudit.mStatus !== 200 ||
      !pwaAudit.mCt.includes("application/manifest+json") ||
      pwaAudit.mDisplay !== "standalone" ||
      pwaAudit.mStartUrl !== "/"
    ) {
      throw new Error(`U8 PWA manifest audit failed: ${JSON.stringify(pwaAudit)}`);
    }
    if (
      pwaAudit.swStatus !== 200 ||
      !pwaAudit.swCt.includes("text/javascript") ||
      pwaAudit.swAllowed !== "/" ||
      !pwaAudit.swCache.includes("no-cache") ||
      pwaAudit.swState !== "registered" ||
      !pwaAudit.swHasRegistration ||
      pwaAudit.cachedApiUrls.length > 0
    ) {
      throw new Error(`U8 Service Worker audit failed: ${JSON.stringify(pwaAudit)}`);
    }
    if (
      pwaAudit.iconStatus !== 200 ||
      !pwaAudit.iconCt.includes("image/svg+xml") ||
      !pwaAudit.iconHasSvg
    ) {
      throw new Error(`U8 SVG icon audit failed: ${JSON.stringify(pwaAudit)}`);
    }
    if (
      !pwaAudit.favHref.startsWith("data:image/png;base64,") ||
      pwaAudit.favStatus !== "amber"
    ) {
      throw new Error(`U8 Dynamic canvas favicon check failed: ${JSON.stringify(pwaAudit)}`);
    }

    // Enable Bell toggle -> persists opt-in, zero retroactive spam
    await cdp.clickSelector("#notify-bell-btn", "enable desktop task notifications");
    await cdp.waitFor(
      `document.getElementById("notify-bell-btn")?.dataset?.notifyState === "on" &&
       document.getElementById("notify-bell-btn")?.getAttribute("aria-pressed") === "true" &&
       Boolean(localStorage.getItem("pve_panel_task_notifications_v1"))`,
      "U8 Bell toggle enabled and persisted in localStorage"
    );
    const spamCount = await cdp.evalJs("(window.__capturedNotifications || []).length");
    if (spamCount !== 0) {
      throw new Error(`U8 Bell enable caused retroactive spam: ${spamCount}`);
    }

    // Trigger a real vzdump backup task on VM 100 and assert 1 OS Notification fires with zero duplicates/secrets
    await selectTreeResource("qemu/100");
    await clickWorkspaceTab("backup", "VM 100 Backup tab");
    await sleep(220);
    await cdp.clickButtonByText("Backup Now", "#workspace", false);
    await cdp.waitFor(
      `Boolean(document.querySelector("#modal-root .modal-dialog"))`,
      "Backup Now modal opened for U8 UPID notification test"
    );
    await cdp.clickButtonByText("Start Backup", "#modal-root", true);
    await cdp.waitFor(
      `(window.__capturedNotifications || []).length >= 1`,
      "U8 background UPID desktop notification triggered on Backup completion",
      10000
    );
    await sleep(350);
    const notifCheck = await cdp.evalJs(`(() => {
      const list = window.__capturedNotifications || [];
      const first = list[0] || null;
      const joined = first ? (first.title + " " + first.body) : "";
      return {
        count: list.length,
        title: first?.title || "",
        body: first?.body || "",
        hasSecret: joined.includes("PVEAPIToken") || joined.includes("PVEAuthCookie"),
      };
    })()`);
    if (
      notifCheck.count !== 1 ||
      !notifCheck.title.includes("Backup") ||
      !notifCheck.body.includes("100") ||
      notifCheck.hasSecret
    ) {
      throw new Error(`U8 UPID Notification verification failed: ${JSON.stringify(notifCheck)}`);
    }

    // Mute Bell toggle back to off
    await cdp.clickSelector("#notify-bell-btn", "mute desktop task notifications");
    await cdp.waitFor(
      `document.getElementById("notify-bell-btn")?.dataset?.notifyState === "off" &&
       document.getElementById("notify-bell-btn")?.getAttribute("aria-pressed") === "false"`,
      "U8 Bell toggle muted back to off"
    );
    executedActions.push("u8-pwa-manifest-sw-favicon-and-bell-notify");

    // =========================================================================
    // Step 9: Bottom UPID Task Drawer & Live Log Streaming
    // =========================================================================
    const drawerCollapsed = await cdp.evalJs(
      `document.getElementById("tasks-drawer").classList.contains("collapsed")`
    );
    if (drawerCollapsed) {
      await cdp.clickSelector("#tasks-drawer .tasks-drawer-bar", "expand tasks drawer");
    }
    await cdp.waitFor(
      `!document.getElementById("tasks-drawer").classList.contains("collapsed") &&
       document.querySelectorAll("#tasks-drawer tr[data-upid]").length >= 1`,
      "tasks drawer expanded with UPID rows"
    );
    await cdp.clickSelector("#tasks-drawer tr[data-upid]", "select first task row");
    await sleep(260);
    await cdp.tryClickButtonByText("Running", "#tasks-drawer", true);
    await cdp.tryClickButtonByText("Warnings/Errors", "#tasks-drawer", true);
    await cdp.tryClickButtonByText("All", "#tasks-drawer", true);
    await checkOverflow("tasks-drawer-open", "1366x768");
    await cdp.clickSelector("#tasks-drawer .tasks-drawer-bar", "collapse tasks drawer");
    executedActions.push("tasks-drawer");

    // =========================================================================
    // Step 10: Global Ctrl+K Command Palette & XSS Probe
    // =========================================================================
    await cdp.clickSelector("#ctrlk-trigger", "open Command Palette");
    await cdp.waitFor(
      `Boolean(document.querySelector(".palette-modal .palette-input"))`,
      "Command Palette input focused"
    );
    await cdp.clickSelector(".palette-help-btn", "toggle palette help");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = '<script>window.__xss="pal1"</script><img src=x onerror="window.__xss=\\'pal2\\'">';
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await sleep(160);
    await assertNoXss("command-palette");

    // Run commands: start 103, 3d, matrix, top, topology, topology pve-01, grid 1x2, snippets, repos pve-01
    for (const cmd of ["start 103", "3d", "matrix", "top", "topology", "topology pve-01", "grid 1x2", "snippets", "repos pve-01"]) {
      const open = await cdp.evalJs(`Boolean(document.querySelector(".palette-modal .palette-input"))`);
      if (!open) {
        await cdp.clickSelector("#ctrlk-trigger", `open palette for ${cmd}`);
      }
      await cdp.evalJs(`(() => {
        const inp = document.querySelector(".palette-modal .palette-input");
        inp.value = ${JSON.stringify(cmd)};
        inp.dispatchEvent(new Event("input", { bubbles: true }));
        inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      })()`);
      await sleep(240);
      if (cmd === "snippets") {
        await cdp.evalJs(`document.querySelector('#snippets-drawer-root button[aria-label="Close Snippets Drawer"]')?.click()`);
        await sleep(120);
      }
    }
    await cdp.closeAllModals();
    executedActions.push("command-palette-commands-and-xss");

    // =========================================================================
    // Step 10b: Wave 3 Stage W3-2 — Multi-Cluster Fleet Switcher, Manage Modal
    //           & Fleet Galaxy Multi-Archipelago 3D Verification
    // =========================================================================
    await cdp.waitFor(
      `(document.getElementById("fleet-pill-name")?.textContent || "").includes("Production DC-1") &&
       (window.__pvePanelDiagnostics?.()?.fleet?.clusterCount || 0) === 3`,
      "W3-2 Top Bar #fleet-switcher-pill populated with 3 mock clusters",
      10000
    );

    // Open dropdown -> verify all 3 clusters + Fleet Galaxy + Manage Clusters
    await cdp.clickSelector("#fleet-switcher-pill", "open W3-2 Fleet Switcher dropdown");
    await cdp.waitFor(
      `!document.getElementById("fleet-switcher-dropdown").hidden &&
       Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-switch="prod-dc1"]')) &&
       Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-switch="edge-vn"]')) &&
       Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-switch="homelab-gpu"]')) &&
       Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-galaxy="1"]')) &&
       Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-manage="1"]'))`,
      "W3-2 Fleet Switcher dropdown lists all 3 clusters, Fleet Galaxy & Manage Clusters"
    );

    // Capture prod-dc1 baseline snapshot/metrics before switching clusters
    const prodSnapMeta = await cdp.evalJs(`(async () => {
      const snap = await (await fetch("/api/cluster/snapshot")).json();
      const res = Array.isArray(snap.resources) ? snap.resources : [];
      return {
        activeClusterId: window.__pvePanelDiagnostics?.()?.fleet?.activeClusterId || "",
        nodes: res.filter((r) => r.type === "node").map((r) => r.node).sort(),
        guestCount: res.filter((r) => r.type === "qemu" || r.type === "lxc").length,
      };
    })()`);
    if (
      prodSnapMeta.activeClusterId !== "prod-dc1" ||
      JSON.stringify(prodSnapMeta.nodes) !== JSON.stringify(["pve-01", "pve-02"])
    ) {
      throw new Error(`W3-2 unexpected prod-dc1 baseline snapshot: ${JSON.stringify(prodSnapMeta)}`);
    }

    // Switch prod-dc1 -> edge-vn and verify tree/snapshot/metrics actually swap cleanly
    await cdp.clickSelector(
      '#fleet-switcher-dropdown [data-fleet-switch="edge-vn"]',
      "switch active cluster to edge-vn"
    );
    await cdp.waitFor(
      `(document.getElementById("fleet-pill-name")?.textContent || "").includes("Vietnam Edge") &&
       Boolean(document.querySelector('.tree-row[data-resource-id="node/edge-sgn-01"]')) &&
       Boolean(document.querySelector('.tree-row[data-resource-id="node/edge-han-02"]')) &&
       Boolean(document.querySelector('.tree-row[data-resource-id="qemu/301"]')) &&
       !document.querySelector('.tree-row[data-resource-id="node/pve-01"]')`,
      "W3-2 switched to edge-vn: tree shows edge-sgn-01, edge-han-02, qemu/301 and zero stale pve-01 rows",
      10000
    );
    const edgeSnapMeta = await cdp.evalJs(`(async () => {
      const snap = await (await fetch("/api/cluster/snapshot")).json();
      const res = Array.isArray(snap.resources) ? snap.resources : [];
      return {
        activeClusterId: window.__pvePanelDiagnostics?.()?.fleet?.activeClusterId || "",
        nodes: res.filter((r) => r.type === "node").map((r) => r.node).sort(),
        guestCount: res.filter((r) => r.type === "qemu" || r.type === "lxc").length,
      };
    })()`);
    if (
      edgeSnapMeta.activeClusterId !== "edge-vn" ||
      JSON.stringify(edgeSnapMeta.nodes) !== JSON.stringify(["edge-han-02", "edge-sgn-01"]) ||
      edgeSnapMeta.guestCount !== 5 ||
      edgeSnapMeta.guestCount === prodSnapMeta.guestCount
    ) {
      throw new Error(`W3-2 edge-vn snapshot/metrics mismatch: ${JSON.stringify({ prodSnapMeta, edgeSnapMeta })}`);
    }
    await checkOverflow("w3-2-cluster-edge-vn", "1366x768");

    // Switch edge-vn -> homelab-gpu and verify tree/snapshot/metrics update to gpu-node-01 + qemu/401
    await cdp.clickSelector("#fleet-switcher-pill", "open Fleet Switcher for homelab-gpu");
    await cdp.clickSelector(
      '#fleet-switcher-dropdown [data-fleet-switch="homelab-gpu"]',
      "switch active cluster to homelab-gpu"
    );
    await cdp.waitFor(
      `(document.getElementById("fleet-pill-name")?.textContent || "").includes("AI GPU Lab") &&
       Boolean(document.querySelector('.tree-row[data-resource-id="node/gpu-node-01"]')) &&
       Boolean(document.querySelector('.tree-row[data-resource-id="qemu/401"]')) &&
       !document.querySelector('.tree-row[data-resource-id="node/edge-sgn-01"]')`,
      "W3-2 switched to homelab-gpu: tree shows gpu-node-01 & qemu/401 with zero stale edge-vn rows",
      10000
    );
    const gpuSnapMeta = await cdp.evalJs(`(async () => {
      const snap = await (await fetch("/api/cluster/snapshot")).json();
      const res = Array.isArray(snap.resources) ? snap.resources : [];
      return {
        activeClusterId: window.__pvePanelDiagnostics?.()?.fleet?.activeClusterId || "",
        nodes: res.filter((r) => r.type === "node").map((r) => r.node).sort(),
        guestCount: res.filter((r) => r.type === "qemu" || r.type === "lxc").length,
      };
    })()`);
    if (
      gpuSnapMeta.activeClusterId !== "homelab-gpu" ||
      JSON.stringify(gpuSnapMeta.nodes) !== JSON.stringify(["gpu-node-01"]) ||
      gpuSnapMeta.guestCount !== 4
    ) {
      throw new Error(`W3-2 homelab-gpu snapshot/metrics mismatch: ${JSON.stringify(gpuSnapMeta)}`);
    }
    executedActions.push("w3-2-cluster-switch-prod-edge-gpu");

    // Stage R3 (§6.1): Verify gpu-node-01 warn thermal badge (74.0°C -> 70-84°C warn) & 318.5 W power draw
    await selectTreeResource("node/gpu-node-01");
    await clickWorkspaceTab("summary", "R3 gpu-node-01 summary sensors");
    visitedScreens.push("node/gpu-node-01/summary");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-node-sensor-temp="1"]')) &&
       Boolean(document.querySelector('#workspace [data-node-sensor-power="1"]'))`,
      "R3 Node gpu-node-01 warn thermal & wattage sensor badges rendered",
      8000
    );
    const gpuSensors = await cdp.evalJs(`(() => {
      const tempEl = document.querySelector('#workspace [data-node-sensor-temp="1"]');
      const powerEl = document.querySelector('#workspace [data-node-sensor-power="1"]');
      const detailsEl = document.querySelector('#workspace [data-node-sensors-breakdown="1"]');
      return {
        tempVariant: tempEl?.dataset?.sensorVariant || "",
        tempHasWarn: Boolean(tempEl?.classList?.contains("badge-warn")),
        tempText: (tempEl?.textContent || "").trim(),
        powerText: (powerEl?.textContent || "").trim(),
        summaryText: (detailsEl?.querySelector("summary")?.textContent || "").trim(),
      };
    })()`);
    if (
      gpuSensors.tempVariant !== "warn" ||
      !gpuSensors.tempHasWarn ||
      gpuSensors.tempText !== `${L.sensorTempPrefix} 74.0°C` ||
      gpuSensors.powerText !== `${L.sensorPowerPrefix} 318.5 W` ||
      gpuSensors.summaryText !== `${L.sensorDetailsPrefix}5)`
    ) {
      throw new Error(`R3 Node gpu-node-01 warn sensor badge check failed: ${JSON.stringify(gpuSensors)}`);
    }
    await checkOverflow("r3-node-sensors-gpu01-1366", "1366x768");

    // Open Manage Clusters modal -> verify validation, R3 pveum wizard, protected seed buttons, XSS probe & zero secret exposure
    await cdp.clickSelector("#fleet-switcher-pill", "open Fleet Switcher for Manage Clusters");
    await cdp.clickSelector(
      '#fleet-switcher-dropdown [data-fleet-manage="1"]',
      "open Manage Clusters modal"
    );
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root [data-fleet-row]").length === 3 &&
       Boolean(document.querySelector('#modal-root [data-fleet-modal-protected="prod-dc1"]'))`,
      "W3-2 Manage Clusters modal rendered 3 protected seed clusters"
    );

    // Stage R3 (§6.2): Verify 1-Click pveum Wizard inside Manage Clusters -> Add Cluster modal
    await verifyPveumWizardUi(
      '#modal-root [data-pveum-wizard="fleet-add"]',
      L.pveumFleetToggle,
      "r3-manage-clusters-pveum-1366",
      {
        testCustomValid: false,
        badField: "realm",
        badValue: "pam$(whoami)",
        expectedErrNeedle: L.pveumErrRealm,
      }
    );
    executedActions.push("r3-manage-clusters-pveum-wizard-presets-and-overflow");
    await cdp.evalJs(`(() => {
      const idEl = document.querySelector('#modal-root [data-fleet-field="id"]');
      const nameEl = document.querySelector('#modal-root [data-fleet-field="name"]');
      const urlEl = document.querySelector('#modal-root [data-fleet-field="pve_urls"]');
      idEl.value = "../bad-cluster";
      nameEl.value = '<img src=x onerror="window.__xss=\\'fleet\\'">';
      urlEl.value = "not-a-valid-url";
    })()`);
    await cdp.clickSelector('#modal-root [data-fleet-add-submit="1"]', "test Manage Clusters client validation");
    await cdp.waitFor(
      `!document.querySelector('#modal-root [data-fleet-form-error="1"]')?.hidden`,
      "W3-2 Manage Clusters modal displayed client validation error without triggering HTTP 4xx"
    );
    await assertNoXss("w3-2-manage-clusters");
    const manageSecrets = await cdp.evalJs(`(() => {
      const txt = document.getElementById("modal-root")?.textContent || "";
      return txt.includes("22222222-2222") || txt.includes("33333333-3333") || txt.includes("PVEAPIToken=");
    })()`);
    if (manageSecrets) {
      throw new Error("W3-2 Manage Clusters modal exposed secret token material in DOM");
    }
    await cdp.closeAllModals();
    executedActions.push("w3-2-manage-clusters-modal-validation");

    // Open Fleet Galaxy via Top Bar dropdown -> verify aggregate metrics + 3-archipelago 3D canvas + v0.2.1 full-viewport & mutual-exclusion gates + RAF cleanup
    await cdp.clickSelector("#fleet-switcher-pill", "open Fleet Switcher for Fleet Galaxy");
    await cdp.clickSelector(
      '#fleet-switcher-dropdown [data-fleet-galaxy="1"]',
      "open Fleet Galaxy view"
    );
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-fleet-galaxy-view="1"]')) &&
       document.querySelectorAll('#workspace [data-galaxy-cluster-card]').length === 3 &&
       (document.querySelector('#workspace [data-galaxy-kpi="nodes"] .kpi-value')?.textContent || "").includes("5") &&
       Boolean(document.querySelector('#workspace canvas.prism-canvas')) &&
       (window.__pvePanelDiagnostics?.()?.prism3d?.activeInstances || 0) === 1 &&
       (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.archipelagoCount || 0) === 3 &&
       (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.nodeCount || 0) === 5 &&
       (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.galaxyParticleCount || 0) >= 8000`,
      "W3-2 + U21-1 Fleet Galaxy rendered 3 cluster cards, 5 global nodes, 3-archipelago volumetric 3D spiral galaxy (>=8000 particles)",
      12000
    );

    // Stage U21-4 Check 2a: Full-Viewport Fleet Galaxy 3D Canvas Geometry Gate at 1366x768 & 1920x1080
    for (const [vw, vh, vpLabel] of [
      [1366, 768, "1366x768"],
      [1920, 1080, "1920x1080"],
    ]) {
      await cdp.setViewport(vw, vh, false);
      await sleep(180);
      const galGeom = await cdp.evalJs(`(() => {
        const c = document.querySelector('#workspace canvas.prism-canvas');
        if (!c) return null;
        const r = c.getBoundingClientRect();
        const visTop = Math.max(r.top, 0);
        const visBot = Math.min(r.bottom, window.innerHeight);
        const visH = Math.max(0, visBot - visTop);
        const ratio = visH / window.innerHeight;
        return {
          top: Math.round(r.top),
          height: Math.round(r.height),
          visH: Math.round(visH),
          ratio: Number(ratio.toFixed(3)),
          overflow: document.documentElement.scrollWidth - window.innerWidth,
        };
      })()`);
      if (
        !galGeom ||
        galGeom.top >= 140 ||
        galGeom.ratio < 0.75 ||
        galGeom.overflow > 1
      ) {
        throw new Error(
          `U21-1 Fleet Galaxy 3D canvas viewport gate failed at ${vpLabel}: ${JSON.stringify(galGeom)}`
        );
      }
    }
    await cdp.setViewport(1366, 768, false);
    await sleep(140);

    // Verify segmented mode switch (Galaxy 3D <-> Fleet Details & Table)
    await cdp.clickSelector(
      '#workspace [data-galaxy-view-mode-btn="details"]',
      "U21-1 switch Fleet Galaxy to Details & Table"
    );
    await cdp.waitFor(
      `!document.querySelector('#workspace [data-galaxy-details-pane="1"]')?.hidden &&
       Boolean(document.querySelector('#workspace [data-galaxy-stage-wrap="1"]')?.hidden)`,
      "U21-1 Fleet Details & Table pane shown on 1 click",
      6000
    );
    await checkOverflow("u21-fleet-galaxy-details", "1366x768");
    await cdp.clickSelector(
      '#workspace [data-galaxy-details-pane="1"] [data-galaxy-view-mode-btn="3d"]',
      "U21-1 switch back to Galaxy 3D"
    );
    await cdp.waitFor(
      `!document.querySelector('#workspace [data-galaxy-stage-wrap="1"]')?.hidden &&
       Boolean(document.querySelector('#workspace [data-galaxy-details-pane="1"]')?.hidden)`,
      "U21-1 Galaxy 3D full-viewport stage restored",
      6000
    );
    await checkOverflow("w3-2-fleet-galaxy", "1366x768");
    executedActions.push("u21-fleet-galaxy-full-viewport-and-spiral-3d-geometry");

    // Stage U21-4 Check 1: Cluster Switcher Strict Mutual-Exclusion Highlight Check
    // Currently in All Clusters (Fleet Galaxy) -> ONLY All Clusters (.cluster-item.active) must be active!
    const assertClusterExclusion = async (expectedClusterId, stepLabel) => {
      const state = await cdp.evalJs(`(() => {
        const actives = Array.from(document.querySelectorAll('.cluster-item.active'));
        return {
          count: actives.length,
          ids: actives.map((n) => n.dataset.clusterId || n.dataset.fleetSwitch || (n.dataset.fleetGalaxy ? "__all__" : "")),
          indActiveCount: document.querySelectorAll('#fleet-switcher-dropdown [data-fleet-switch].active').length,
          galaxyActive: Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-galaxy="1"]')?.classList.contains('active')),
        };
      })()`);
      if (
        state.count !== 1 ||
        state.ids[0] !== expectedClusterId ||
        (expectedClusterId === "__all__" && (!state.galaxyActive || state.indActiveCount !== 0)) ||
        (expectedClusterId !== "__all__" && (state.galaxyActive || state.indActiveCount !== 1))
      ) {
        throw new Error(
          `U21-2 Cluster Switcher mutual exclusion failed at '${stepLabel}' (expected ${expectedClusterId}): ${JSON.stringify(state)}`
        );
      }
    };

    await assertClusterExclusion("__all__", "in All Clusters (Fleet Galaxy)");
    // Also verify Manage Clusters modal mutual exclusion while in All Clusters
    await cdp.clickSelector("#fleet-switcher-pill", "U21-2 open switcher to inspect Manage Clusters in Galaxy mode");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-manage="1"]', "U21-2 open Manage Clusters in Galaxy mode");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root [data-fleet-galaxy-row="1"]')?.classList.contains('active')) &&
       document.querySelectorAll('#modal-root [data-fleet-row].active').length === 0 &&
       document.querySelectorAll('#modal-root [data-fleet-row]').length === 3`,
      "U21-2 Manage Clusters modal highlights ONLY All Clusters row when in Fleet Galaxy mode",
      6000
    );
    await cdp.closeAllModals();

    // Toggle All Clusters -> prod-dc1 -> All Clusters -> edge-vn -> All Clusters -> homelab-gpu
    for (const [targetId, selector, expectedLabel] of [
      ["prod-dc1", '#fleet-switcher-dropdown [data-fleet-switch="prod-dc1"]', "Production DC-1"],
      ["__all__", '#fleet-switcher-dropdown [data-fleet-galaxy="1"]', null],
      ["edge-vn", '#fleet-switcher-dropdown [data-fleet-switch="edge-vn"]', "Vietnam Edge"],
      ["__all__", '#fleet-switcher-dropdown [data-fleet-galaxy="1"]', null],
      ["homelab-gpu", '#fleet-switcher-dropdown [data-fleet-switch="homelab-gpu"]', "AI GPU Lab"],
    ]) {
      await cdp.clickSelector("#fleet-switcher-pill", `U21-2 open switcher -> ${targetId}`);
      await cdp.clickSelector(selector, `U21-2 select ${targetId}`);
      if (targetId === "__all__") {
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace [data-fleet-galaxy-view="1"]'))`,
          "U21-2 returned to Fleet Galaxy",
          10000
        );
      } else {
        await cdp.waitFor(
          `(document.getElementById("fleet-pill-name")?.textContent || "").includes(${JSON.stringify(expectedLabel)}) &&
           !document.querySelector('#workspace [data-fleet-galaxy-view="1"]')`,
          `U21-2 switched cleanly to ${targetId}`,
          10000
        );
      }
      await assertClusterExclusion(targetId, `after selecting ${targetId}`);
    }
    executedActions.push("u21-cluster-switcher-strict-mutual-exclusion");

    // Re-open Fleet Galaxy briefly then navigate away via tab to verify strict 3D RAF teardown
    await cdp.clickSelector("#fleet-switcher-pill", "open Fleet Switcher for RAF teardown check");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-galaxy="1"]', "open Fleet Galaxy for RAF teardown");
    await cdp.waitFor(
      `(window.__pvePanelDiagnostics?.()?.prism3d?.activeInstances || 0) === 1`,
      "Fleet Galaxy 3D instance mounted before RAF teardown check",
      10000
    );
    await clickWorkspaceTab("summary", "leave Fleet Galaxy to summary");
    await cdp.waitFor(
      `window.__pvePanelDiagnostics?.()?.prism3d?.activeInstances === 0 &&
       window.__pvePanelDiagnostics?.()?.prism3d?.rafActive === false`,
      "W3-2 Fleet Galaxy 3D RAF immediately stopped and instance cleaned up on unmount",
      8000
    );
    executedActions.push("w3-2-fleet-galaxy-multi-archipelago-and-raf-cleanup");

    // Switch back to prod-dc1 via Ctrl+K command palette before Step 11 multi-viewport audit
    await cdp.clickSelector("#ctrlk-trigger", "open palette for cluster prod-dc1");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = "cluster prod-dc1";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    })()`);
    await cdp.waitFor(
      `(document.getElementById("fleet-pill-name")?.textContent || "").includes("Production DC-1") &&
       Boolean(document.querySelector('.tree-row[data-resource-id="node/pve-01"]')) &&
       Boolean(document.querySelector('.tree-row[data-resource-id="qemu/100"]'))`,
      "W3-2 Ctrl+K 'cluster prod-dc1' restored Production DC-1 cleanly",
      10000
    );
    executedActions.push("w3-2-palette-cluster-switch-restore");

    // Wave 3 W3-3: Verify Ctrl+K `trace 100` jumps directly to Guest 100 Firewall Packet Tracer
    await cdp.clickSelector("#ctrlk-trigger", "open palette for trace 100");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = "trace 100";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    })()`);
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace .fwsim-card[data-fw-sim-scope="guest"]')) &&
       (document.querySelector("#workspace .ws-title")?.textContent || "").includes("100")`,
      "W3-3 Ctrl+K 'trace 100' navigated to VM 100 Firewall Packet Tracer",
      8000
    );
    executedActions.push("w3-3-palette-trace-command");

    // =========================================================================
    // Step 10c: Wave 3 Stage W3-4 — Blueprint Studio, 3-Node K3s Stack Deploy,
    //           Save as Blueprint Capture & 4-Tab CLI/IaC Exporter Verification
    // =========================================================================
    // 1. Navigate to Blueprint Studio via Datacenter -> Ops -> Blueprints sub-pill & verify 4 built-ins
    await selectTreeResource("datacenter");
    await clickWorkspaceTab("blueprints", "W3-4 open Blueprint Studio tab");
    await cdp.waitFor(
      `document.querySelectorAll('#workspace [data-blueprint-card][data-blueprint-builtin="1"]').length === 4`,
      "W3-4 Blueprint Studio rendered all 4 seeded built-in blueprints",
      8000
    );
    await checkOverflow("w3-4-blueprint-studio", "1366x768");

    // 2. Deploy 3-Node K3s Kubernetes Stack via Stack Deployer wizard (sequential VMIDs + CIDR + What-If)
    await cdp.clickSelector(
      '#workspace [data-bp-deploy="builtin-k3s-stack"]',
      "W3-4 launch Stack Deployer on 3-Node K3s Stack"
    );
    await cdp.waitFor(
      `document.querySelectorAll('#modal-root tr[data-stack-plan-vmid]').length === 3 &&
       Boolean(document.querySelector('#modal-root .whatif-panel'))`,
      "W3-4 Stack Deployer rendered 3-node allocation preview & U6 What-If panel",
      10000
    );
    await cdp.evalJs(`(() => {
      const ipSel = document.querySelector('#modal-root select[data-stack-field="ip_mode"]');
      if (ipSel) {
        ipSel.value = "static";
        ipSel.dispatchEvent(new Event("change", { bubbles: true }));
      }
      const nodeSel = document.querySelector('#modal-root select[data-stack-field="target_node"]');
      if (nodeSel && Array.from(nodeSel.options).some((o) => o.value === "pve-02")) {
        nodeSel.value = "pve-02";
        nodeSel.dispatchEvent(new Event("change", { bubbles: true }));
      }
    })()`);
    await cdp.waitFor(
      `(() => {
        const txt = document.querySelector("#modal-root .stack-plan-host")?.textContent || "";
        return txt.includes("k3s-node-1") && txt.includes("k3s-node-3") && txt.includes("192.168.10.210/24");
      })()`,
      "W3-4 Stack Deployer previewed k3s-node-1..3 with sequential static CIDRs",
      8000
    );
    const k3sPlannedVmids = await cdp.evalJs(
      `Array.from(document.querySelectorAll("#modal-root tr[data-stack-plan-vmid]")).map((r) => Number(r.dataset.stackPlanVmid))`
    );
    if (
      k3sPlannedVmids.length !== 3 ||
      k3sPlannedVmids[1] <= k3sPlannedVmids[0] ||
      k3sPlannedVmids[2] <= k3sPlannedVmids[1]
    ) {
      throw new Error(`W3-4 expected 3 strictly ascending sequential VMIDs, got ${JSON.stringify(k3sPlannedVmids)}`);
    }
    await cdp.clickSelector('#modal-root [data-stack-deploy-submit="1"]', "W3-4 submit 3-Node K3s stack deploy");
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
      "W3-4 Stack Deployer completed and closed modal",
      12000
    );
    // Collapse task drawer if opened by deploy
    const drawerOpenAfterDeploy = await cdp.evalJs(
      `!document.getElementById("tasks-drawer").classList.contains("collapsed")`
    );
    if (drawerOpenAfterDeploy) {
      await cdp.clickSelector("#tasks-drawer .tasks-drawer-bar", "collapse tasks drawer after K3s deploy");
    }
    await cdp.waitFor(
      `Boolean(document.querySelector(${JSON.stringify(`.tree-row[data-resource-id="qemu/${k3sPlannedVmids[0]}"]`)})) &&
       Boolean(document.querySelector(${JSON.stringify(`.tree-row[data-resource-id="qemu/${k3sPlannedVmids[2]}"]`)}))`,
      "W3-4 deployed 3-Node K3s sequential VMIDs appeared in live Left Resource Tree",
      10000
    );
    executedActions.push("w3-4-k3s-3node-stack-preview-and-deploy");

    // 3. Save as Blueprint from Guest qemu/100 header (with XSS probe in description) -> appears in studio
    await selectTreeResource("qemu/100");
    await cdp.clickSelector('#workspace [data-guest-save-blueprint="1"]', "W3-4 click Save as Blueprint on VM 100");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root input[name="title"]'))`,
      "W3-4 Save as Blueprint modal opened prefilled"
    );
    await cdp.evalJs(`(() => {
      const t = document.querySelector('#modal-root input[name="title"]');
      const d = document.querySelector('#modal-root textarea[name="description"]');
      if (t) {
        t.value = "QA Captured K8s Blueprint";
        t.dispatchEvent(new Event("input", { bubbles: true }));
      }
      if (d) {
        d.value = '<img src=x onerror="window.__xss=\\'bp_desc\\'">Captured from VM 100';
        d.dispatchEvent(new Event("input", { bubbles: true }));
      }
    })()`);
    await cdp.clickButtonByText("Save Blueprint", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelectorAll("#modal-root .modal-backdrop").length === 0`,
      "W3-4 Save as Blueprint submitted"
    );
    await assertNoXss("w3-4-save-blueprint");
    executedActions.push("w3-4-save-guest-as-blueprint");

    // 4. Guest Export / IaC modal on qemu/100: 4 tabs + copy + cipassword redacted by default + reveal toggle
    await cdp.clickSelector('#workspace [data-guest-export-iac="1"]', "W3-4 open Guest Export / IaC modal");
    await cdp.waitFor(
      `document.querySelectorAll('#modal-root [data-iac-tab]').length === 4 &&
       (document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("qm create 100") &&
       (document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("<REDACTED_PASSWORD>")`,
      "W3-4 Guest Export modal loaded Proxmox CLI tab with <REDACTED_PASSWORD> by default",
      8000
    );
    const guestExpCheck = await cdp.evalJs(`(() => {
      const revealCb = document.querySelector('#modal-root [data-iac-reveal-toggle="1"]');
      const tabLabels = Array.from(document.querySelectorAll('#modal-root [data-iac-tab]')).map((b) => (b.textContent || "").trim());
      const redactedToks = document.querySelectorAll('#modal-root .iac-tok-redacted').length;
      const highlightToks = document.querySelectorAll('#modal-root [data-iac-code="1"] [class^="iac-tok-"]').length;
      return { revealCheckedDefault: Boolean(revealCb?.checked), tabLabels, redactedToks, highlightToks };
    })()`);
    const expectedTabLabels = ["Proxmox CLI", "Terraform", "Ansible", "Cloud-Init YAML"];
    if (
      guestExpCheck.revealCheckedDefault !== false ||
      guestExpCheck.redactedToks < 1 ||
      guestExpCheck.highlightToks < 5 ||
      JSON.stringify(guestExpCheck.tabLabels) !== JSON.stringify(expectedTabLabels)
    ) {
      throw new Error(`W3-4 Guest Export tabs/syntax/redaction failed: ${JSON.stringify(guestExpCheck)}`);
    }
    for (const [tabId, expectedNeedle] of [
      ["terraform", "proxmox_virtual_environment_vm"],
      ["ansible", "community.general.proxmox_kvm"],
      ["cloud_init", "#cloud-config"],
      ["cli", "qm create 100"],
    ]) {
      await cdp.clickSelector(`#modal-root [data-iac-tab="${tabId}"]`, `W3-4 switch Guest Export tab to ${tabId}`);
      await cdp.waitFor(
        `(document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes(${JSON.stringify(expectedNeedle)}) &&
         (document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("<REDACTED_PASSWORD>")`,
        `W3-4 Guest Export tab ${tabId} rendered expected syntax & redaction`
      );
    }
    await cdp.clickSelector('#modal-root [data-iac-copy="1"]', "W3-4 copy Guest Export code");
    await sleep(120);
    // Toggle Reveal secrets ON -> <REDACTED_PASSWORD> replaced cleanly, zero PVE token leak
    await cdp.clickSelector('#modal-root [data-iac-reveal-toggle="1"]', "W3-4 toggle Reveal secrets ON");
    await cdp.waitFor(
      `document.querySelector('#modal-root [data-iac-code="1"]')?.dataset?.iacRevealed === "true" &&
       !(document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("<REDACTED_PASSWORD>")`,
      "W3-4 Reveal secrets toggle updated Guest Export code cleanly",
      8000
    );
    const leakedSecretInExport = await cdp.evalJs(`(() => {
      const txt = document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "";
      return txt.includes("PVEAPIToken=") || txt.includes("PVEAuthCookie=");
    })()`);
    if (leakedSecretInExport) {
      throw new Error("W3-4 Guest Export leaked PVE token/cookie when reveal_secrets=true");
    }
    await cdp.closeAllModals();
    executedActions.push("w3-4-guest-export-4tabs-copy-redaction-reveal");

    // 5. Return to Blueprint Studio via Ctrl+K `blueprints`, verify captured blueprint, export it, then delete it
    await cdp.clickSelector("#ctrlk-trigger", "open palette for blueprints");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = "blueprints";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    })()`);
    await cdp.waitFor(
      `(document.querySelector('#workspace [data-blueprints-studio="1"]')?.textContent || "").includes("QA Captured K8s Blueprint")`,
      "W3-4 Ctrl+K 'blueprints' opened Blueprint Studio showing captured VM 100 blueprint",
      8000
    );
    await assertNoXss("w3-4-studio-captured-card");
    const capturedCardId = await cdp.evalJs(`(() => {
      const cards = Array.from(document.querySelectorAll('#workspace [data-blueprint-card][data-blueprint-builtin="0"]'));
      const hit = cards.find((c) => (c.textContent || "").includes("QA Captured K8s Blueprint"));
      return hit ? hit.dataset.blueprintCard : null;
    })()`);
    if (!capturedCardId) {
      throw new Error("W3-4 captured blueprint card ID not found in Blueprint Studio");
    }
    // Blueprint Export 4 tabs
    await cdp.clickSelector(
      `#workspace [data-bp-export="${capturedCardId}"]`,
      "W3-4 open Blueprint Export / IaC modal"
    );
    await cdp.waitFor(
      `document.querySelectorAll('#modal-root [data-iac-tab]').length === 4 &&
       (document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("qm create")`,
      "W3-4 Blueprint Export modal rendered 4 tabs & CLI snippet",
      8000
    );
    await cdp.clickSelector('#modal-root [data-iac-tab="terraform"]', "W3-4 Blueprint Export Terraform tab");
    await cdp.waitFor(
      `(document.querySelector('#modal-root [data-iac-code="1"]')?.textContent || "").includes("proxmox_virtual_environment_vm")`,
      "W3-4 Blueprint Export Terraform tab rendered"
    );
    await cdp.closeAllModals();

    // Delete custom captured blueprint
    await cdp.clickSelector(
      `#workspace [data-bp-delete="${capturedCardId}"]`,
      "W3-4 delete captured blueprint"
    );
    await cdp.clickButtonByText("Delete Blueprint", "#modal-root", true);
    await cdp.waitFor(
      `!document.querySelector(${JSON.stringify(`#workspace [data-blueprint-card="${capturedCardId}"]`)})`,
      "W3-4 custom captured blueprint removed from studio",
      8000
    );
    executedActions.push("w3-4-blueprint-export-delete-and-palette-command");

    // =========================================================================
    // Step 10d: Wave 3 Stage W3-5 (Config Time-Machine Journal, Diff & 1-Click Rollback)
    // =========================================================================
    // 1. Open Guest VM 100 Time-Machine via Ctrl+K `timemachine 100`
    await cdp.clickSelector("#ctrlk-trigger", "W3-5 open palette for timemachine 100");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = "timemachine 100";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    })()`);
    await cdp.waitFor(
      `document.querySelectorAll('#workspace [data-tm-rev-id]').length >= 4 &&
       Boolean(document.querySelector('#workspace [data-tm-rev-id="rev-seed-guest-100-04"]'))`,
      "W3-5 VM 100 Time-Machine timeline loaded >=4 seeded revisions",
      8000
    );

    // 2. Select seeded rev-seed-guest-100-04 and assert +, ~, -, and masked cipassword
    await cdp.clickSelector(
      '#workspace [data-tm-rev-id="rev-seed-guest-100-04"]',
      "W3-5 select seeded VM 100 rev 4"
    );
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace .tm-diff-table .tm-op-added')) &&
       Boolean(document.querySelector('#workspace .tm-diff-table .tm-op-modified')) &&
       Boolean(document.querySelector('#workspace .tm-diff-table .tm-op-removed')) &&
       (document.querySelector('#workspace tr[data-tm-diff-key="cipassword"] .tm-val-after')?.textContent || "").trim() === "**********"`,
      "W3-5 VM 100 seeded diff displayed +, ~, - and masked cipassword",
      6000
    );
    const tmLeakCheck = await cdp.evalJs(`(() => {
      const txt = document.querySelector('#workspace [data-time-machine-panel="1"]')?.textContent || "";
      return txt.includes("seed-rotated-secret") || txt.includes("seed-initial-secret") || txt.includes("PVEAPIToken=") || txt.includes("PVEAuthCookie=");
    })()`);
    if (tmLeakCheck) {
      throw new Error("W3-5 Time-Machine panel leaked secret/token text");
    }
    await assertNoXss("w3-5-guest-seeded-diff");
    await checkOverflow("qemu/100/timemachine", "1366x768");
    executedActions.push("w3-5-guest-seeded-timeline-diff-and-masking");

    // 3. Trigger guest memory mutation via Hardware tab UI -> verify new journal entry -> 1-Click Rollback -> verify UI reverts
    await clickWorkspaceTab("hardware", "W3-5 switch to VM 100 Hardware");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace button[data-hw-edit-key="memory"]'))`,
      "W3-5 Hardware memory edit button rendered",
      8000
    );
    await cdp.clickSelector('#workspace button[data-hw-edit-key="memory"]', "W3-5 open Edit Memory modal");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root input[type="number"]'))`,
      "W3-5 Edit Memory modal opened"
    );
    await cdp.evalJs(`(() => {
      const inp = document.querySelector('#modal-root input[type="number"]');
      inp.value = "14336";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await cdp.clickButtonByText("Save Memory", "#modal-root", true);
    await cdp.waitFor(
      `(document.querySelector('#workspace')?.textContent || "").includes("14336")`,
      "W3-5 Hardware table reflected pending memory 14336",
      8000
    );

    // Open Time-Machine modal from Hardware toolbar button -> verify new 14336 revision -> close modal
    await cdp.clickSelector('#workspace [data-guest-open-timemachine="hardware"]', "W3-5 open Time-Machine modal from Hardware");
    await cdp.waitFor(
      `(document.querySelector('#modal-root [data-tm-diff-pane="1"]')?.textContent || "").includes("14336")`,
      "W3-5 Hardware Time-Machine modal showed newly recorded memory 14336 revision",
      8000
    );
    await cdp.closeAllModals();

    // Switch to Guest Time-Machine tab, select previous revision (index 1), and execute 1-Click Rollback
    await clickWorkspaceTab("timemachine", "W3-5 open VM 100 Time-Machine tab");
    await cdp.waitFor(
      `(document.querySelector('#workspace [data-tm-diff-pane="1"]')?.textContent || "").includes("14336")`,
      "W3-5 Guest Time-Machine tab loaded latest 14336 revision",
      8000
    );
    const prevGuestRevId = await cdp.evalJs(
      `document.querySelector('#workspace .tm-rev-item[data-tm-rev-index="1"]')?.dataset?.tmRevId || ""`
    );
    if (!prevGuestRevId) {
      throw new Error("W3-5 expected previous revision at index 1 on VM 100");
    }
    await cdp.clickSelector(
      `#workspace .tm-rev-item[data-tm-rev-id="${prevGuestRevId}"]`,
      "W3-5 select pre-mutation revision on VM 100"
    );
    await sleep(120);
    await cdp.clickSelector('#workspace [data-tm-rollback="1"]', "W3-5 click 1-Click Rollback on VM 100");
    await cdp.clickButtonByText("Rollback to This Revision", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelector('#workspace .tm-rev-item[data-tm-rev-index="0"]')?.dataset?.tmIsRollback === "1"`,
      "W3-5 Guest rollback recorded new Rollback entry at top of timeline",
      10000
    );

    // Return to Hardware tab and assert 14336 reverted cleanly in UI
    await clickWorkspaceTab("hardware", "W3-5 return to VM 100 Hardware after rollback");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace button[data-hw-edit-key="memory"]')) &&
       !(document.querySelector('#workspace')?.textContent || "").includes("14336")`,
      "W3-5 Hardware tab confirmed memory 14336 reverted after rollback",
      8000
    );
    executedActions.push("w3-5-guest-mutate-and-1click-rollback");

    // 4. Open Node pve-01 Network Time-Machine via Ctrl+K `journal pve-01`, inspect diff, rollback to rev 3 (restores vlan99), then restore rev 4
    await cdp.clickSelector("#ctrlk-trigger", "W3-5 open palette for journal pve-01");
    await cdp.evalJs(`(() => {
      const inp = document.querySelector(".palette-modal .palette-input");
      inp.value = "journal pve-01";
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    })()`);
    await cdp.waitFor(
      `document.querySelector('#workspace [data-node-net-subtab="timemachine"]')?.getAttribute("aria-selected") === "true" &&
       document.querySelectorAll('#workspace [data-tm-rev-id]').length >= 4 &&
       Boolean(document.querySelector('#workspace [data-tm-rev-id="rev-seed-net-pve01-04"]'))`,
      "W3-5 Ctrl+K 'journal pve-01' opened Node pve-01 Network Time-Machine with >=4 seeded revisions",
      8000
    );
    await cdp.clickSelector(
      '#workspace [data-tm-rev-id="rev-seed-net-pve01-04"]',
      "W3-5 inspect pve-01 network rev 4 diff"
    );
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace tr[data-tm-diff-key="vmbr1"][data-tm-diff-op="added"]')) &&
       Boolean(document.querySelector('#workspace tr[data-tm-diff-key="eno4"][data-tm-diff-op="modified"]')) &&
       Boolean(document.querySelector('#workspace tr[data-tm-diff-key="vlan99"][data-tm-diff-op="removed"]'))`,
      "W3-5 pve-01 network rev 4 diff rendered + vmbr1, ~ eno4, - vlan99",
      6000
    );
    await checkOverflow("node/pve-01/network/timemachine", "1366x768");

    await cdp.clickSelector(
      '#workspace [data-tm-rev-id="rev-seed-net-pve01-03"]',
      "W3-5 select pve-01 network rev 3 (with vlan99)"
    );
    await sleep(120);
    await cdp.clickSelector('#workspace [data-tm-rollback="1"]', "W3-5 click 1-Click Rollback on pve-01 network rev 3");
    await cdp.clickButtonByText("Rollback to This Revision", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelector('#workspace .tm-rev-item[data-tm-rev-index="0"]')?.dataset?.tmIsRollback === "1"`,
      "W3-5 pve-01 network rollback recorded new Rollback entry",
      10000
    );
    await cdp.clickSelector('#workspace [data-node-net-subtab="interfaces"]', "W3-5 inspect pve-01 interfaces after rollback to rev 3");
    await cdp.waitFor(
      `(document.querySelector('#workspace')?.textContent || "").includes("vlan99")`,
      "W3-5 pve-01 Interfaces table confirmed vlan99 restored",
      8000
    );

    // Restore rev-seed-net-pve01-04 so pve-01 returns to pristine vmbr1 state
    await cdp.clickSelector('#workspace [data-node-net-subtab="timemachine"]', "W3-5 return to pve-01 Network Time-Machine");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-tm-rev-id="rev-seed-net-pve01-04"]'))`,
      "W3-5 pve-01 Network Time-Machine reloaded"
    );
    await cdp.clickSelector('#workspace [data-tm-rev-id="rev-seed-net-pve01-04"]', "W3-5 select pve-01 rev 4");
    await sleep(100);
    await cdp.clickSelector('#workspace [data-tm-rollback="1"]', "W3-5 restore pve-01 rev 4");
    await cdp.clickButtonByText("Rollback to This Revision", "#modal-root", true);
    await cdp.waitFor(
      `document.querySelector('#workspace .tm-rev-item[data-tm-rev-index="0"]')?.dataset?.tmIsRollback === "1"`,
      "W3-5 pve-01 restore to rev 4 recorded",
      10000
    );
    await cdp.clickSelector('#workspace [data-node-net-subtab="interfaces"]', "W3-5 confirm vmbr1 restored on pve-01");
    await cdp.waitFor(
      `(document.querySelector('#workspace')?.textContent || "").includes("vmbr1") &&
       !(document.querySelector('#workspace')?.textContent || "").includes("vlan99")`,
      "W3-5 pve-01 Interfaces table confirmed vmbr1 restored & vlan99 removed",
      8000
    );
    executedActions.push("w3-5-node-network-timemachine-diff-and-rollback");

    // =========================================================================
    // Step 10e: Wave 3 Stage W3-6 — Independent Security, XSS, Redaction &
    //           60-Cycle Multi-Cluster + Wave 3 Stress Leak Audit (Active PiP)
    // =========================================================================
    // Part A1: Direct XSS & Token-Redaction Probe via Runtime Cluster Add -> Dropdown -> Galaxy -> Delete
    const prodMockUrl = await cdp.evalJs(`(async () => {
      const r = await fetch("/api/clusters");
      const j = await r.json();
      const prod = (j.clusters || []).find((c) => c.id === "prod-dc1");
      return prod?.urls?.[0] || "";
    })()`);
    if (!prodMockUrl) {
      throw new Error("W3-6: could not resolve prod-dc1 mock URL from /api/clusters");
    }

    await cdp.clickSelector("#fleet-switcher-pill", "W3-6 open Fleet Switcher for XSS runtime cluster");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-manage="1"]', "W3-6 open Manage Clusters modal");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root [data-fleet-field="id"]'))`,
      "W3-6 Manage Clusters modal open"
    );
    await cdp.evalJs(`(() => {
      const setF = (name, val) => {
        const el = document.querySelector('#modal-root [data-fleet-field="' + name + '"]');
        if (el) {
          el.value = val;
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }
      };
      setF("id", "w36-xss-rt");
      setF("name", '<img src=x onerror="window.__xss=\\'w36_cluster\\'">W36 Edge');
      setF("pve_urls", ${JSON.stringify(prodMockUrl)});
      setF("token", "root@pam!w36secret=deadbeef-cafe-4321-8765-abcdef012345");
    })()`);
    await cdp.clickSelector('#modal-root [data-fleet-add-submit="1"]', "W3-6 submit runtime cluster with XSS name & secret token");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root [data-fleet-row="w36-xss-rt"]'))`,
      "W3-6 runtime cluster w36-xss-rt added to Manage Clusters list",
      10000
    );
    await assertNoXss("w3-6-runtime-cluster-modal");
    const rtLeakCheck = await cdp.evalJs(`(async () => {
      const r = await fetch("/api/clusters");
      const raw = await r.text();
      const domTxt = document.body.textContent || "";
      return {
        rawLeak: raw.includes("deadbeef-cafe-4321") || raw.includes("PVEAPIToken="),
        domLeak: domTxt.includes("deadbeef-cafe-4321"),
        renderedLiteral: domTxt.includes('<img src=x onerror="window.__xss=\\'w36_cluster\\'">W36 Edge'),
      };
    })()`);
    if (rtLeakCheck.rawLeak || rtLeakCheck.domLeak || !rtLeakCheck.renderedLiteral) {
      throw new Error(`W3-6 runtime cluster XSS/redaction probe failed: ${JSON.stringify(rtLeakCheck)}`);
    }
    await cdp.closeAllModals();

    // Verify XSS-safe rendering in Top Bar dropdown & Fleet Galaxy cards
    await cdp.clickSelector("#fleet-switcher-pill", "W3-6 open Fleet Switcher dropdown with w36-xss-rt");
    await cdp.waitFor(
      `Boolean(document.querySelector('#fleet-switcher-dropdown [data-fleet-switch="w36-xss-rt"]'))`,
      "W3-6 w36-xss-rt visible in dropdown"
    );
    await assertNoXss("w3-6-runtime-cluster-dropdown");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-galaxy="1"]', "W3-6 open Fleet Galaxy with w36-xss-rt");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-galaxy-cluster-card="w36-xss-rt"]'))`,
      "W3-6 Fleet Galaxy rendered w36-xss-rt card safely",
      12000
    );
    await assertNoXss("w3-6-runtime-cluster-galaxy");

    // Delete runtime cluster cleanly via Manage Clusters modal
    await cdp.clickSelector("#fleet-switcher-pill", "W3-6 open Fleet Switcher to delete w36-xss-rt");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-manage="1"]', "W3-6 open Manage Clusters to delete w36-xss-rt");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root [data-fleet-modal-delete="w36-xss-rt"]'))`,
      "W3-6 delete button for w36-xss-rt rendered"
    );
    await cdp.clickSelector('#modal-root [data-fleet-modal-delete="w36-xss-rt"]', "W3-6 click Delete on w36-xss-rt");
    await cdp.clickButtonByText("Remove Cluster", "#modal-root", true);
    await cdp.waitFor(
      `!document.querySelector('#modal-root [data-fleet-row="w36-xss-rt"]') &&
       document.querySelectorAll('#modal-root [data-fleet-row]').length === 3`,
      "W3-6 runtime cluster w36-xss-rt deleted cleanly",
      8000
    );
    await cdp.closeAllModals();
    executedActions.push("w3-6-xss-and-token-redaction-runtime-cluster-probe");

    // Part A2: Malicious Blueprint Title + Bare API Token in Description -> IaC Export Redaction (default & reveal ON)
    await selectTreeResource("datacenter");
    await clickWorkspaceTab("blueprints", "W3-6 open Blueprint Studio for XSS/token probe");
    await cdp.waitFor(`Boolean(document.querySelector('#workspace [data-bp-create-custom="1"]'))`, "W3-6 Blueprint Studio New button visible", 8000);
    await cdp.clickSelector('#workspace [data-bp-create-custom="1"]', "W3-6 open New Custom Blueprint modal");
    await cdp.waitFor(`Boolean(document.querySelector('#modal-root input[name="title"]'))`, "W3-6 New Blueprint modal opened");
    await cdp.evalJs(`(() => {
      const set = (name, val) => {
        const el = document.querySelector('#modal-root [name="' + name + '"]');
        if (el) {
          el.value = val;
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }
      };
      set("title", '<svg onload="window.__xss=\\'w36_bp\\'">W36 BP');
      set("hostname_prefix", "w36-bp");
      set("description", "leak root@pam!bpleak=feedface-1234-5678-9abc-def012345678");
    })()`);
    await cdp.clickButtonByText("Create Blueprint", "#modal-root", true);
    await cdp.waitFor(
      `(document.querySelector('#workspace [data-blueprints-studio="1"]')?.textContent || "").includes("W36 BP")`,
      "W3-6 custom XSS blueprint created",
      8000
    );
    await assertNoXss("w3-6-blueprint-card");
    const w36BpId = await cdp.evalJs(`(() => {
      const cards = Array.from(document.querySelectorAll('#workspace [data-blueprint-card][data-blueprint-builtin="0"]'));
      const hit = cards.find((c) => (c.textContent || "").includes("W36 BP"));
      return hit ? hit.dataset.blueprintCard : null;
    })()`);
    if (!w36BpId) {
      throw new Error("W3-6 custom blueprint card not found");
    }
    await cdp.clickSelector(`#workspace [data-bp-export="${w36BpId}"]`, "W3-6 open IaC export on XSS blueprint");
    await cdp.waitFor(`Boolean(document.querySelector('#modal-root [data-iac-code="1"]'))`, "W3-6 IaC export modal loaded", 8000);
    await cdp.clickSelector('#modal-root [data-iac-reveal-toggle="1"]', "W3-6 toggle Reveal secrets ON");
    await cdp.waitFor(`document.querySelector('#modal-root [data-iac-code="1"]')?.dataset?.iacRevealed === "true"`, "W3-6 IaC export revealed", 8000);
    const bpLeakCheck = await cdp.evalJs(`(document.body.textContent || "").includes("feedface-1234")`);
    if (bpLeakCheck) {
      throw new Error("W3-6 bare PVE API token leaked in Blueprint/IaC DOM");
    }
    await assertNoXss("w3-6-blueprint-iac-export");
    await cdp.closeAllModals();
    await cdp.clickSelector(`#workspace [data-bp-delete="${w36BpId}"]`, "W3-6 delete custom XSS blueprint");
    await cdp.clickButtonByText("Delete Blueprint", "#modal-root", true);
    await cdp.waitFor(
      `!document.querySelector(${JSON.stringify(`#workspace [data-blueprint-card="${w36BpId}"]`)})`,
      "W3-6 custom XSS blueprint deleted",
      8000
    );
    executedActions.push("w3-6-blueprint-xss-and-bare-token-redaction-probe");

    // Part A3: Malicious Firewall Rule Comment on qemu/100 -> Packet Tracer & Time-Machine XSS Probe
    await selectTreeResource("qemu/100");
    await clickWorkspaceTab("firewall", "W3-6 open VM 100 Firewall for XSS comment probe");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace .fwsim-card')) &&
       Boolean(document.querySelector('#workspace tbody tr[data-fw-rule-pos]'))`,
      "W3-6 VM 100 Firewall loaded",
      8000
    );
    await cdp.clickButtonByText("+ Add Rule", "#workspace", true);
    await cdp.waitFor(`Boolean(document.querySelector('#modal-root .sf-root'))`, "W3-6 Add Firewall Rule modal opened");
    await cdp.evalJs(`(() => {
      const setByLabel = (prefix, val) => {
        const fields = Array.from(document.querySelectorAll('#modal-root .sf-field'));
        const hit = fields.find((f) => (f.querySelector('.sf-label')?.textContent || '').startsWith(prefix));
        const inp = hit?.querySelector('input, textarea, select');
        if (inp) {
          inp.value = val;
          inp.dispatchEvent(new Event("input", { bubbles: true }));
        }
      };
      setByLabel("Dest. Port(s)", "19999");
      setByLabel("Comment", '<img src=x onerror="window.__xss=\\'w36_fw\\'">W36 FW');
    })()`);
    await cdp.clickButtonByText("Add Rule", "#modal-root", true);
    await cdp.waitFor(
      `(document.querySelector("#workspace")?.textContent || "").includes("W36 FW")`,
      "W3-6 XSS firewall rule added to VM 100",
      8000
    );
    await assertNoXss("w3-6-firewall-rule-table");
    await cdp.clickButtonByText("⏱ Time-Machine", "#workspace", true);
    await cdp.waitFor(
      `(document.querySelector('#modal-root [data-tm-diff-pane="1"]')?.textContent || "").includes("W36 FW")`,
      "W3-6 Firewall Time-Machine modal rendered XSS comment safely",
      8000
    );
    await assertNoXss("w3-6-firewall-timemachine");
    await cdp.closeAllModals();
    // Delete the temporary XSS firewall rule cleanly
    await cdp.evalJs(`(() => {
      const rows = Array.from(document.querySelectorAll('#workspace tbody tr[data-fw-rule-pos]'));
      const hit = rows.find((r) => (r.textContent || "").includes("W36 FW"));
      const cb = hit?.querySelector('input[type="checkbox"]');
      if (cb && !cb.checked) cb.click();
    })()`);
    await sleep(100);
    await cdp.clickButtonByText("Delete", "#workspace", true);
    await cdp.clickButtonByText("Delete", "#modal-root", true);
    await cdp.waitFor(
      `!(document.querySelector("#workspace")?.textContent || "").includes("W36 FW")`,
      "W3-6 temporary XSS firewall rule removed",
      8000
    );
    executedActions.push("w3-6-firewall-comment-xss-and-timemachine-probe");

    // Part B: 60-Cycle Multi-Cluster + Wave 3 Stress Leak Audit while Floating PiP Console is Active
    await selectTreeResource("lxc/200");
    await clickWorkspaceTab("console", "W3-6 open LXC 200 Console for 60-cycle PiP stress");
    await cdp.waitFor(
      `Boolean(document.querySelector("#workspace .xterm")) &&
       (document.querySelector("#workspace .xterm-rows")?.textContent || "").includes("edge-proxy")`,
      "W3-6 LXC 200 xterm.js connected before 60-cycle stress",
      10000
    );
    await cdp.clickSelector('#workspace [data-console-action="detach-pip"]', "W3-6 detach LXC 200 to Floating PiP");
    await cdp.waitFor(
      `Boolean(document.querySelector("#pip-console-root .pip-window .xterm"))`,
      "W3-6 PiP Console open and active",
      8000
    );

    // Baseline on prod-dc1 -> datacenter/compat
    await selectTreeResource("datacenter");
    await clickWorkspaceTab("compat", "W3-6 baseline datacenter/compat");
    await sleep(260);

    const w36Before = await cdp.evalJs(`({
      leak: window.__qaLeakSnapshot(),
      diag: window.__pvePanelDiagnostics(),
    })`);
    const w36PipWsBefore = w36Before.leak.openWsList.find((w) =>
      w.url.includes("/ws/lxc/pve-01/200/term")
    );
    if (!w36PipWsBefore || w36PipWsBefore.readyState !== 1) {
      throw new Error(`W3-6 60-Cycle Stress: expected active PiP WS at baseline, got ${JSON.stringify(w36Before)}`);
    }
    if (w36Before.leak.activeEsCount !== 1) {
      throw new Error(`W3-6 60-Cycle Stress: expected activeEsCount=1 at baseline, got ${w36Before.leak.activeEsCount}`);
    }

    const clusterMeta = {
      "prod-dc1": { node: "node/pve-01", vm: "qemu/100" },
      "edge-vn": { node: "node/edge-sgn-01", vm: "qemu/301" },
      "homelab-gpu": { node: "node/gpu-node-01", vm: "qemu/401" },
    };
    const clusterRing = ["prod-dc1", "edge-vn", "homelab-gpu", "prod-dc1"];
    let activeCid = "prod-dc1";
    let testedHiddenPause = false;
    let clusterSwitchesExecuted = 0;

    const switchClusterUi = async (nextCid) => {
      if (nextCid === activeCid) return;
      await cdp.clickSelector("#fleet-switcher-pill", `W3-6 stress open Fleet Switcher -> ${nextCid}`);
      await cdp.waitFor(
        `Boolean(document.querySelector(${JSON.stringify(`#fleet-switcher-dropdown [data-fleet-switch="${nextCid}"]`)}))`,
        `W3-6 dropdown item ${nextCid}`
      );
      await cdp.clickSelector(
        `#fleet-switcher-dropdown [data-fleet-switch="${nextCid}"]`,
        `W3-6 stress switch to ${nextCid}`
      );
      const expectedNode = clusterMeta[nextCid].node;
      await cdp.waitFor(
        `window.__pvePanelDiagnostics?.()?.fleet?.activeClusterId === ${JSON.stringify(nextCid)} &&
         Boolean(document.querySelector(${JSON.stringify(`.tree-row[data-resource-id="${expectedNode}"]`)}))`,
        `W3-6 switched to ${nextCid} with ${expectedNode} in tree`,
        10000
      );
      activeCid = nextCid;
      clusterSwitchesExecuted += 1;
      await sleep(90);
    };

    const viewCycleTemplates = [
      ["datacenter", "galaxy"],
      ["datacenter", "matrix"],
      ["NODE", "summary"],
      ["datacenter", "topology"],
      ["datacenter", "blueprints"],
      ["datacenter", "firewall"],
      ["NODE", "network"],
      ["VM", "hardware"],
      ["VM", "options"],
      ["VM", "firewall"],
      ["VM", "timemachine"],
      ["VM", "snapshots"],
    ];

    let curSelected = "datacenter";
    for (let cycle = 0; cycle < 60; cycle++) {
      // Rotate clusters across the full ring: prod-dc1 -> edge-vn -> homelab-gpu -> prod-dc1
      if (cycle === 12) {
        await switchClusterUi(clusterRing[1]); // edge-vn
        curSelected = "datacenter";
      } else if (cycle === 24) {
        await switchClusterUi(clusterRing[2]); // homelab-gpu
        curSelected = "datacenter";
      } else if (cycle === 36) {
        await switchClusterUi(clusterRing[3]); // prod-dc1
        curSelected = "datacenter";
      } else if (cycle === 44) {
        await switchClusterUi(clusterRing[1]); // edge-vn
        curSelected = "datacenter";
      } else if (cycle === 52) {
        await switchClusterUi(clusterRing[2]); // homelab-gpu
        curSelected = "datacenter";
      } else if (cycle === 58) {
        await switchClusterUi(clusterRing[0]); // prod-dc1
        curSelected = "datacenter";
      }

      const [tplRes, tabId] =
        cycle === 59
          ? ["datacenter", "compat"]
          : viewCycleTemplates[cycle % viewCycleTemplates.length];
      const resId =
        tplRes === "NODE"
          ? clusterMeta[activeCid].node
          : tplRes === "VM"
            ? clusterMeta[activeCid].vm
            : tplRes;

      if (resId !== curSelected) {
        await cdp.evalJs(`(() => {
          const row = document.querySelector(${JSON.stringify(`.tree-row[data-resource-id="${resId}"]`)});
          if (row) row.click();
        })()`);
        curSelected = resId;
        await sleep(50);
      }
      await cdp.evalJs(`(() => {
        const target = ${JSON.stringify(tabId)};
        const btns = Array.from(document.querySelectorAll(".ws-tabs button.ws-tab"));
        const primary = btns.find((b) => {
          if (b.dataset.tabId === target || b.dataset.groupId === target) return true;
          return (b.dataset.childTabs || "").split(",").includes(target);
        });
        if (primary && !primary.classList.contains("active")) primary.click();
        const sub = document.querySelector('.ws-subtabs:not([hidden]) button.ws-subtab[data-subtab-id="' + target + '"]');
        if (sub && !sub.classList.contains("active")) sub.click();
      })()`);
      await sleep(75);

      // Verify 3D Matrix 1-frame visibilitychange pause & resume on first visit
      if (!testedHiddenPause && tplRes === "datacenter" && tabId === "matrix") {
        testedHiddenPause = true;
        await cdp.waitFor(
          `window.__pvePanelDiagnostics?.()?.prism3d?.activeInstances === 1`,
          "W3-6 3D Matrix mounted for visibilitychange pause check",
          6000
        );
        const visRes = await cdp.evalJs(`(async () => {
          const origDesc = Object.getOwnPropertyDescriptor(Document.prototype, "hidden");
          Object.defineProperty(document, "hidden", { configurable: true, get: () => true });
          document.dispatchEvent(new Event("visibilitychange"));
          await new Promise((r) => requestAnimationFrame(r));
          const paused = window.__pvePanelDiagnostics().prism3d.rafActive === false;
          if (origDesc) {
            Object.defineProperty(document, "hidden", origDesc);
          } else {
            delete document.hidden;
          }
          document.dispatchEvent(new Event("visibilitychange"));
          await new Promise((r) => requestAnimationFrame(r));
          const resumed = window.__pvePanelDiagnostics().prism3d.activeInstances === 1 &&
            window.__pvePanelDiagnostics().prism3d.instances[0]?.hiddenPaused === false;
          return { paused, resumed };
        })()`);
        if (!visRes.paused || !visRes.resumed) {
          throw new Error(`W3-6 3D visibilitychange 1-frame pause/resume failed: ${JSON.stringify(visRes)}`);
        }
      }

      // Exercise Node Summary 3D mini-toggle ON then OFF on node summary cycles
      if (tplRes === "NODE" && tabId === "summary" && cycle % 24 === 2) {
        await cdp.evalJs(`document.querySelector('#workspace button[data-node-prism-toggle="1"]')?.click()`);
        await sleep(90);
        await cdp.evalJs(`document.querySelector('#workspace button[data-node-prism-toggle="1"]')?.click()`);
        await sleep(60);
      }

      // Exercise Node Network Topology & Time-Machine subtabs on network cycles
      if (tplRes === "NODE" && tabId === "network") {
        const sub = cycle % 2 === 0 ? "timemachine" : "topology";
        await cdp.evalJs(`document.querySelector(${JSON.stringify(`#workspace button[data-node-net-subtab="${sub}"]`)})?.click()`);
        await sleep(70);
      }
    }

    await sleep(320);
    const w36After = await cdp.evalJs(`({
      leak: window.__qaLeakSnapshot(),
      diag: window.__pvePanelDiagnostics(),
    })`);
    const w36PipWsAfter = w36After.leak.openWsList.find((w) => w.id === w36PipWsBefore.id);

    const w36StressChecks = {
      cyclesCompleted: 60,
      clusterSwitchesExecuted,
      pipWsAliveSameId: Boolean(w36PipWsAfter && w36PipWsAfter.readyState === 1 && w36PipWsAfter.closeCount === 0),
      wsCreatedDelta: w36After.leak.wsCreatedCount - w36Before.leak.wsCreatedCount,
      activeWsCount: w36After.leak.activeWsCount,
      activeEsCount: w36After.leak.activeEsCount,
      storeSubDelta: w36After.diag.store.subscriberCount - w36Before.diag.store.subscriberCount,
      advisorSubDelta: w36After.diag.advisor.subscriberCount - w36Before.diag.advisor.subscriberCount,
      activeRrdChartsAfter: w36After.diag.charts.activeRrdCharts,
      chartSyncSubsAfter: w36After.diag.charts.syncSubscriberCount,
      prism3dRafAfter: w36After.diag.prism3d.rafActive,
      prism3dInstancesAfter: w36After.diag.prism3d.activeInstances,
      pipSubsAfter: w36After.diag.consoleDock.pipSubscriberCount,
      roDelta: w36After.leak.activeRoCount - w36Before.leak.activeRoCount,
      detachedRoTargets: w36After.leak.detachedRoTargets,
      winListenerDelta: w36After.leak.winListenerCount - w36Before.leak.winListenerCount,
      docListenerDelta: w36After.leak.docListenerCount - w36Before.leak.docListenerCount,
      intervalDelta: w36After.leak.activeIntervalCount - w36Before.leak.activeIntervalCount,
    };

    if (
      !w36StressChecks.pipWsAliveSameId ||
      w36StressChecks.wsCreatedDelta !== 0 ||
      w36StressChecks.activeWsCount !== 1 ||
      w36StressChecks.activeEsCount !== 1 ||
      w36StressChecks.storeSubDelta !== 0 ||
      w36StressChecks.advisorSubDelta !== 0 ||
      w36StressChecks.activeRrdChartsAfter !== 0 ||
      w36StressChecks.chartSyncSubsAfter !== 0 ||
      w36StressChecks.prism3dRafAfter !== false ||
      w36StressChecks.prism3dInstancesAfter !== 0 ||
      w36StressChecks.pipSubsAfter !== 0 ||
      w36StressChecks.roDelta !== 0 ||
      w36StressChecks.detachedRoTargets !== 0 ||
      w36StressChecks.winListenerDelta !== 0 ||
      w36StressChecks.docListenerDelta !== 0 ||
      w36StressChecks.intervalDelta !== 0
    ) {
      throw new Error(
        `W3-6 60-Cycle Multi-Cluster Stress Leak Audit FAILED: ${JSON.stringify({ w36StressChecks, before: w36Before, after: w36After })}`
      );
    }

    // Confirm live bidirectional I/O on the exact same PiP WS after 60 multi-cluster cycles, then dock cleanly
    await cdp.clickButtonByText("Paste as Keystrokes", "#pip-console-root .pip-header", true);
    await cdp.waitFor(`Boolean(document.querySelector("#modal-root textarea"))`, "W3-6 PiP Paste modal opened");
    await cdp.evalJs(`(() => {
      const ta = document.querySelector("#modal-root textarea");
      ta.value = 'echo "W36_PIP_60_OK"\\r';
      ta.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await cdp.clickButtonByText("Send Input", "#modal-root", true);
    await cdp.waitFor(
      `(document.querySelector("#pip-console-root .pip-window .xterm-rows")?.textContent || "").includes("W36_PIP_60_OK")`,
      "W3-6 PiP WebSocket echoed live output after 60 multi-cluster cycles",
      8000
    );
    await cdp.clickSelector('#pip-console-root [data-pip-action="dock"]', "W3-6 dock PiP back after 60 cycles");
    await cdp.waitFor(
      `!document.querySelector("#pip-console-root .pip-window") &&
       Boolean(document.querySelector("#workspace .xterm")) &&
       (document.querySelector("#workspace .xterm-rows")?.textContent || "").includes("W36_PIP_60_OK")`,
      "W3-6 PiP docked back to workspace without WS reset",
      8000
    );
    const wsDeltaAfterW36Dock = await cdp.evalJs("window.__qaLeakSnapshot().wsCreatedCount") - w36Before.leak.wsCreatedCount;
    if (wsDeltaAfterW36Dock !== 0) {
      throw new Error(`W3-6 dock-back created unexpected WS: delta=${wsDeltaAfterW36Dock}`);
    }
    w36StressAuditReport = w36StressChecks;
    executedActions.push("w3-6-60-cycle-multicluster-wave3-pip-stress-leak-audit");

    // =========================================================================
    // Step 10e: Stage M2 Interactive UI Verification (:8006 Gaps + EN/VI i18n)
    // =========================================================================
    {
      // 1. QEMU 100 Summary -> QGA Run Command (uname -a)
      await selectTreeResource("qemu/100");
      await clickWorkspaceTab("summary", "M2 qemu/100 summary");
      await cdp.waitFor(
        `Boolean(document.querySelector('#workspace [data-qga-menu="1"] > button')) &&
         Array.from(document.querySelectorAll('#workspace [data-qga-menu="1"] .dropdown-item')).some((b) => !b.disabled && (b.textContent || "").includes(${JSON.stringify(L.qgaRunCommand)}))`,
        "M2 QGA menu enabled on qemu/100 summary",
        8000
      );
      await cdp.clickSelector('#workspace [data-qga-menu="1"] > button', "M2 open QGA menu");
      await cdp.clickButtonByText(L.qgaRunCommand, '#workspace [data-qga-menu="1"] .dropdown-menu', false);
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root input[name="qgaCommand"]'))`,
        "M2 QGA Run Command modal opened",
        6000
      );
      await cdp.evalJs(`(() => {
        const inp = document.querySelector('#modal-root input[name="qgaCommand"]');
        if (inp) {
          inp.value = "uname -a";
          inp.dispatchEvent(new Event("input", { bubbles: true }));
        }
      })()`);
      await cdp.clickSelector('#modal-root [data-qga-exec-submit="1"]', "M2 execute QGA uname -a");
      await cdp.waitFor(
        `(document.querySelector('#modal-root [data-qga-exec-output="1"]')?.textContent || "").includes("Linux")`,
        "M2 QGA exec output rendered Linux kernel info",
        8000
      );
      await cdp.closeAllModals();

      // 1b. QEMU 100 Summary -> QGA Trim Filesystems (fstrim)
      await cdp.clickSelector('#workspace [data-qga-menu="1"] > button', "M2 open QGA menu for fstrim");
      await cdp.clickButtonByText(L.qgaTrim, '#workspace [data-qga-menu="1"] .dropdown-menu', false);
      await cdp.waitFor(
        `Boolean(document.querySelector("#modal-root .modal-dialog"))`,
        "M2 QGA fstrim confirmation modal opened",
        6000
      );
      await cdp.clickButtonByText("Run fstrim", "#modal-root", true);
      await cdp.waitFor(
        `(document.getElementById("toast-root")?.textContent || "").includes(${JSON.stringify(L.qgaFstrimToast)})`,
        "M2 QGA fstrim completed toast displayed",
        8000
      );

      // 2. QEMU 100 Console -> SPICE (.vv) launcher click & wire verification
      await clickWorkspaceTab("console", "M2 qemu/100 console");
      await cdp.waitFor(
        `Boolean(document.querySelector('#workspace [data-console-spice="1"]'))`,
        "M2 SPICE .vv button rendered in QEMU console toolbar",
        8000
      );
      await cdp.clickSelector('#workspace [data-console-spice="1"]', "M2 click Download SPICE (.vv)");
      await cdp.waitFor(
        `(document.getElementById("toast-root")?.textContent || "").includes(${JSON.stringify(L.spiceToast)})`,
        "M2 SPICE .vv launcher downloaded toast displayed",
        8000
      );
      const spiceWireCheck = await cdp.evalJs(`(async () => {
        const authRes = await fetch("/api/auth/status", { credentials: "same-origin" });
        const authJson = await authRes.json();
        const csrf = authJson?.csrf_token || "";
        const res = await fetch("/api/nodes/pve-01/guests/qemu/100/spiceproxy", {
          method: "POST",
          headers: csrf ? { "X-Panel-CSRF": csrf } : {},
          credentials: "same-origin",
        });
        const body = await res.text();
        return {
          status: res.status,
          contentType: res.headers.get("content-type") || "",
          cacheControl: res.headers.get("cache-control") || "",
          hasVirtViewer: body.includes("[virt-viewer]"),
          hasDeleteFlag: body.includes("delete-this-file=1"),
          domHasTicket: (document.body.textContent || "").includes("PVESPICE:"),
        };
      })()`);
      if (
        spiceWireCheck.status !== 200 ||
        !spiceWireCheck.contentType.includes("application/x-virt-viewer") ||
        !spiceWireCheck.cacheControl.includes("no-store") ||
        !spiceWireCheck.hasVirtViewer ||
        !spiceWireCheck.hasDeleteFlag ||
        spiceWireCheck.domHasTicket
      ) {
        throw new Error(`M2 SPICE .vv verification failed: ${JSON.stringify(spiceWireCheck)}`);
      }

      // 3. Storage local -> CT Templates -> Pull OCI / Docker Image modal
      await selectTreeResource("storage/pve-01/local");
      await clickWorkspaceTab("templates", "M2 storage local CT Templates");
      await cdp.waitFor(
        `Array.from(document.querySelectorAll("#workspace button")).some((b) => (b.textContent || "").includes(${JSON.stringify(L.ociPullBtn)}))`,
        "M2 Pull OCI / Docker Image toolbar button visible on PVE 8.4.1",
        8000
      );
      await cdp.clickButtonByText(L.ociPullBtn, "#workspace", false);
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-oci-ref-input="1"]')) &&
         Boolean(document.querySelector('#modal-root [data-oci-pull-submit="1"]'))`,
        "M2 Pull OCI modal opened",
        6000
      );
      await cdp.closeAllModals();

      // 4. Datacenter -> System -> Resource Mappings (gpu-compute on PCI tab & zigbee-usb on USB tab)
      await selectTreeResource("datacenter");
      await clickWorkspaceTab("mappings", "M2 datacenter resource mappings");
      await cdp.waitFor(
        `(document.querySelector("#workspace")?.textContent || "").includes("gpu-compute")`,
        "M2 PCI Resource Mappings rendered seeded gpu-compute",
        8000
      );
      await cdp.clickButtonByText(L.mappingsUsbTab, "#workspace", false);
      await cdp.waitFor(
        `(document.querySelector("#workspace")?.textContent || "").includes("zigbee-usb")`,
        "M2 USB Resource Mappings rendered seeded zigbee-usb",
        8000
      );

      // 5. Datacenter -> System -> Cluster & Compat -> Corosync Ring & Join Helper + v0.2.0 Self-Telemetry Card
      await clickWorkspaceTab("compat", "M2 datacenter compat & corosync");
      await cdp.waitFor(
        `Boolean(document.querySelector('#workspace [data-corosync-panel="1"]')) &&
         Boolean(document.querySelector('#workspace [data-compat-self-telemetry="1"]'))`,
        "M2 Corosync Ring & v0.2.0 Self-Telemetry Footprint card rendered",
        8000
      );

      // 6. Datacenter -> Backup & Replication -> PBS 4-State Protection Audit Strip & Sub-Tab
      await clickWorkspaceTab("backup", "M2 datacenter backup & PBS audit");
      await cdp.waitFor(
        `(() => {
          const strip = document.querySelector('#workspace [data-pbs-audit-strip="1"]');
          if (!strip) return false;
          const t = strip.textContent || "";
          return t.includes(${JSON.stringify(L.pbsVerified)}) &&
            t.includes(${JSON.stringify(L.pbsUnverified)}) &&
            t.includes(${JSON.stringify(L.pbsStale)}) &&
            t.includes(${JSON.stringify(L.pbsUnprotected)});
        })()`,
        "M2 PBS 4-state protection audit strip rendered all 4 badge classifications",
        8000
      );

      // 6b. Live OpenAPI 3.1.0 verification (GET /api/openapi.json, dynamic brand, zero secrets)
      const openApiCheck = await cdp.evalJs(`(async () => {
        const res = await fetch("/api/openapi.json");
        const raw = await res.text();
        let spec = null;
        try {
          spec = JSON.parse(raw);
        } catch {
          spec = null;
        }
        const secretNeedles = [
          "PVEAPIToken=",
          "PVEAuthCookie=",
          "CSRFPreventionToken=",
          "PVESPICE:",
          "PRIVATE KEY",
          "127.0.0.1:8007",
          "127.0.0.1:8006",
        ];
        const leaked = secretNeedles.filter((n) => raw.includes(n));
        if (/pvep_[a-z0-9]{8}_[A-Za-z0-9_-]{20,}/.test(raw)) {
          leaked.push("real_pvep_token");
        }
        return {
          status: res.status,
          contentType: res.headers.get("content-type") || "",
          cacheControl: res.headers.get("cache-control") || "",
          openapi: spec?.openapi || "",
          title: spec?.info?.title || "",
          pathCount: Object.keys(spec?.paths || {}).length,
          hasMcp: Boolean(spec?.paths?.["/mcp"]),
          hasOpenApiSelf: Boolean(spec?.paths?.["/api/openapi.json"]),
          hasMcpBearer: Boolean(spec?.components?.securitySchemes?.McpBearerToken),
          leaked,
        };
      })()`);
      if (
        openApiCheck.status !== 200 ||
        !openApiCheck.contentType.includes("application/json") ||
        !openApiCheck.cacheControl.includes("no-cache") ||
        openApiCheck.openapi !== "3.1.0" ||
        !openApiCheck.title.includes(expectedBrandTitle) ||
        openApiCheck.pathCount < 200 ||
        !openApiCheck.hasMcp ||
        !openApiCheck.hasOpenApiSelf ||
        !openApiCheck.hasMcpBearer ||
        openApiCheck.leaked.length > 0
      ) {
        throw new Error(`M4 /api/openapi.json browser check failed: ${JSON.stringify(openApiCheck)}`);
      }
      executedActions.push("m4-live-openapi-3-1-and-zero-secrets");

      // 7. QEMU 100 Migrate Modal -> Cross-Cluster Fleet remote_migrate toggle
      await selectTreeResource("qemu/100");
      await clickWorkspaceTab("summary", "M2 qemu/100 summary for remote migrate");
      await cdp.clickButtonByText("Migrate", "#workspace", true);
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-migrate-mode="remote"]'))`,
        "M2 Cross-Cluster Fleet migrate toggle visible",
        6000
      );
      await cdp.clickSelector('#modal-root [data-migrate-mode="remote"]', "M2 switch to Cross-Cluster Fleet migrate mode");
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-remote-target-cluster="1"]'))`,
        "M2 Cross-Cluster Fleet target cluster picker rendered",
        6000
      );
      await cdp.closeAllModals();

      // 8. EN <-> VI live language switch via Settings Modal (zero #topbar layout changes)
      await cdp.clickSelector("#settings-btn", "M2 open Settings modal for EN/VI i18n");
      await cdp.waitFor(
        `Boolean(document.querySelector('#modal-root [data-settings-locale="1"]')) &&
         Boolean(document.querySelector('#modal-root [data-settings-section="maintenance"]'))`,
        "M2/M3 Settings language selector & Maintenance section rendered",
        6000
      );
      // M3 + v0.2.0: Verify Config Schema v2 + Self-Telemetry Footprint + Copy Redacted Diagnostics inside Settings Modal
      const v020SelfTelCheck = await cdp.evalJs(`(async () => {
        const sec = document.querySelector('#modal-root [data-settings-section="self-telemetry"]');
        const modeText = (sec?.querySelector('[data-self-runtime-mode]')?.textContent || "").trim();
        const rssText = (sec?.querySelector('[data-self-rss]')?.textContent || "").trim();
        const pidText = (sec?.querySelector('[data-self-pid]')?.textContent || "").trim();
        const uptimeText = (sec?.querySelector('[data-self-uptime]')?.textContent || "").trim();
        const metaRes = await fetch("/api/meta");
        const metaJson = await metaRes.json();
        return {
          hasSection: Boolean(sec),
          modeText,
          rssText,
          pidText,
          uptimeText,
          metaRuntimeMode: metaJson?.runtime_mode || "",
          metaPid: metaJson?.pid || 0,
          metaUptime: typeof metaJson?.uptime_secs === "number" ? metaJson.uptime_secs : -1,
          hasSelfObj: Boolean(metaJson?.self_telemetry && metaJson.self_telemetry.runtime_mode),
        };
      })()`);
      if (
        !v020SelfTelCheck.hasSection ||
        !v020SelfTelCheck.modeText ||
        !v020SelfTelCheck.rssText ||
        !/^\d+$/.test(v020SelfTelCheck.pidText) ||
        !v020SelfTelCheck.uptimeText ||
        !["Unprivileged LXC", "Container", "Host Service"].includes(v020SelfTelCheck.metaRuntimeMode) ||
        !(v020SelfTelCheck.metaPid > 0) ||
        v020SelfTelCheck.metaUptime < 0 ||
        !v020SelfTelCheck.hasSelfObj
      ) {
        throw new Error(`v0.2.0 Self-Telemetry Footprint check failed: ${JSON.stringify(v020SelfTelCheck)}`);
      }
      await cdp.clickSelector('#modal-root [data-settings-refresh-telemetry="1"]', "v0.2.0 Refresh Self-Telemetry");
      await sleep(120);
      executedActions.push("v020-self-telemetry-footprint-ui");

      const m3SchemaCheck = await cdp.evalJs(`({
        schema: document.querySelector('#modal-root [data-settings-config-schema]')?.dataset?.settingsConfigSchema || "",
        bannerHidden: Boolean(document.querySelector('#workspace-main [data-security-advisory-banner="1"]')?.hidden),
        bannerHeight: document.querySelector('#workspace-main [data-security-advisory-banner="1"]')?.getBoundingClientRect?.().height ?? -1,
        pillHidden: Boolean(document.getElementById("update-pill")?.hidden),
        versionLabel: document.querySelector('#modal-root [data-settings-current-version]')?.textContent || "",
        hasOpenUpdate: Boolean(document.querySelector('#modal-root [data-settings-open-update="1"]')),
        hasCheckUpdate: Boolean(document.querySelector('#modal-root [data-settings-check-update="1"]')),
      })`);
      if (
        m3SchemaCheck.schema !== "v2" ||
        !m3SchemaCheck.bannerHidden ||
        m3SchemaCheck.bannerHeight !== 0 ||
        !m3SchemaCheck.pillHidden ||
        !m3SchemaCheck.versionLabel.startsWith("Version v") ||
        !m3SchemaCheck.hasOpenUpdate ||
        !m3SchemaCheck.hasCheckUpdate
      ) {
        throw new Error(`M3 default schema/banner check failed: ${JSON.stringify(m3SchemaCheck)}`);
      }
      await cdp.clickSelector('#modal-root [data-settings-copy-diagnostics="1"]', "M3 click Copy Redacted Diagnostics");
      await cdp.waitFor(
        `document.querySelector('#modal-root [data-settings-diagnostics-status="copied"]') !== null`,
        "M3 Copy Redacted Diagnostics returned 200 and displayed copied status",
        8000
      );
      const diagCheck = await cdp.evalJs(`(async () => {
        const maintText = document.querySelector('#modal-root [data-settings-section="maintenance"]')?.textContent || "";
        const res = await fetch("/api/system/diagnostics");
        const raw = await res.text();
        return {
          status: res.status,
          maintLeak: maintText.includes("PVEAPIToken") || maintText.includes("pvep_") || maintText.includes("127.0.0.1"),
          apiLeak: raw.includes("PVEAPIToken") || raw.includes("pvep_") || raw.includes("127.0.0.1") || raw.includes("mock-pve.local"),
          hasSchemaV2: raw.includes('"config_schema_version":2') || raw.includes('"config_schema_version": 2'),
        };
      })()`);
      if (diagCheck.status !== 200 || diagCheck.maintLeak || diagCheck.apiLeak || !diagCheck.hasSchemaV2) {
        throw new Error(`M3 Copy Redacted Diagnostics check failed: ${JSON.stringify(diagCheck)}`);
      }
      executedActions.push("m3-settings-maintenance-and-copy-redacted-diagnostics");
      const alternateLocale = targetLocale === "vi" ? "en" : "vi";
      await cdp.evalJs(`(() => {
        const sel = document.querySelector('#modal-root [data-settings-locale="1"]');
        if (sel) {
          sel.value = ${JSON.stringify(alternateLocale)};
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
      })()`);
      await cdp.waitFor(
        `document.documentElement.lang === ${JSON.stringify(alternateLocale)} &&
         localStorage.getItem("pve_panel_locale") === ${alternateLocale === "en" ? "null" : JSON.stringify(alternateLocale)}`,
        `M2 switched UI locale to ${alternateLocale}`,
        4000
      );
      await cdp.evalJs(`(() => {
        const sel = document.querySelector('#modal-root [data-settings-locale="1"]');
        if (sel) {
          sel.value = ${JSON.stringify(targetLocale)};
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
      })()`);
      await cdp.waitFor(
        `document.documentElement.lang === ${JSON.stringify(targetLocale)} &&
         localStorage.getItem("pve_panel_locale") === ${targetLocale === "en" ? "null" : JSON.stringify(targetLocale)}`,
        `M2 restored UI locale to ${targetLocale}`,
        4000
      );
      await cdp.closeAllModals();
      await assertNoXss("m2-stage-interactive-ui");
      executedActions.push("m2-8006-gaps-and-en-vi-i18n");
    }

    // =========================================================================
    // Step 11: Multi-Viewport Horizontal Overflow & Wave 3 Audit (1920x1080 & 390x844)
    // =========================================================================
    // 1920x1080 Full HD Desktop (including all Wave 2, Wave 3 & Wave 4 geometry checks)
    await cdp.setViewport(1920, 1080, false);
    for (const [resId, tabId] of [
      ["datacenter", "summary"],
      ["datacenter", "galaxy"],
      ["datacenter", "matrix"],
      ["datacenter", "blueprints"],
      ["datacenter", "advisor"],
      ["datacenter", "topology"],
      ["datacenter", "bulk"],
      ["datacenter", "sdn"],
      ["datacenter", "firewall"],
      ["datacenter", "notifications"],
      ["node/pve-01", "summary"],
      ["node/pve-01", "apt"],
      ["node/pve-01", "network"],
      ["node/pve-01", "disks"],
      ["node/pve-01", "firewall"],
      ["qemu/100", "summary"],
      ["qemu/100", "hardware"],
      ["qemu/100", "snapshots"],
      ["qemu/100", "firewall"],
      ["qemu/100", "timemachine"],
      ["storage/pve-01/local-nvme", "summary"],
      ["storage/pve-01/local", "content"],
    ]) {
      await selectTreeResource(resId);
      await clickWorkspaceTab(tabId, `1920:${resId}:${tabId}`);
      await sleep(140);
      await verifyTabBarsGeometry("1920x1080", `${resId}/${tabId}`, {
        isDatacenter: resId === "datacenter",
      });
      if (resId === "datacenter" && tabId === "summary") {
        await verifyW41Layout("1920x1080", true);
        await verifyW42Layout("1920x1080", { checkAboveFold: true });
        await verifyTreeMetersAndCheckboxes("1920x1080");
      } else if (
        (resId === "node/pve-01" && tabId === "summary") ||
        (resId === "qemu/100" && tabId === "summary") ||
        (resId === "storage/pve-01/local" && tabId === "content")
      ) {
        await verifyWorkspaceHeaderButtons(`w4-3-1920x1080-${resId}`);
      }
      if (resId === "datacenter" && tabId === "galaxy") {
        await cdp.waitFor(
          `Boolean(document.querySelector('#workspace [data-fleet-galaxy-view="1"]')) &&
           (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.archipelagoCount || 0) === 3`,
          "1920x1080 Fleet Galaxy rendered 3 archipelagos",
          8000
        );
      } else if (resId === "datacenter" && tabId === "matrix") {
        await cdp.clickSelector('#workspace button[data-prism-metric="memory"]', "1920x1080 3D metric memory");
        await sleep(90);
        await cdp.clickSelector('#workspace button[data-prism-metric="allocated"]', "1920x1080 3D metric allocated");
        await sleep(90);
        await cdp.clickSelector('#workspace button[data-prism-lens="basalt"]', "1920x1080 Basalt Cyber-Grid lens");
        await sleep(100);
        await checkOverflow("datacenter/matrix-basalt-lens", "1920x1080");
        await cdp.clickSelector('#workspace button[data-prism-lens="cosmos"]', "1920x1080 Stellar Cosmos lens");
        await sleep(100);
      } else if (resId === "datacenter" && tabId === "blueprints") {
        const rafStopped1920 = await cdp.evalJs(`window.__pvePanelDiagnostics?.()?.prism3d?.rafActive === false`);
        if (!rafStopped1920) {
          throw new Error("1920x1080 3D Matrix RAF still active after navigating to Blueprints");
        }
        await cdp.clickSelector('#workspace [data-bp-export="builtin-k3s-stack"]', "1920x1080 open Blueprint Export modal");
        await cdp.waitFor(`document.querySelectorAll('#modal-root [data-iac-tab]').length === 4`, "1920x1080 Export modal 4 tabs");
        await checkOverflow("datacenter/blueprints-export-modal", "1920x1080");
        await cdp.closeAllModals();
      } else if (resId === "node/pve-01" && tabId === "network") {
        await cdp.clickSelector('#workspace [data-node-net-subtab="timemachine"]', "1920x1080 node network time-machine");
        await cdp.waitFor(`Boolean(document.querySelector('#workspace [data-time-machine-panel="1"]'))`, "1920x1080 node network time-machine");
        await checkOverflow("node/pve-01/network/timemachine", "1920x1080");
        await cdp.clickSelector('#workspace [data-node-net-subtab="interfaces"]', "1920x1080 restore node interfaces");
        await sleep(100);
      }
      await checkOverflow(`${resId}/${tabId}`, "1920x1080");
    }
    await cdp.clickSelector("#fleet-switcher-pill", "1920x1080 open Fleet Switcher dropdown");
    await checkOverflow("fleet-switcher-dropdown", "1920x1080");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-manage="1"]', "1920x1080 open Manage Clusters modal");
    await cdp.waitFor(`document.querySelectorAll("#modal-root [data-fleet-row]").length === 3`, "1920x1080 Manage Clusters modal");
    await checkOverflow("manage-clusters-modal", "1920x1080");
    await cdp.closeAllModals();

    await cdp.clickSelector("#multiconsole-btn", "1920 multiconsole");
    await sleep(260);
    await checkOverflow("multiconsole/grid", "1920x1080");

    // 390x844 Mobile Responsive
    await cdp.setViewport(390, 844, true);
    await checkOverflow("mobile-initial", "390x844");

    // Mobile Fleet Switcher dropdown & Manage Clusters modal + R3 pveum wizard overflow check
    await cdp.clickSelector("#fleet-switcher-pill", "mobile open Fleet Switcher dropdown");
    await sleep(140);
    await checkOverflow("mobile-fleet-switcher-dropdown", "390x844");
    await cdp.clickSelector('#fleet-switcher-dropdown [data-fleet-manage="1"]', "mobile open Manage Clusters modal");
    await cdp.waitFor(`document.querySelectorAll("#modal-root [data-fleet-row]").length === 3`, "mobile Manage Clusters modal");
    await checkOverflow("mobile-manage-clusters-modal", "390x844");
    await cdp.clickSelector('#modal-root [data-pveum-wizard="fleet-add"] [data-pveum-toggle="1"]', "mobile expand pveum wizard in Manage Clusters");
    await cdp.clickSelector('#modal-root [data-pveum-wizard="fleet-add"] [data-pveum-preset="admin"]', "mobile pveum admin preset");
    await sleep(100);
    await checkOverflow("mobile-manage-clusters-pveum-390x844", "390x844");
    await cdp.closeAllModals();

    // Open mobile slide-over sidebar drawer -> verify tree checkboxes hidden by default -> select datacenter -> auto-closes
    await cdp.clickSelector("#sidebar-toggle-btn", "open mobile sidebar drawer");
    await sleep(180);
    await verifyTreeMetersAndCheckboxes("390x844");
    await checkOverflow("mobile-sidebar-open", "390x844");
    await selectTreeResource("datacenter");
    await sleep(160);
    await verifyW41Layout("390x844", true);
    await verifyW42Layout("390x844");
    await checkOverflow("mobile-datacenter", "390x844");

    // Mobile Datacenter Fleet Galaxy
    await clickWorkspaceTab("galaxy", "mobile datacenter Fleet Galaxy");
    await verifyTabBarsGeometry("390x844", "datacenter/galaxy", { isDatacenter: true });
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-fleet-galaxy-view="1"]')) &&
       (window.__pvePanelDiagnostics?.()?.prism3d?.instances?.[0]?.archipelagoCount || 0) === 3`,
      "mobile Fleet Galaxy rendered 3 archipelagos",
      8000
    );
    await sleep(220);
    await checkOverflow("mobile-datacenter-fleet-galaxy", "390x844");

    // Mobile Datacenter 3D Matrix (both Stellar Cosmos and Basalt Cyber-Grid lenses)
    await clickWorkspaceTab("matrix", "mobile datacenter 3D matrix");
    await verifyTabBarsGeometry("390x844", "datacenter/matrix", { isDatacenter: true });
    await cdp.waitFor(`Boolean(document.querySelector("#workspace canvas.prism-canvas"))`, "mobile 3D matrix canvas rendered", 8000);
    await sleep(180);
    await checkOverflow("mobile-datacenter-3d-matrix-cosmos", "390x844");
    await cdp.clickSelector('#workspace button[data-prism-lens="basalt"]', "mobile Basalt Cyber-Grid lens");
    await sleep(140);
    await checkOverflow("mobile-datacenter-3d-matrix-basalt", "390x844");
    await cdp.clickSelector('#workspace button[data-prism-lens="cosmos"]', "mobile restore Stellar Cosmos lens");
    await sleep(120);

    // Mobile Datacenter Blueprint Studio (and verify mobile 3D Matrix RAF stopped on leave + Export modal)
    await clickWorkspaceTab("blueprints", "mobile datacenter blueprints");
    await verifyTabBarsGeometry("390x844", "datacenter/blueprints", { isDatacenter: true });
    await cdp.waitFor(
      `document.querySelectorAll('#workspace [data-blueprint-card]').length >= 4 &&
       window.__pvePanelDiagnostics?.()?.prism3d?.rafActive === false`,
      "mobile blueprint studio rendered & 3D Matrix RAF stopped on navigate away",
      8000
    );
    await sleep(180);
    await checkOverflow("mobile-datacenter-blueprints", "390x844");
    await cdp.clickSelector('#workspace [data-bp-export="builtin-k3s-stack"]', "mobile open Blueprint Export modal");
    await cdp.waitFor(`document.querySelectorAll('#modal-root [data-iac-tab]').length === 4`, "mobile Export modal 4 tabs");
    await checkOverflow("mobile-datacenter-blueprints-export-modal", "390x844");
    await cdp.closeAllModals();

    // Mobile Datacenter Topology Map
    await clickWorkspaceTab("topology", "mobile datacenter topology");
    await verifyTabBarsGeometry("390x844", "datacenter/topology", { isDatacenter: true });
    await cdp.waitFor(`Boolean(document.querySelector("#workspace svg.topo-svg"))`, "mobile topology svg rendered", 8000);
    await sleep(180);
    await checkOverflow("mobile-datacenter-topology", "390x844");

    // Mobile Datacenter Firewall Packet Tracer (with active simulation result)
    await clickWorkspaceTab("firewall", "mobile datacenter firewall");
    await verifyTabBarsGeometry("390x844", "datacenter/firewall", { isDatacenter: true });
    await cdp.waitFor(`Boolean(document.querySelector("#workspace .fwsim-card"))`, "mobile firewall tracer rendered", 8000);
    await cdp.clickSelector('#workspace .fwsim-card button[data-fw-preset="ssh"]', "mobile firewall ssh preset");
    await cdp.waitFor(`Boolean(document.querySelector("#workspace .fwsim-verdict"))`, "mobile firewall verdict rendered", 8000);
    await sleep(160);
    await checkOverflow("mobile-datacenter-firewall-tracer", "390x844");

    // Mobile Command Palette
    await cdp.clickSelector("#ctrlk-trigger", "mobile command palette");
    await sleep(160);
    await checkOverflow("mobile-palette", "390x844");
    await cdp.closeAllModals();

    // Mobile Settings Modal (Stage S1)
    await cdp.clickSelector("#settings-btn", "mobile Settings modal");
    await cdp.waitFor(
      `Boolean(document.querySelector('#modal-root [data-settings-modal="1"]'))`,
      "mobile S1 Settings modal rendered",
      6000
    );
    await sleep(140);
    await checkOverflow("mobile-s1-settings-modal", "390x844");
    await cdp.closeAllModals();
    executedActions.push("s1-mobile-settings-modal-390x844");

    // Mobile Create VM Wizard
    await cdp.clickSelector("#sidebar-toggle-btn", "open mobile sidebar for wizard");
    await sleep(140);
    await cdp.clickButtonByText("+ VM", ".tree-mobile-bar", true);
    await sleep(200);
    await checkOverflow("mobile-create-vm-wizard", "390x844");
    await cdp.closeAllModals();

    // Mobile Tasks Drawer
    const mobCollapsed = await cdp.evalJs(
      `document.getElementById("tasks-drawer").classList.contains("collapsed")`
    );
    if (mobCollapsed) {
      await cdp.clickSelector("#tasks-drawer .tasks-drawer-bar", "mobile expand tasks drawer");
      await sleep(160);
    }
    await checkOverflow("mobile-tasks-drawer", "390x844");
    await cdp.clickSelector("#tasks-drawer .tasks-drawer-bar", "mobile collapse tasks drawer");

    // Mobile Multi-Console Grid & Snippets Drawer overflow audit
    await cdp.clickSelector("#sidebar-toggle-btn", "mobile open tree for Multi-Console");
    await sleep(140);
    await cdp.clickButtonByText("⊞ Grid", ".tree-mobile-bar", true);
    await sleep(260);
    await checkOverflow("mobile-multiconsole-grid", "390x844");
    await cdp.clickSelector('#workspace [data-mc-open-snippets]', "mobile open Snippets Drawer");
    await sleep(180);
    await checkOverflow("mobile-snippets-drawer", "390x844");
    await cdp.clickSelector(
      '#snippets-drawer-root button[aria-label="Close Snippets Drawer"]',
      "mobile close Snippets Drawer"
    );
    await sleep(120);

    // Mobile Storage Treemap, Node Network & Guest Summary (with W4-3 tab bar & header button geometry checks)
    await cdp.clickSelector("#sidebar-toggle-btn", "mobile open tree for storage treemap");
    await sleep(140);
    await selectTreeResource("storage/pve-01/local-nvme");
    await clickWorkspaceTab("summary", "mobile storage treemap");
    await sleep(200);
    await verifyTabBarsGeometry("390x844", "storage/local-nvme/summary");
    await verifyWorkspaceHeaderButtons("w4-3-390x844-storage");
    await checkOverflow("mobile-storage-treemap", "390x844");

    await cdp.clickSelector("#sidebar-toggle-btn", "mobile open tree for node");
    await sleep(140);
    await selectTreeResource("node/pve-01");
    await clickWorkspaceTab("summary", "mobile node summary sensors");
    await cdp.waitFor(
      `Boolean(document.querySelector('#workspace [data-node-sensor-temp="1"]')) &&
       Boolean(document.querySelector('#workspace [data-node-sensor-power="1"]'))`,
      "mobile R3 Node pve-01 sensor badges rendered at 390x844",
      8000
    );
    await cdp.evalJs(`(() => {
      const d = document.querySelector('#workspace [data-node-sensors-breakdown="1"]');
      if (d) d.open = true;
    })()`);
    await sleep(120);
    await checkOverflow("mobile-node-sensors-390x844", "390x844");
    executedActions.push("r3-node-sensors-badges-thresholds-and-mobile-390x844");
    await clickWorkspaceTab("apt", "mobile node apt grouped subtabs");
    await sleep(140);
    await verifyTabBarsGeometry("390x844", "node/pve-01/apt");
    await verifyWorkspaceHeaderButtons("w4-3-390x844-node");
    await clickWorkspaceTab("network", "mobile node network");
    await sleep(180);
    await verifyTabBarsGeometry("390x844", "node/pve-01/network");
    await checkOverflow("mobile-node-network", "390x844");
    await cdp.clickSelector('#workspace [data-node-net-subtab="timemachine"]', "mobile node network time-machine");
    await cdp.waitFor(`Boolean(document.querySelector('#workspace [data-time-machine-panel="1"]'))`, "mobile node network time-machine rendered", 8000);
    await sleep(160);
    await checkOverflow("mobile-node-network-timemachine", "390x844");

    await cdp.clickSelector("#sidebar-toggle-btn", "mobile open tree for guest time-machine");
    await sleep(140);
    await selectTreeResource("qemu/100");
    await clickWorkspaceTab("hardware", "mobile guest hardware grouped subtabs");
    await sleep(140);
    await verifyTabBarsGeometry("390x844", "qemu/100/hardware");
    await verifyWorkspaceHeaderButtons("w4-3-390x844-guest");
    await clickWorkspaceTab("timemachine", "mobile guest time-machine");
    await cdp.waitFor(`Boolean(document.querySelector('#workspace [data-time-machine-panel="1"]'))`, "mobile guest time-machine rendered", 8000);
    await sleep(160);
    await verifyTabBarsGeometry("390x844", "qemu/100/timemachine");
    await checkOverflow("mobile-guest-timemachine", "390x844");
    executedActions.push("w4-3-explicit-geometry-qa-all-3-viewports");

    // =========================================================================
    // Step 12: Logout Teardown & Final Assertions
    // =========================================================================
    await cdp.setViewport(1366, 768, false);
    await cdp.clickSelector("#user-menu-btn", "open user menu for logout");
    await cdp.clickSelector("#logout-btn", "click Sign Out");
    await cdp.waitFor(
      `!document.getElementById("auth-overlay").hidden && document.getElementById("app-shell").hidden`,
      "returned to auth overlay after logout",
      10000
    );
    await sleep(200);
    const logoutAudit = await cdp.evalJs(`({
      favStatus: document.getElementById("app-favicon")?.dataset?.faviconStatus || "",
      leak: window.__qaLeakSnapshot(),
      diag: window.__pvePanelDiagnostics(),
    })`);
    if (logoutAudit.favStatus !== "idle") {
      throw new Error(`U8 expected favicon status 'idle' after logout, got '${logoutAudit.favStatus}'`);
    }
    if (
      logoutAudit.leak.activeEsCount !== 0 ||
      logoutAudit.leak.activeWsCount !== 0 ||
      logoutAudit.leak.activeIntervalCount !== 0 ||
      logoutAudit.diag.charts.activeRrdCharts !== 0 ||
      logoutAudit.diag.prism3d.rafActive !== false ||
      logoutAudit.diag.prism3d.activeInstances !== 0 ||
      logoutAudit.diag.consoleDock.hasPip !== false
    ) {
      throw new Error(`W6 Logout teardown leaked resources: ${JSON.stringify(logoutAudit)}`);
    }
    executedActions.push("logout-teardown");

    // Stage S1 Secondary Brand-Title & XSS-Safe Smoke Verification
    {
      const brandPort = await getFreePort();
      const brandBaseUrl = `http://127.0.0.1:${brandPort}`;
      const xssBrand = 'Orion <img src=x onerror="window.__xss=1"> Ops';
      const brandArgs = [
        "--mock-pve",
        "--listen",
        `127.0.0.1:${brandPort}`,
        "--data-dir",
        panelDataDir,
        "--brand-title",
        xssBrand,
      ];
      if (opts.dev && !opts.cwd) {
        brandArgs.push("--dev-web-dir", path.join(REPO_ROOT, "web"));
      }
      const brandProc = trackPanelProc(
        spawn(panelBin, brandArgs, {
          cwd: spawnCwd,
          stdio: ["ignore", "pipe", "pipe"],
        })
      );
      try {
        await waitForHttpOk(`${brandBaseUrl}/api/meta`, 15000);
        await cdp.send("Page.navigate", { url: `${brandBaseUrl}/` });
        await cdp.waitFor(
          `document.getElementById("auth-title")?.textContent?.trim() === ${JSON.stringify(xssBrand)}`,
          "S1 custom XSS-safe brand title rendered on auth screen",
          10000
        );
        const brandDocTitle = await cdp.evalJs(`document.title`);
        if (!brandDocTitle.startsWith(xssBrand)) {
          throw new Error(`S1 custom brand title missing in document.title: ${brandDocTitle}`);
        }
        await assertNoXss("s1-custom-brand-title");
        executedActions.push("s1-custom-brand-title-xss-safe");
      } finally {
        if (brandProc?.pid) {
          killPidTree(brandProc.pid);
        }
      }
    }

    // Stage S2 Secondary Server Verification: Real HTTP 429 + Retry-After, Dynamic Remember-Me Days, & XSS-Safe 429 UI Banner
    {
      const s2Port = await getFreePort();
      const s2BaseUrl = `http://127.0.0.1:${s2Port}`;
      const s2Args = [
        "--mock-pve",
        "--listen",
        `127.0.0.1:${s2Port}`,
        "--data-dir",
        panelDataDir,
        "--trusted-proxies",
        "127.0.0.1/32",
        "--max-login-failures",
        "2",
        "--ban-duration-secs",
        "120",
        "--remember-me-days",
        "14",
      ];
      if (opts.dev && !opts.cwd) {
        s2Args.push("--dev-web-dir", path.join(REPO_ROOT, "web"));
      }
      const s2Proc = trackPanelProc(
        spawn(panelBin, s2Args, {
          cwd: spawnCwd,
          stdio: ["ignore", "pipe", "pipe"],
        })
      );
      try {
        await waitForHttpOk(`${s2BaseUrl}/api/meta`, 15000);

        // 1. Direct Node fetch verifies real Rust fail2ban 429 + Retry-After via trusted proxy XFF
        const fail1 = await fetch(`${s2BaseUrl}/api/auth/login`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-For": "198.51.100.42",
          },
          body: JSON.stringify({ username: "root", realm: "pam", password: "wrong-password-1" }),
        });
        if (fail1.status !== 401) {
          throw new Error(`S2 expected 401 on 1st failed login, got ${fail1.status}`);
        }
        const fail2 = await fetch(`${s2BaseUrl}/api/auth/login`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-For": "198.51.100.42",
          },
          body: JSON.stringify({ username: "root", realm: "pam", password: "wrong-password-2" }),
        });
        const retryHdr = Number.parseInt(fail2.headers.get("retry-after") || "0", 10);
        const fail2Body = await fail2.json();
        if (
          fail2.status !== 429 ||
          fail2Body?.error?.code !== "RATE_LIMITED" ||
          !(retryHdr > 0)
        ) {
          throw new Error(
            `S2 expected real 429 RATE_LIMITED + Retry-After, got status=${fail2.status} retry=${retryHdr} body=${JSON.stringify(fail2Body)}`
          );
        }

        // 2. Browser UI check on isolated server: dynamic 14-day label & XSS-safe 429 retry banner (synthetic fetch stub to avoid Chromium network-error log noise)
        await cdp.send("Page.navigate", { url: `${s2BaseUrl}/` });
        await cdp.waitFor(
          `!document.getElementById("login-form")?.hidden &&
           document.querySelectorAll("#login-realm option").length > 0 &&
           (document.getElementById("login-remember-text")?.textContent || "").includes(${JSON.stringify(L.remember14)}) &&
           (document.getElementById("auth-banner")?.textContent || "").includes("Sign in")`,
          "S2 dynamic 14-day remember-me checkbox label & login form ready",
          10000
        );
        await cdp.evalJs(`(() => {
          window.__qaOrigFetch = window.fetch;
          window.fetch = async (url, init) => {
            if (String(url) === "/api/auth/login") {
              return new Response(
                JSON.stringify({
                  error: {
                    code: "RATE_LIMITED",
                    message: "Too many failed login attempts",
                    details: { retry_after_secs: 120 },
                  },
                }),
                {
                  status: 429,
                  headers: {
                    "Content-Type": "application/json",
                    "Retry-After": "120",
                  },
                }
              );
            }
            return window.__qaOrigFetch(url, init);
          };
          const u = document.getElementById("login-username");
          const p = document.getElementById("login-password");
          u.value = "root";
          p.value = "bad-pw";
          document.getElementById("login-form").requestSubmit();
        })()`);
        await cdp.waitFor(
          `document.getElementById("auth-banner")?.dataset?.rateLimited === "1" &&
           (document.getElementById("auth-banner")?.textContent || "").includes(${JSON.stringify(L.tooManyAttempts)}) &&
           (document.getElementById("auth-banner")?.textContent || "").includes(${JSON.stringify(L.twoMinutes)}) &&
           (document.getElementById("auth-banner")?.textContent || "").includes(${JSON.stringify(L.retryInPrefix)})`,
          "S2 429 rate-limit banner rendered with retry-after duration & live countdown",
          8000
        );
        // Stage U21-2: Verify live second-by-second countdown ticks down & root+pve PAM realm hint
        const s2Tick1 = await cdp.evalJs(`Number(document.getElementById("auth-banner")?.dataset?.retryAfterSecs || 0)`);
        await sleep(1250);
        const s2Tick2 = await cdp.evalJs(`Number(document.getElementById("auth-banner")?.dataset?.retryAfterSecs || 0)`);
        if (!(s2Tick1 > 0 && s2Tick2 > 0 && s2Tick2 < s2Tick1)) {
          throw new Error(`U21-2 live 429 countdown did not tick down: t1=${s2Tick1}, t2=${s2Tick2}`);
        }
        await cdp.evalJs(`(() => {
          const u = document.getElementById("login-username");
          const r = document.getElementById("login-realm");
          u.value = "root";
          u.dispatchEvent(new Event("input", { bubbles: true }));
          r.value = "pve";
          r.dispatchEvent(new Event("change", { bubbles: true }));
        })()`);
        await cdp.waitFor(
          `!document.getElementById("login-realm-hint")?.hidden &&
           (document.getElementById("login-realm-hint")?.textContent || "").includes(${JSON.stringify(L.rootPamHint)})`,
          "U21-2 root+pve Linux PAM realm hint displayed",
          5000
        );
        await cdp.clickSelector('#login-realm-hint [data-login-switch-pam="1"]', "U21-2 click Switch to PAM");
        await cdp.waitFor(
          `document.getElementById("login-realm")?.value === "pam" && Boolean(document.getElementById("login-realm-hint")?.hidden)`,
          "U21-2 Switch to PAM button set realm=pam and hid hint",
          5000
        );
        await cdp.evalJs(`(() => {
          if (window.__qaOrigFetch) {
            window.fetch = window.__qaOrigFetch;
            delete window.__qaOrigFetch;
          }
        })()`);
        await assertNoXss("s2-rate-limit-banner");
        executedActions.push("s2-isolated-429-lockout-and-dynamic-remember-ui");
        executedActions.push("u21-login-live-countdown-and-root-pam-hint");
      } finally {
        if (s2Proc?.pid) {
          killPidTree(s2Proc.pid);
        }
      }
    }

    // Stage U21-2 Secondary Server Verification: Default Progressive Login Cooldown (1-5 -> 401, 6 -> 15s 429)
    {
      const u21Port = await getFreePort();
      const u21BaseUrl = `http://127.0.0.1:${u21Port}`;
      const u21TempDir = fs.mkdtempSync(path.join(os.tmpdir(), "pve-panel-qa-u21-"));
      const u21Args = [
        "--mock-pve",
        "--listen",
        `127.0.0.1:${u21Port}`,
        "--data-dir",
        u21TempDir,
        "--trusted-proxies",
        "127.0.0.1/32",
      ];
      const u21Proc = trackPanelProc(
        spawn(panelBin, u21Args, {
          cwd: spawnCwd,
          stdio: ["ignore", "pipe", "pipe"],
        })
      );
      try {
        await waitForHttpOk(`${u21BaseUrl}/api/meta`, 15000);
        for (let i = 1; i <= 5; i++) {
          const r = await fetch(`${u21BaseUrl}/api/auth/login`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Forwarded-For": "203.0.113.55",
            },
            body: JSON.stringify({ username: "root", realm: "pam", password: `wrong-${i}` }),
          });
          if (r.status !== 401) {
            throw new Error(`U21-2 expected 401 on attempt ${i}, got ${r.status}`);
          }
        }
        const r6 = await fetch(`${u21BaseUrl}/api/auth/login`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-For": "203.0.113.55",
          },
          body: JSON.stringify({ username: "root", realm: "pam", password: "wrong-6" }),
        });
        const retry6 = Number.parseInt(r6.headers.get("retry-after") || "0", 10);
        if (r6.status !== 429 || retry6 < 14 || retry6 > 15) {
          throw new Error(
            `U21-2 expected 429 with 15s progressive cooldown on attempt 6, got status=${r6.status} retry=${retry6}`
          );
        }
        executedActions.push("u21-progressive-login-cooldown-15s-tier");
      } finally {
        if (u21Proc?.pid) {
          killPidTree(u21Proc.pid);
        }
        fs.rmSync(u21TempDir, { recursive: true, force: true });
      }
    }

    // Stage M3 Secondary Server Verification: Local Mock Release Server -> Live Security Advisory Banner in #workspace-main
    {
      const m3Port = await getFreePort();
      const m3BaseUrl = `http://127.0.0.1:${m3Port}`;
      const m3TempDir = fs.mkdtempSync(path.join(os.tmpdir(), "pve-panel-qa-m3-"));
      const m3Manifest = JSON.stringify({
        latest_version: "9.9.9",
        security_min_version: "9.9.9",
        cve_ids: ["CVE-2026-99999"],
        advisory_url: "https://github.com/darkness184/pve-panel/security/advisories/GHSA-m3-browser",
        notes_summary: 'Critical <img src=x onerror="window.__xss=1"> security update test',
      });
      const mockReleaseServer = http.createServer((req, res) => {
        if (req.url === "/releases/latest") {
          res.writeHead(302, { Location: "/releases/tag/v9.9.9" });
          res.end();
          return;
        }
        if (req.url === "/releases/download/v9.9.9/release-manifest.json") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(m3Manifest);
          return;
        }
        res.writeHead(404);
        res.end("not found");
      });
      await new Promise((resolve) => mockReleaseServer.listen(0, "127.0.0.1", resolve));
      const mockRelPort = mockReleaseServer.address().port;
      const m3Args = [
        "--mock-pve",
        "--listen",
        `127.0.0.1:${m3Port}`,
        "--data-dir",
        m3TempDir,
        "--release-base-url",
        `http://127.0.0.1:${mockRelPort}`,
      ];
      if (opts.dev && !opts.cwd) {
        m3Args.push("--dev-web-dir", path.join(REPO_ROOT, "web"));
      }
      const m3Proc = trackPanelProc(
        spawn(panelBin, m3Args, {
          cwd: spawnCwd,
          stdio: ["ignore", "pipe", "pipe"],
        })
      );
      try {
        await waitForHttpOk(`${m3BaseUrl}/api/meta`, 15000);
        await cdp.setViewport(1366, 768, false);
        await cdp.send("Page.navigate", { url: `${m3BaseUrl}/` });
        await cdp.waitFor(
          `!document.getElementById("login-form")?.hidden && document.querySelectorAll("#login-realm option").length > 0`,
          "M3 secondary server login form ready",
          10000
        );
        await cdp.evalJs(`(() => {
          document.getElementById("login-username").value = "root";
          document.getElementById("login-password").value = "proxmox";
          document.getElementById("login-form").requestSubmit();
        })()`);
        await cdp.waitFor(
          `!document.getElementById("app-shell")?.hidden && Boolean(document.getElementById("workspace-main"))`,
          "M3 secondary server authenticated into workspace-main",
          10000
        );
        await cdp.clickSelector("#settings-btn", "M3 open Settings modal to trigger update check");
        await cdp.waitFor(
          `Boolean(document.querySelector('#modal-root [data-settings-check-update="1"]'))`,
          "M3 Settings Check for Updates button visible",
          6000
        );
        await cdp.clickSelector('#modal-root [data-settings-check-update="1"]', "M3 click Check for Updates");
        await cdp.waitFor(
          `!document.querySelector('#workspace-main [data-security-advisory-banner="1"]')?.hidden &&
           (document.querySelector('#workspace-main [data-security-advisory-banner="1"]')?.textContent || "").includes("CVE-2026-99999") &&
           (document.querySelector('#workspace-main [data-security-advisory-banner="1"]')?.textContent || "").includes(${JSON.stringify(L.advisoryTitle)})`,
          "M3 Security Update Required banner rendered in #workspace-main with CVE-2026-99999",
          10000
        );
        await cdp.closeAllModals();
        await assertNoXss("m3-security-advisory-banner");

        // U21-3: update pill, one-time toast, per-version snooze, and Software Update Modal
        await cdp.waitFor(
          `!document.getElementById("update-pill")?.hidden &&
           (document.getElementById("update-pill")?.textContent || "").includes("9.9.9") &&
           document.getElementById("update-pill")?.dataset?.updateSecurity === "1"`,
          "U21-3 update pill ⬆ v9.9.9 visible with security styling",
          8000
        );
        await cdp.waitFor(
          `Boolean(document.querySelector('[data-update-toast="9.9.9"]'))`,
          "U21-3 one-time update toast rendered",
          8000
        );
        const u213ToastInfo = await cdp.evalJs(`(() => {
          const toast = document.querySelector('[data-update-toast="9.9.9"]');
          return {
            security: toast?.dataset?.updateSecurity === "1",
            hasView: Boolean(toast?.querySelector('[data-update-toast-open="1"]')),
            hasDismiss: Boolean(toast?.querySelector('[data-update-toast-dismiss="1"]')),
            hasSkip: Boolean(toast?.querySelector('[data-update-toast-skip="1"]')),
          };
        })()`);
        if (
          !u213ToastInfo.security ||
          !u213ToastInfo.hasView ||
          !u213ToastInfo.hasDismiss ||
          !u213ToastInfo.hasSkip
        ) {
          throw new Error(`U21-3 toast mismatch: ${JSON.stringify(u213ToastInfo)}`);
        }
        await cdp.clickSelector('[data-update-toast-skip="1"]', "U21-3 click Skip v9.9.9");
        await cdp.waitFor(
          `!document.querySelector('[data-update-toast="9.9.9"]') &&
           localStorage.getItem("pve_panel_snoozed_update_version") === "9.9.9"`,
          "U21-3 snooze persisted v9.9.9 and removed toast",
          4000
        );
        await cdp.send("Page.reload", { ignoreCache: true });
        await cdp.waitFor(
          `!document.getElementById("update-pill")?.hidden &&
           (document.getElementById("update-pill")?.textContent || "").includes("9.9.9") &&
           !document.querySelector('[data-update-toast="9.9.9"]')`,
          "U21-3 snoozed version suppresses toast after reload while pill remains",
          10000
        );
        await cdp.evalJs(`localStorage.removeItem("pve_panel_snoozed_update_version")`);
        await cdp.send("Page.reload", { ignoreCache: true });
        await cdp.waitFor(
          `Boolean(document.querySelector('[data-update-toast="9.9.9"]'))`,
          "U21-3 toast returns after clearing snooze",
          10000
        );
        await cdp.clickSelector('[data-update-toast-dismiss="1"]', "U21-3 Dismiss toast");
        await cdp.waitFor(
          `!document.querySelector('[data-update-toast="9.9.9"]') && !document.getElementById("update-pill")?.hidden`,
          "U21-3 Dismiss removed toast and kept pill",
          4000
        );
        await cdp.clickSelector("#update-pill", "U21-3 open Software Update Modal from pill");
        await cdp.waitFor(
          `Boolean(document.querySelector('#modal-root [data-update-modal="1"]'))`,
          "U21-3 Software Update Modal rendered",
          4000
        );
        const u213Modal = await cdp.evalJs(`(() => {
          const body = document.querySelector('#modal-root [data-update-modal="1"]');
          const text = body?.textContent || "";
          return {
            current: body?.dataset?.updateCurrentVersion || "",
            latest: body?.dataset?.updateLatestVersion || "",
            available: body?.dataset?.updateUpdateAvailable === "1",
            security: body?.dataset?.updateSecurityRequired === "1",
            versions: Boolean(body?.querySelector('[data-update-versions="1"]')),
            securityNotice: Boolean(body?.querySelector(".update-security-notice")),
            releaseHref: body?.querySelector('[data-update-release-link="1"]')?.getAttribute("href") || "",
            applyBtn: Boolean(body?.querySelector('[data-update-apply-btn="1"]')),
            command: body?.querySelector('[data-update-command-value="1"]')?.textContent || "",
            copyBtn: Boolean(body?.querySelector('[data-update-copy-command="1"]')),
            mentionsLatest: text.includes("9.9.9"),
          };
        })()`);
        if (
          !u213Modal.current ||
          u213Modal.latest !== "9.9.9" ||
          !u213Modal.available ||
          !u213Modal.security ||
          !u213Modal.versions ||
          !u213Modal.securityNotice ||
          !u213Modal.releaseHref.endsWith("/releases/tag/v9.9.9") ||
          !u213Modal.applyBtn ||
          !u213Modal.command.includes("self-update") ||
          !u213Modal.copyBtn ||
          !u213Modal.mentionsLatest
        ) {
          throw new Error(`U21-3 modal mismatch: ${JSON.stringify(u213Modal)}`);
        }
        await cdp.closeAllModals();
        await assertNoXss("u21-3-update-center");
        executedActions.push("u21-3-update-pill-toast-snooze-and-modal");

        const m3GeomDesktop = await cdp.evalJs(`(() => {
          const topbar = document.getElementById("topbar");
          const banner = document.querySelector('#workspace-main [data-security-advisory-banner="1"]');
          const settingsBtn = document.getElementById("settings-btn");
          const pill = document.getElementById("update-pill");
          return {
            topbarH: topbar?.getBoundingClientRect().height || 0,
            bannerVisible: Boolean(banner && !banner.hidden && banner.getBoundingClientRect().height > 20),
            hasDot: Boolean(settingsBtn?.classList.contains("has-update") && settingsBtn?.classList.contains("has-security-update")),
            pillVisible: Boolean(pill && !pill.hidden && pill.getBoundingClientRect().height > 0),
            overflow: document.documentElement.scrollWidth - window.innerWidth,
          };
        })()`);
        if (
          m3GeomDesktop.topbarH > 52 ||
          !m3GeomDesktop.bannerVisible ||
          !m3GeomDesktop.hasDot ||
          !m3GeomDesktop.pillVisible ||
          m3GeomDesktop.overflow > 1
        ) {
          throw new Error(`M3 CVE banner desktop geometry failed: ${JSON.stringify(m3GeomDesktop)}`);
        }
        await cdp.setViewport(390, 844, true);
        await sleep(160);
        const m3MobileOverflow = await cdp.evalJs(
          `document.documentElement.scrollWidth - window.innerWidth`
        );
        if (m3MobileOverflow > 1) {
          throw new Error(`M3 CVE banner mobile overflow at 390x844: ${m3MobileOverflow}px`);
        }
        await cdp.setViewport(1366, 768, false);
        await cdp.clickSelector("#user-menu-btn", "M3 open user menu for logout");
        await cdp.clickSelector("#logout-btn", "M3 click Sign Out before stopping m3Proc");
        await cdp.waitFor(
          `!document.getElementById("auth-overlay").hidden && document.getElementById("app-shell").hidden`,
          "M3 secondary server logged out cleanly before teardown",
          8000
        );
        await sleep(120);
        visitedScreens.push("m3/security-advisory-banner");
        executedActions.push("m3-cve-security-advisory-banner-live-verification");
      } finally {
        if (m3Proc?.pid) {
          killPidTree(m3Proc.pid);
        }
        await new Promise((resolve) => mockReleaseServer.close(resolve));
        fs.rmSync(m3TempDir, { recursive: true, force: true });
      }
    }

    // Stage R1 Secondary Server Verification: Standalone 1/1 Single-Node Quorum UI + Perl String Scalars + Quiet 403 Probe
    {
      const r1Port = await getFreePort();
      const r1BaseUrl = `http://127.0.0.1:${r1Port}`;
      const r1TempDir = fs.mkdtempSync(path.join(os.tmpdir(), "pve-panel-qa-r1-"));
      const mockSoloPve = http.createServer((req, res) => {
        const u = (req.url || "").split("?")[0];
        if (u === "/api2/json/version") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { version: "8.4.1", release: "8.4", repoid: "r1solo01" } }));
          return;
        }
        if (u === "/api2/json/cluster/status") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              data: [
                {
                  type: "node",
                  id: "node/pve-solo",
                  name: "pve-solo",
                  online: "1",
                  local: "1",
                  ip: "10.20.30.40",
                  level: "",
                },
              ],
            })
          );
          return;
        }
        if (u === "/api2/json/cluster/resources") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              data: [
                {
                  id: "node/pve-solo",
                  type: "node",
                  node: "pve-solo",
                  status: "online",
                  cpu: "0.18",
                  maxcpu: "8",
                  mem: "4294967296",
                  maxmem: "17179869184",
                  disk: "10737418240",
                  maxdisk: "107374182400",
                  uptime: "86400",
                },
                {
                  id: "qemu/501",
                  type: "qemu",
                  vmid: "501",
                  node: "pve-solo",
                  name: "solo-app",
                  status: "running",
                  template: "0",
                  cpu: "0.12",
                  maxcpu: "4",
                  mem: "2147483648",
                  maxmem: "4294967296",
                  disk: "0",
                  maxdisk: "34359738368",
                  uptime: "43200",
                },
                {
                  id: "storage/pve-solo/local",
                  type: "storage",
                  storage: "local",
                  node: "pve-solo",
                  plugintype: "dir",
                  status: "available",
                  shared: "0",
                  disk: "10737418240",
                  maxdisk: "107374182400",
                  content: "iso,vztmpl,backup,images,rootdir",
                },
              ],
            })
          );
          return;
        }
        if (u === "/api2/json/nodes/pve-solo/storage/local/content") {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: null, message: "Permission check failed (/storage/local, Datastore.Audit)" }));
          return;
        }
        if (u === "/api2/json/nodes/pve-solo/apt/repositories") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              data: {
                files: [],
                errors: [],
                digest: "0000000000000000000000000000000000000000",
                "standard-repos": [],
              },
            })
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [] }));
      });
      await new Promise((resolve) => mockSoloPve.listen(0, "127.0.0.1", resolve));
      const soloPvePort = mockSoloPve.address().port;
      const r1Args = [
        "--listen",
        `127.0.0.1:${r1Port}`,
        "--data-dir",
        r1TempDir,
        "--pve-urls",
        `http://127.0.0.1:${soloPvePort}`,
        "--token",
        "root@pam!pvepanel=11111111-1111-1111-1111-111111111111",
      ];
      if (opts.dev && !opts.cwd) {
        r1Args.push("--dev-web-dir", path.join(REPO_ROOT, "web"));
      }
      const r1Proc = trackPanelProc(
        spawn(panelBin, r1Args, {
          cwd: spawnCwd,
          stdio: ["ignore", "pipe", "pipe"],
        })
      );
      try {
        await waitForHttpOk(`${r1BaseUrl}/api/meta`, 15000);
        await cdp.setViewport(1366, 768, false);
        await cdp.send("Page.navigate", { url: `${r1BaseUrl}/` });
        await cdp.waitFor(
          `!document.getElementById("app-shell")?.hidden &&
           Boolean(document.querySelector('#workspace .dc-kpi-grid [data-kpi="quorum"]')) &&
           (document.querySelector('#workspace .dc-kpi-grid [data-kpi="quorum"] .kpi-sub')?.textContent || "").includes("Standalone")`,
          "R1 standalone single-node quorum KPI rendered",
          12000
        );
        const r1Check = await cdp.evalJs(`(async () => {
          const card = document.querySelector('#workspace .dc-kpi-grid [data-kpi="quorum"]');
          const fill = card?.querySelector(".progress-fill");
          const pill = document.getElementById("fleet-switcher-pill");
          const dot = document.getElementById("fleet-pill-dot");
          const ovRes = await fetch("/api/cluster/overview", { credentials: "same-origin" });
          const ov = await ovRes.json();
          const auditRes = await fetch("/api/cluster/backup/audit", { credentials: "same-origin" });
          return {
            lang: document.documentElement.lang,
            kpiHealth: card?.dataset?.health || "",
            kpiValue: (card?.querySelector(".kpi-value")?.textContent || "").trim(),
            kpiSub: (card?.querySelector(".kpi-sub")?.textContent || "").trim(),
            fillHasOk: Boolean(fill?.classList?.contains("ok")),
            fillWidth: fill?.style?.width || "",
            dotHasOk: Boolean(dot?.classList?.contains("ok")),
            pillText: (pill?.textContent || "").trim(),
            pillTitle: pill?.title || "",
            ovStatus: ovRes.status,
            ovStandalone: ov?.data?.quorum?.standalone ?? ov?.quorum?.standalone ?? null,
            ovQuorate: ov?.data?.quorum?.quorate ?? ov?.quorum?.quorate ?? null,
            auditStatus: auditRes.status,
          };
        })()`);
        if (
          r1Check.lang !== targetLocale ||
          r1Check.kpiHealth !== "ok" ||
          r1Check.kpiValue !== "1 / 1" ||
          !r1Check.kpiSub.includes("1/1 Quorate (Standalone)") ||
          !r1Check.fillHasOk ||
          r1Check.fillWidth !== "100%" ||
          !r1Check.dotHasOk ||
          !(r1Check.pillText.includes("Standalone") || r1Check.pillTitle.includes("1/1 Quorate (Standalone)")) ||
          r1Check.ovStatus !== 200 ||
          r1Check.ovStandalone !== true ||
          r1Check.ovQuorate !== true ||
          r1Check.auditStatus !== 200
        ) {
          throw new Error(`R1 standalone single-node quorum UI check failed: ${JSON.stringify(r1Check)}`);
        }
        // Navigate away from the passwordless loopback Appliance instance before stopping r1Proc
        // so the browser closes its SSE EventSource cleanly (preventing ERR_CONNECTION_RESET).
        await cdp.send("Page.navigate", { url: "about:blank" });
        await sleep(150);
        visitedScreens.push("r1/standalone-quorum-datacenter");
        executedActions.push("r1-standalone-single-node-quorum-and-perl-flex-ui");
      } finally {
        if (r1Proc?.pid) {
          killPidTree(r1Proc.pid);
        }
        await new Promise((resolve) => mockSoloPve.close(resolve));
        fs.rmSync(r1TempDir, { recursive: true, force: true });
      }
    }

    const unhandledRejections = await cdp.evalJs("window.__unhandledRejections || []");
    await assertNoXss("final");

    const summary = {
      status: "PASS",
      locale: targetLocale,
      mode: opts.dev ? "dev-web-dir" : "embedded-release",
      binary: path.basename(panelBin),
      port: panelPort,
      brandTitle: expectedBrandTitle,
      cwd: spawnCwd,
      visitedScreensCount: visitedScreens.length,
      executedActionsCount: executedActions.length,
      viewportChecks,
      w43GeometryChecks,
      executedActions,
      leakAudit: leakAuditReport,
      w36StressAudit: w36StressAuditReport,
      consoleErrorsCount: consoleErrors.length,
      pageErrorsCount: pageErrors.length,
      unhandledRejectionsCount: unhandledRejections.length,
      httpErrorsCount: httpErrors.length,
      networkFailuresCount: networkFailures.length,
      overflowFailuresCount: overflowFailures.length,
    };

    const failures = [];
    if (consoleErrors.length > 0) failures.push(`consoleErrors: ${JSON.stringify(consoleErrors)}`);
    if (pageErrors.length > 0) failures.push(`pageErrors: ${JSON.stringify(pageErrors)}`);
    if (unhandledRejections.length > 0) {
      failures.push(`unhandledRejections: ${JSON.stringify(unhandledRejections)}`);
    }
    if (httpErrors.length > 0) failures.push(`httpErrors: ${JSON.stringify(httpErrors)}`);
    if (networkFailures.length > 0) {
      failures.push(`networkFailures: ${JSON.stringify(networkFailures)}`);
    }
    if (overflowFailures.length > 0) {
      failures.push(`overflowFailures: ${JSON.stringify(overflowFailures)}`);
    }

    if (failures.length > 0) {
      summary.status = "FAIL";
      console.error(JSON.stringify(summary, null, 2));
      for (const f of failures) console.error("FAILURE:", f);
      process.exitCode = 1;
      return summary;
    } else {
      console.log(JSON.stringify(summary, null, 2));
      return summary;
    }
  } catch (err) {
    console.error(
      "QA_DIAG_ON_ERROR:",
      JSON.stringify({ locale: targetLocale, consoleErrors, pageErrors, httpErrors, networkFailures }, null, 2)
    );
    throw err;
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    cleanup();
  }
}

async function runQaSuite() {
  const opts = parseCliArgs(process.argv.slice(2));
  const targetLocales =
    opts.locales && opts.locales.length > 0 ? opts.locales : [opts.locale || "en"];
  for (const loc of targetLocales) {
    const res = await runSingleLocaleSuite(opts, loc);
    if (!res || res.status !== "PASS") {
      throw new Error(`QA browser suite failed for locale '${loc}'`);
    }
  }
  console.log("QA_BROWSER_SUITE_PASS");
}

runQaSuite().catch((err) => {
  console.error("QA_BROWSER_SUITE_ERROR:", err?.stack || err);
  killSpawnedPanels();
  process.exit(1);
});

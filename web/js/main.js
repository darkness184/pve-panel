/**
 * pve-panel entry point: Hybrid Auth (Mode A + 2FA + Mode B + Ticket Elevation),
 * SSE Store, and 4-Zone Operator UI Shell.
 */

import { apiGet, apiPost, setApiErrorHooks } from "./lib/api.js";
import {
  formatAdvisorPillPresentation,
  getAdvisorDiagnostics,
  initAdvisorController,
  openAdvisorModal,
  registerAdvisorActionHandlers,
  stopAdvisorController,
  subscribeAdvisor,
} from "./lib/advisor.js";
import { getChartDiagnostics } from "./lib/charts.js";
import { badge, clear, el } from "./lib/dom.js";
import {
  getLocale,
  listAvailableLocales,
  setLocale,
  subscribeLocale,
  t,
} from "./lib/i18n.js";
import {
  applyConsolePrefsToDom,
  formatLoginErrorBanner,
  formatSelfTelemetrySummary,
  formatUpdateStatusSummary,
  getEffectivePrefs,
  getPrefsDiagnostics,
  resolveBrandTitle,
  resolveLoginRememberDefaults,
} from "./lib/prefs.js";
import {
  applyDensity,
  applyTheme,
  clearSessionData,
  connectSse,
  disconnectSse,
  getClusterSummary,
  getResources,
  getState,
  getStoreDiagnostics,
  selectResource,
  setAuth,
  setMeta,
  setMobileSidebarOpen,
  subscribe,
  toggleDensity,
  toggleTheme,
} from "./lib/store.js";
import { showToast } from "./ui/modal.js";
import {
  destroyConsoleDock,
  getConsoleDockDiagnostics,
  openMultiConsoleWorkspace,
  registerClusterSwitchHandler,
} from "./ui/console-dock.js";
import {
  bootstrapFleetOnAuth,
  getFleetUiDiagnostics,
  initFleetSwitcher,
  switchActiveCluster,
} from "./ui/fleet-switcher.js";
import {
  isEditableTarget,
  isPaletteOpen,
  openCommandPalette,
} from "./ui/palette.js";
import { getPrism3dDiagnostics } from "./ui/prism-3d.js";
import { createPveumWizard } from "./ui/pveum-wizard.js";
import {
  initPwaNotify,
  registerPanelServiceWorker,
  resetPwaNotifySession,
} from "./ui/pwa-notify.js";
import { isSettingsModalOpen, openSettingsModal } from "./ui/settings-modal.js";
import {
  closeSnippetsDrawer,
  destroySnippetsDrawer,
  isSnippetsDrawerOpen,
} from "./ui/snippets-drawer.js";
import { initTasksDrawer } from "./ui/tasks-drawer.js";
import { initResourceTree } from "./ui/tree.js";
import { initWorkspace } from "./ui/workspace.js";
import {
  initUpdateCenter,
  openUpdateModal,
  refreshUpdateStatus,
} from "./ui/update-center.js";
import { openTicketElevationModal } from "./views/console.js";
import { createLoginUiController } from "./views/login.js";
import { openBackupNowModal } from "./views/storage.js";
import { openCreateLxcWizard, openCreateVmWizard } from "./views/wizards.js";

let pendingChallengeId = null;
let rememberTouchedByUser = false;

const els = {
  authOverlay: document.getElementById("auth-overlay"),
  authTitle: document.getElementById("auth-title"),
  authSubtitle: document.getElementById("auth-subtitle"),
  loginLocale: document.getElementById("login-locale"),
  loginLocaleLabel: document.getElementById("login-locale-label"),
  loginUsernameLabel: document.getElementById("login-username-label"),
  loginRealmLabel: document.getElementById("login-realm-label"),
  loginSubmitBtn: document.getElementById("login-submit-btn"),
  tfaCodeLabel: document.getElementById("tfa-code-label"),
  tfaSubmitBtn: document.getElementById("tfa-submit-btn"),
  authMetaStrip: document.getElementById("auth-meta-strip"),
  authBanner: document.getElementById("auth-banner"),
  loginForm: document.getElementById("login-form"),
  usernameGroup: document.getElementById("username-group"),
  realmGroup: document.getElementById("realm-group"),
  passwordLabel: document.getElementById("password-label"),
  loginUsername: document.getElementById("login-username"),
  loginRealm: document.getElementById("login-realm"),
  loginRealmHint: document.getElementById("login-realm-hint"),
  loginPassword: document.getElementById("login-password"),
  rememberGroup: document.getElementById("remember-group"),
  loginRemember: document.getElementById("login-remember"),
  loginRememberText: document.getElementById("login-remember-text"),
  tfaForm: document.getElementById("tfa-form"),
  tfaCode: document.getElementById("tfa-code"),
  tfaCancelBtn: document.getElementById("tfa-cancel-btn"),
  loginPveumMount: document.getElementById("login-pveum-mount"),

  appShell: document.getElementById("app-shell"),
  sidebarToggleBtn: document.getElementById("sidebar-toggle-btn"),
  topbarBrandTitle: document.getElementById("topbar-brand-title"),
  panelVersion: document.getElementById("panel-version"),
  fleetSwitcherWrap: document.getElementById("fleet-switcher-wrap"),
  fleetSwitcherPill: document.getElementById("fleet-switcher-pill"),
  fleetPillDot: document.getElementById("fleet-pill-dot"),
  fleetPillName: document.getElementById("fleet-pill-name"),
  fleetPillMeta: document.getElementById("fleet-pill-meta"),
  fleetSwitcherDropdown: document.getElementById("fleet-switcher-dropdown"),
  liveConnDot: document.getElementById("live-conn-dot"),
  clusterStatusBadge: document.getElementById("cluster-status-badge"),
  failoverBadge: document.getElementById("failover-badge"),
  sseBadge: document.getElementById("sse-badge"),
  advisorPill: document.getElementById("advisor-pill"),
  multiconsoleBtn: document.getElementById("multiconsole-btn"),
  ctrlkTrigger: document.getElementById("ctrlk-trigger"),
  notifyBellBtn: document.getElementById("notify-bell-btn"),
  settingsBtn: document.getElementById("settings-btn"),
  settingsMenuBtn: document.getElementById("settings-menu-btn"),
  updateMenuBtn: document.getElementById("update-menu-btn"),
  updatePill: document.getElementById("update-pill"),
  notifyMenuBtn: document.getElementById("notify-menu-btn"),
  densityToggle: document.getElementById("density-toggle"),
  densityMenuBtn: document.getElementById("density-menu-btn"),
  themeToggle: document.getElementById("theme-toggle"),
  userMenuBtn: document.getElementById("user-menu-btn"),
  userBadge: document.getElementById("user-badge"),
  userMenuDropdown: document.getElementById("user-menu-dropdown"),
  userMenuInfo: document.getElementById("user-menu-info"),
  elevateTicketBtn: document.getElementById("elevate-ticket-btn"),
  logoutBtn: document.getElementById("logout-btn"),

  mobileDrawerBackdrop: document.getElementById("mobile-drawer-backdrop"),
  leftPane: document.getElementById("left-pane"),
  leftResizer: document.getElementById("left-resizer"),
  workspace: document.getElementById("workspace"),
  drawerResizer: document.getElementById("drawer-resizer"),
  tasksDrawer: document.getElementById("tasks-drawer"),
};

const treeUi = initResourceTree(els.leftPane, els.leftResizer, {
  onCreateVm: () => openCreateVmWizard({ defaultNode: resolveSelectedNode() }),
  onCreateCt: () => openCreateLxcWizard({ defaultNode: resolveSelectedNode() }),
  onOpenMultiConsole: () => openMultiConsoleWorkspace(),
});
const fleetUi = initFleetSwitcher({
  wrapEl: els.fleetSwitcherWrap,
  pillBtn: els.fleetSwitcherPill,
  dotEl: els.fleetPillDot,
  nameEl: els.fleetPillName,
  metaEl: els.fleetPillMeta,
  dropdownEl: els.fleetSwitcherDropdown,
});
const workspaceUi = initWorkspace(els.workspace, {
  onOpenSettings: () => openSettingsModal(),
});
const tasksDrawerUi = initTasksDrawer(els.tasksDrawer, els.drawerResizer);
const updateCenterUi = initUpdateCenter({ pillBtn: els.updatePill });
const loginPveumWizard = els.loginPveumMount
  ? createPveumWizard({
      mountId: "login",
      collapsed: true,
      toggleLabelKey: "pveum.loginToggleLabel",
      autoSubscribeLocale: false,
    })
  : null;
if (els.loginPveumMount && loginPveumWizard) {
  els.loginPveumMount.appendChild(loginPveumWizard.element);
}
const loginUi = createLoginUiController({
  usernameEl: els.loginUsername,
  realmEl: els.loginRealm,
  hintEl: els.loginRealmHint,
  submitBtnEl: els.loginSubmitBtn,
  tfaSubmitBtnEl: els.tfaSubmitBtn,
  bannerEl: els.authBanner,
  setBanner: setAuthBanner,
});

registerAdvisorActionHandlers({
  onBackupGuest: ({ node, vmid }) => {
    openBackupNowModal({ defaultNode: node, defaultVmid: vmid });
  },
});

registerClusterSwitchHandler((cid, opts) => switchActiveCluster(cid, opts));

let lastAdvisorPillSig = "";
function renderAdvisorPill(advState) {
  if (!els.advisorPill) return;
  const pres = formatAdvisorPillPresentation(advState?.summary);
  const sig = `${pres.className}|${pres.displayText}|${pres.title}|${pres.count}|${pres.severity}`;
  if (sig === lastAdvisorPillSig) return;
  lastAdvisorPillSig = sig;
  els.advisorPill.className = pres.className;
  els.advisorPill.title = pres.title;
  els.advisorPill.setAttribute("aria-label", pres.title);
  els.advisorPill.dataset.advisorCount = String(pres.count);
  els.advisorPill.dataset.advisorSeverity = pres.severity;
  clear(els.advisorPill);
  if (pres.count > 0) {
    els.advisorPill.append(
      el("span", { className: "advisor-pill-icon", "aria-hidden": "true", text: pres.icon }),
      document.createTextNode(" "),
      el("span", { className: "advisor-pill-count", text: pres.countText })
    );
  } else {
    els.advisorPill.append(
      el("span", { className: "advisor-pill-icon", "aria-hidden": "true", text: pres.icon }),
      document.createTextNode(" "),
      el("span", { className: "advisor-pill-label", text: pres.labelText })
    );
  }
}
subscribeAdvisor(renderAdvisorPill);

function setAuthBanner(text, isError = false, opts = {}) {
  const rateLimited = Boolean(opts.rateLimited);
  const retryAfterSecs = Number.isFinite(Number(opts.retryAfterSecs))
    ? Math.ceil(Number(opts.retryAfterSecs))
    : null;
  els.authBanner.textContent = text;
  els.authBanner.className = isError
    ? rateLimited
      ? "notice error auth-rate-limited"
      : "notice error"
    : "notice";
  els.authBanner.dataset.rateLimited = rateLimited ? "1" : "0";
  if (retryAfterSecs !== null && retryAfterSecs > 0) {
    els.authBanner.dataset.retryAfterSecs = String(retryAfterSecs);
  } else {
    delete els.authBanner.dataset.retryAfterSecs;
  }
}

function syncLoginRememberFromMeta(meta, { forceDefault = false } = {}) {
  const cfg = resolveLoginRememberDefaults(meta);
  if (els.loginRememberText) {
    els.loginRememberText.textContent = cfg.labelText;
  }
  if (els.loginRemember) {
    els.loginRemember.dataset.rememberDays = String(cfg.rememberMeDays);
    if (forceDefault || !rememberTouchedByUser) {
      els.loginRemember.checked = cfg.defaultChecked;
    }
  }
}

function renderAuthMetaStrip(meta) {
  clear(els.authMetaStrip);
  if (!meta) return;
  const profileLabel =
    meta.profile_label ||
    (meta.public_mode ? "Public / Internet Fortress" : "Local / LAN Comfort");
  const selfTel = formatSelfTelemetrySummary(meta);
  els.authMetaStrip.append(
    badge(`v${meta.panel?.version || "0.2.1"}`),
    badge(profileLabel, meta.public_mode ? "warn" : "ok"),
    badge(selfTel.runtimeMode, selfTel.runtimeVariant),
    meta.tls_enabled
      ? badge(`TLS 1.3 (${meta.tls_mode || "auto-generated"})`, "ok")
      : badge("HTTP", "info"),
    meta.require_tfa ? badge("2FA required", "warn") : null,
    badge(meta.mock_pve ? `${meta.mode} (mock)` : meta.mode),
    badge(`nodes: ${meta.failover?.total_nodes || 1}`),
    meta.capabilities?.version?.raw_version
      ? badge(`PVE ${meta.capabilities.version.raw_version}`, "ok")
      : null
  );
}

const prevTopbar = {
  brand: "",
  version: "",
  clusterText: "",
  clusterCls: "",
  failoverText: "",
  failoverTitle: "",
  failoverCls: "",
  sseText: "",
  sseCls: "",
  connDotSig: "",
  theme: "",
  density: "",
  userBadge: "",
  userInfoSig: "",
  elevateHidden: null,
  mcActive: null,
  updateSig: "",
};

function applyBrandFromMeta(meta) {
  const brand = resolveBrandTitle(meta);
  if (prevTopbar.brand === brand) return;
  prevTopbar.brand = brand;
  if (typeof document !== "undefined") {
    document.title = `${brand} — Proxmox VE Control Panel`;
  }
  if (els.authTitle) {
    els.authTitle.textContent = brand;
  }
  if (els.topbarBrandTitle) {
    els.topbarBrandTitle.textContent = brand;
    els.topbarBrandTitle.title = brand;
  }
}

function renderTopbar(state) {
  const meta = state.meta;
  applyBrandFromMeta(meta);
  const summary = getClusterSummary();
  const failover = state.snapshot.failover || meta?.failover;

  const verText = `v${meta?.panel?.version || "0.2.1"}`;
  if (els.panelVersion && prevTopbar.version !== verText) {
    els.panelVersion.textContent = verText;
    prevTopbar.version = verText;
  }

  const clusterQuorumLabel = summary.standalone
    ? summary.quorate
      ? "1/1 Quorate (Standalone)"
      : "0/1 Offline (Standalone)"
    : `${summary.onlineNodes}/${summary.totalNodes} ${summary.quorate ? "Quorate" : "Degraded"}`;

  if (els.clusterStatusBadge) {
    const clusterText = `${summary.name} · ${clusterQuorumLabel}`;
    const clusterCls = summary.quorate ? "badge badge-ok" : "badge badge-err";
    if (prevTopbar.clusterText !== clusterText) {
      els.clusterStatusBadge.textContent = clusterText;
      prevTopbar.clusterText = clusterText;
    }
    if (prevTopbar.clusterCls !== clusterCls) {
      els.clusterStatusBadge.className = clusterCls;
      prevTopbar.clusterCls = clusterCls;
    }
  }

  if (els.failoverBadge && failover) {
    const fText = `node ${failover.active_index + 1}/${failover.total_nodes}${failover.failover_count > 0 ? ` (↻${failover.failover_count})` : ""}`;
    const fTitle = `Active upstream: ${failover.active_url} (failovers: ${failover.failover_count})`;
    const fCls = failover.failover_count > 0 ? "badge badge-warn" : "badge";
    if (prevTopbar.failoverText !== fText) {
      els.failoverBadge.textContent = fText;
      prevTopbar.failoverText = fText;
    }
    if (prevTopbar.failoverTitle !== fTitle) {
      els.failoverBadge.title = fTitle;
      prevTopbar.failoverTitle = fTitle;
    }
    if (prevTopbar.failoverCls !== fCls) {
      els.failoverBadge.className = fCls;
      prevTopbar.failoverCls = fCls;
    }
  }

  const sseLabels = {
    idle: ["SSE idle", "badge"],
    connecting: ["SSE connecting", "badge badge-info"],
    live: ["SSE live", "badge badge-ok"],
    reconnecting: ["SSE reconnecting", "badge badge-warn"],
  };
  const sseKey = state.sseState || "idle";
  const [sseText, sseClass] = sseLabels[sseKey] || sseLabels.idle;
  if (els.sseBadge) {
    if (prevTopbar.sseText !== sseText) {
      els.sseBadge.textContent = sseText;
      prevTopbar.sseText = sseText;
    }
    if (prevTopbar.sseCls !== sseClass) {
      els.sseBadge.className = sseClass;
      prevTopbar.sseCls = sseClass;
    }
  }

  if (els.liveConnDot) {
    const connected = state.snapshot?.connected !== false;
    let dotVariant = "idle";
    if (sseKey === "live" && connected) {
      dotVariant = failover?.failover_count > 0 ? "warn" : "ok";
    } else if (sseKey === "connecting" || sseKey === "reconnecting") {
      dotVariant = "warn";
    } else if (state.snapshot?.last_error) {
      dotVariant = "err";
    }
    const parts = [
      `Live stream: ${sseText}`,
      summary.standalone ? clusterQuorumLabel : `${clusterQuorumLabel} nodes`,
    ];
    if (failover) {
      parts.push(
        `Upstream node ${failover.active_index + 1}/${failover.total_nodes} (${failover.active_url}, failovers: ${failover.failover_count})`
      );
    }
    const connTitle = parts.join(" · ");
    const connSig = `${dotVariant}|${sseKey}|${connTitle}`;
    if (prevTopbar.connDotSig !== connSig) {
      prevTopbar.connDotSig = connSig;
      els.liveConnDot.className = `live-conn-dot ${dotVariant}`;
      els.liveConnDot.dataset.sseState = sseKey;
      els.liveConnDot.title = connTitle;
      els.liveConnDot.setAttribute("aria-label", connTitle);
    }
  }

  if (prevTopbar.theme !== state.theme) {
    els.themeToggle.textContent = state.theme === "dark" ? "☀" : "☾";
    els.themeToggle.title =
      state.theme === "dark" ? "Switch to Light theme" : "Switch to Dark theme";
    prevTopbar.theme = state.theme;
  }

  if (prevTopbar.density !== state.density) {
    const isCompact = state.density === "compact";
    if (els.densityToggle) {
      els.densityToggle.textContent = isCompact ? "☰" : "≣";
      els.densityToggle.setAttribute("aria-pressed", String(isCompact));
      els.densityToggle.classList.toggle("active", isCompact);
      els.densityToggle.title = isCompact
        ? "Density: Compact (click for Comfortable)"
        : "Density: Comfortable (click for Compact)";
    }
    if (els.densityMenuBtn) {
      els.densityMenuBtn.textContent = isCompact
        ? "Density: Compact (Switch to Comfortable)"
        : "Density: Comfortable (Switch to Compact)";
    }
    prevTopbar.density = state.density;
  }

  const uText = state.auth.username || "signed out";
  if (prevTopbar.userBadge !== uText) {
    els.userBadge.textContent = uText;
    prevTopbar.userBadge = uText;
  }

  const selfTelMenu = formatSelfTelemetrySummary(meta);
  const uInfoSig = `${state.auth.username || "—"}|${state.auth.mode}|${state.auth.has_ticket ? 1 : 0}|${selfTelMenu.runtimeMode}|${selfTelMenu.pidText}`;
  if (prevTopbar.userInfoSig !== uInfoSig) {
    clear(els.userMenuInfo);
    els.userMenuInfo.append(
      el("div", { text: `User: ${state.auth.username || "—"}` }),
      el("div", {
        text: `Mode: ${state.auth.mode} · Ticket: ${state.auth.has_ticket ? "active" : "none"}`,
      }),
      el("div", {
        className: "muted mono",
        text: `${selfTelMenu.runtimeMode} · PID ${selfTelMenu.pidText}`,
      })
    );
    prevTopbar.userInfoSig = uInfoSig;
  }

  const elevateHidden = state.auth.mode !== "appliance" && state.auth.has_ticket;
  if (prevTopbar.elevateHidden !== elevateHidden) {
    els.elevateTicketBtn.hidden = elevateHidden;
    prevTopbar.elevateHidden = elevateHidden;
  }

  const mcActive = state.selectedId === "multiconsole";
  if (prevTopbar.mcActive !== mcActive && els.multiconsoleBtn) {
    els.multiconsoleBtn.className = `btn btn-sm ${mcActive ? "btn-primary" : "btn-secondary"}`;
    prevTopbar.mcActive = mcActive;
  }

  const upd = formatUpdateStatusSummary(meta);
  const hasAnyUpdate = Boolean(upd.updateAvailable || upd.securityAdvisoryRequired);
  const updSig = `${getLocale()}|${hasAnyUpdate ? 1 : 0}|${upd.securityAdvisoryRequired ? 1 : 0}|${upd.latestVersion || ""}|${upd.securityMinVersion || ""}`;
  if (prevTopbar.updateSig !== updSig) {
    prevTopbar.updateSig = updSig;
    if (els.settingsBtn) {
      els.settingsBtn.classList.toggle("has-update", hasAnyUpdate);
      els.settingsBtn.classList.toggle("has-security-update", upd.securityAdvisoryRequired);
      els.settingsBtn.dataset.updateAvailable = upd.updateAvailable ? "1" : "0";
      els.settingsBtn.dataset.securityAdvisory = upd.securityAdvisoryRequired ? "1" : "0";
      els.settingsBtn.title = upd.securityAdvisoryRequired
        ? `Settings & Preferences (Ctrl+,) — ${t("advisory.title")}`
        : hasAnyUpdate && upd.latestVersion
          ? `Settings & Preferences (Ctrl+,) — Update v${upd.latestVersion} available`
          : "Settings & Preferences (Ctrl+,)";
    }
    if (els.updateMenuBtn) {
      els.updateMenuBtn.hidden = !hasAnyUpdate;
      if (hasAnyUpdate) {
        const ver = upd.securityAdvisoryRequired
          ? upd.securityMinVersion || upd.latestVersion || ""
          : upd.latestVersion || "";
        els.updateMenuBtn.textContent = upd.securityAdvisoryRequired
          ? t("topbar.securityUpdate", { version: ver })
          : t("topbar.updateAvailable", { version: ver });
        els.updateMenuBtn.classList.toggle("dropdown-item-danger", upd.securityAdvisoryRequired);
      }
    }
  }
}

async function loadRealms() {
  const data = await apiGet("/api/auth/realms");
  clear(els.loginRealm);
  for (const r of data.realms || []) {
    const opt = el("option", {
      value: r.realm,
      text: r.comment ? `${r.realm} — ${r.comment}` : r.realm,
    });
    if (r.realm === data.default_realm) {
      opt.selected = true;
    }
    els.loginRealm.appendChild(opt);
  }
  loginUi.syncRealmHint();
}

async function refreshMeta() {
  const meta = await apiGet("/api/meta");
  setMeta(meta);
  applyBrandFromMeta(meta);
  applyConsolePrefsToDom(getEffectivePrefs(meta));
  renderAuthMetaStrip(meta);
  syncLoginRememberFromMeta(meta);
}

async function refreshAuthStatus() {
  const status = await apiGet("/api/auth/status");
  setAuth(status);

  if (status.authenticated) {
    loginUi.stopCooldown();
    loginPveumWizard?.setCollapsed(true);
    els.authOverlay.hidden = true;
    els.appShell.hidden = false;
    connectSse();
    initAdvisorController();
    bootstrapFleetOnAuth();
    refreshUpdateStatus().catch(() => {});
    applyHashRoute();
  } else {
    loginUi.stopCooldown();
    disconnectSse();
    stopAdvisorController();
    resetPwaNotifySession();
    fleetUi.close?.();
    clearSessionData();
    destroyConsoleDock();
    destroySnippetsDrawer();
    workspaceUi.destroy?.();
    tasksDrawerUi.destroy?.();
    treeUi.destroy?.();
    els.appShell.hidden = true;
    els.authOverlay.hidden = false;
    els.tfaForm.hidden = true;
    els.loginForm.hidden = false;
    loginPveumWizard?.setCollapsed(true);
    rememberTouchedByUser = false;
    syncLoginRememberFromMeta(getState().meta, { forceDefault: true });
    const isAppliance = status.mode === "appliance";
    els.usernameGroup.hidden = isAppliance;
    els.realmGroup.hidden = isAppliance;
    els.passwordLabel.textContent = isAppliance ? "Panel Password" : "Password";
    if (!isAppliance) {
      await loadRealms().catch(() => {});
      setAuthBanner(
        "Sign in with your Proxmox VE credentials (mock default: root@pam / proxmox)."
      );
    } else {
      setAuthBanner("Enter the configured panel password to unlock Appliance Mode.");
    }
  }
}

function resolveSelectedNode() {
  const st = getState();
  if (st.selectedId?.startsWith("node/")) {
    return st.selectedId.slice(5);
  }
  const res = getResources().find((r) => r.id === st.selectedId);
  return res?.node || null;
}

function applyHashRoute() {
  if (typeof window === "undefined" || !getState().auth.authenticated) return;
  const h = String(window.location.hash || "").trim().toLowerCase();
  if (h === "#/blueprints" || h === "#blueprints") {
    selectResource("datacenter", "blueprints");
  }
}

if (typeof window !== "undefined") {
  window.addEventListener("hashchange", () => applyHashRoute());
}

function triggerCommandPalette(initialQuery = undefined) {
  openCommandPalette({
    initialQuery,
    onElevateTicket: openTicketElevationModal,
  });
}

// Auth Event Wiring
els.loginRemember?.addEventListener("change", () => {
  rememberTouchedByUser = true;
});

els.loginForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    const mode = getState().auth.mode;
    const rememberMe = Boolean(els.loginRemember?.checked);
    const payload =
      mode === "appliance"
        ? { password: els.loginPassword.value, remember_me: rememberMe }
        : {
            username: els.loginUsername.value.trim(),
            realm: els.loginRealm.value,
            password: els.loginPassword.value,
            remember_me: rememberMe,
          };
    const res = await apiPost("/api/auth/login", payload);
    if (res.tfa_required) {
      pendingChallengeId = res.challenge_id;
      els.loginForm.hidden = true;
      els.tfaForm.hidden = false;
      setAuthBanner(`2FA required for ${res.username}. Enter your TOTP verification code.`);
      els.tfaCode.focus();
      return;
    }
    await refreshMeta();
    await refreshAuthStatus();
  } catch (err) {
    const banner = formatLoginErrorBanner(err);
    if (banner.isRateLimited && banner.retryAfterSecs > 0) {
      loginUi.startCooldown(banner.retryAfterSecs);
    } else {
      loginUi.stopCooldown();
      setAuthBanner(banner.text, true, {
        rateLimited: banner.isRateLimited,
        retryAfterSecs: banner.retryAfterSecs,
      });
    }
  } finally {
    els.loginPassword.value = "";
  }
});

els.tfaForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await apiPost("/api/auth/tfa", {
      challenge_id: pendingChallengeId,
      code: els.tfaCode.value.trim(),
    });
    pendingChallengeId = null;
    loginUi.stopCooldown();
    await refreshMeta();
    await refreshAuthStatus();
  } catch (err) {
    const banner = formatLoginErrorBanner(err);
    if (banner.isRateLimited && banner.retryAfterSecs > 0) {
      loginUi.startCooldown(banner.retryAfterSecs);
    } else {
      loginUi.stopCooldown();
      setAuthBanner(banner.text, true, {
        rateLimited: banner.isRateLimited,
        retryAfterSecs: banner.retryAfterSecs,
      });
    }
  } finally {
    els.tfaCode.value = "";
  }
});

els.tfaCancelBtn.addEventListener("click", () => {
  pendingChallengeId = null;
  els.tfaCode.value = "";
  els.tfaForm.hidden = true;
  els.loginForm.hidden = false;
});

// Topbar Controls Wiring
els.advisorPill?.addEventListener("click", () => {
  openAdvisorModal();
});
els.settingsBtn?.addEventListener("click", () => {
  openSettingsModal();
});
els.settingsMenuBtn?.addEventListener("click", () => {
  els.userMenuDropdown.hidden = true;
  els.userMenuBtn.setAttribute("aria-expanded", "false");
  openSettingsModal();
});
els.updateMenuBtn?.addEventListener("click", () => {
  els.userMenuDropdown.hidden = true;
  els.userMenuBtn.setAttribute("aria-expanded", "false");
  openUpdateModal();
});
els.multiconsoleBtn?.addEventListener("click", () => {
  openMultiConsoleWorkspace();
});
els.densityToggle?.addEventListener("click", () => toggleDensity());
els.densityMenuBtn?.addEventListener("click", () => {
  els.userMenuDropdown.hidden = true;
  els.userMenuBtn.setAttribute("aria-expanded", "false");
  toggleDensity();
});
els.themeToggle.addEventListener("click", () => toggleTheme());
els.ctrlkTrigger.addEventListener("click", () => triggerCommandPalette());
els.sidebarToggleBtn.addEventListener("click", () => {
  setMobileSidebarOpen(!getState().mobileSidebarOpen);
});
els.mobileDrawerBackdrop?.addEventListener("click", () => {
  setMobileSidebarOpen(false);
});

els.userMenuBtn.addEventListener("click", (ev) => {
  ev.stopPropagation();
  const nextOpen = els.userMenuDropdown.hidden;
  els.userMenuDropdown.hidden = !nextOpen;
  els.userMenuBtn.setAttribute("aria-expanded", String(nextOpen));
});

document.addEventListener("click", (ev) => {
  if (
    !els.userMenuDropdown.hidden &&
    (typeof ev.target?.closest !== "function" || !ev.target.closest(".user-menu-wrap"))
  ) {
    els.userMenuDropdown.hidden = true;
    els.userMenuBtn.setAttribute("aria-expanded", "false");
  }
});

els.elevateTicketBtn.addEventListener("click", () => {
  els.userMenuDropdown.hidden = true;
  openTicketElevationModal();
});

els.logoutBtn.addEventListener("click", async () => {
  els.userMenuDropdown.hidden = true;
  try {
    await apiPost("/api/auth/logout", {});
    disconnectSse();
    await refreshAuthStatus();
  } catch (err) {
    showToast(`Logout failed: ${err.message}`, "err");
  }
});

// Non-intrusive Ctrl+K / Cmd+K, ? Help, and Mobile Drawer Esc shortcuts
document.addEventListener("keydown", (ev) => {
  const st = getState();
  if (!st.auth.authenticated) {
    return;
  }
  if ((ev.ctrlKey || ev.metaKey) && ev.key === ",") {
    if (
      !isSettingsModalOpen() &&
      typeof ev.target?.closest === "function" &&
      ev.target.closest(".xterm, canvas")
    ) {
      return;
    }
    ev.preventDefault();
    openSettingsModal();
    return;
  }
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    if (
      !isPaletteOpen() &&
      typeof ev.target?.closest === "function" &&
      ev.target.closest(".xterm, canvas")
    ) {
      return;
    }
    ev.preventDefault();
    triggerCommandPalette();
    return;
  }
  if (
    ev.key === "?" &&
    !ev.ctrlKey &&
    !ev.metaKey &&
    !ev.altKey &&
    !isEditableTarget(ev.target) &&
    !document.querySelector(".modal-backdrop")
  ) {
    ev.preventDefault();
    triggerCommandPalette("?");
    return;
  }
  if (
    ev.key === "Escape" &&
    isSnippetsDrawerOpen() &&
    !document.querySelector(".modal-backdrop")
  ) {
    ev.preventDefault();
    closeSnippetsDrawer();
    return;
  }
  if (
    ev.key === "Escape" &&
    st.mobileSidebarOpen &&
    !document.querySelector(".modal-backdrop")
  ) {
    setMobileSidebarOpen(false);
  }
});

setApiErrorHooks({
  onUnauthorized: () => {
    refreshAuthStatus().catch(() => {});
  },
  onTicketRequired: () => {
    openTicketElevationModal();
  },
});

let lastMobileBackdropOpen = null;
subscribe((state, reason) => {
  renderTopbar(state);
  const mobileOpen = Boolean(state.mobileSidebarOpen);
  if (lastMobileBackdropOpen !== mobileOpen) {
    lastMobileBackdropOpen = mobileOpen;
    if (els.mobileDrawerBackdrop) {
      els.mobileDrawerBackdrop.hidden = !mobileOpen;
    }
    els.sidebarToggleBtn.setAttribute("aria-expanded", String(mobileOpen));
  }
  if (state.auth.authenticated) {
    fleetUi.render(state);
    treeUi.render(state);
    workspaceUi.render(state, reason);
    tasksDrawerUi.render(state);
  }
});

function populateLoginLocaleSelect() {
  if (!els.loginLocale) return;
  clear(els.loginLocale);
  const current = getLocale();
  for (const loc of listAvailableLocales()) {
    const opt = el("option", { value: loc.code, text: loc.nativeLabel });
    if (loc.code === current) opt.selected = true;
    els.loginLocale.appendChild(opt);
  }
}

function applyLocaleChrome() {
  const cur = getLocale();
  if (els.loginLocale && els.loginLocale.value !== cur) {
    els.loginLocale.value = cur;
  }
  if (els.loginLocaleLabel) els.loginLocaleLabel.textContent = t("auth.language");
  if (els.authSubtitle) els.authSubtitle.textContent = t("auth.subtitle");
  if (els.loginUsernameLabel) els.loginUsernameLabel.textContent = t("auth.username");
  if (els.loginRealmLabel) els.loginRealmLabel.textContent = t("auth.realm");
  if (els.passwordLabel && getState().auth.mode !== "appliance") {
    els.passwordLabel.textContent = t("auth.password");
  }
  if (els.loginSubmitBtn) els.loginSubmitBtn.textContent = t("auth.signIn");
  if (els.tfaCodeLabel) els.tfaCodeLabel.textContent = t("auth.tfaCode");
  if (els.tfaSubmitBtn) els.tfaSubmitBtn.textContent = t("auth.verify2fa");
  if (els.tfaCancelBtn) els.tfaCancelBtn.textContent = t("auth.back");
  loginPveumWizard?.refreshLocale();
  loginUi.refreshLocale();
  syncLoginRememberFromMeta(getState().meta);

  const cmdLbl = els.ctrlkTrigger?.querySelector(".cmd-trigger-label");
  if (cmdLbl) cmdLbl.textContent = t("topbar.searchPrompt");
  if (els.multiconsoleBtn) els.multiconsoleBtn.textContent = t("topbar.multiConsole");
  if (els.settingsMenuBtn) els.settingsMenuBtn.textContent = t("topbar.settings");
  if (els.elevateTicketBtn) els.elevateTicketBtn.textContent = t("topbar.elevateTicket");
  if (els.logoutBtn) els.logoutBtn.textContent = t("topbar.signOut");
  if (els.densityMenuBtn) {
    els.densityMenuBtn.textContent =
      getState().density === "compact"
        ? t("topbar.densityCompact")
        : t("topbar.densityComfortable");
  }
}

if (els.loginLocale) {
  populateLoginLocaleSelect();
  els.loginLocale.addEventListener("change", (ev) => {
    setLocale(ev.target.value);
  });
}

subscribeLocale(() => {
  applyLocaleChrome();
  const st = getState();
  if (st.auth.authenticated) {
    treeUi.render(st);
    workspaceUi.render(st, "locale");
  }
});

async function boot() {
  applyLocaleChrome();
  applyTheme(getState().theme);
  applyDensity(getState().density);
  applyConsolePrefsToDom(getEffectivePrefs(getState().meta));
  initPwaNotify({
    bellBtn: els.notifyBellBtn,
    menuBtn: els.notifyMenuBtn,
  });
  registerPanelServiceWorker().catch(() => {});
  try {
    await refreshMeta();
    await refreshAuthStatus();
  } catch (err) {
    els.authOverlay.hidden = false;
    setAuthBanner(`Failed to initialize panel: ${err.message}`, true);
  }
}

if (typeof window !== "undefined") {
  window.__prism3dDiagnostics = getPrism3dDiagnostics;
  window.__pvePanelDiagnostics = () => ({
    store: getStoreDiagnostics(),
    charts: getChartDiagnostics(),
    advisor: getAdvisorDiagnostics(),
    consoleDock: getConsoleDockDiagnostics(),
    prism3d: getPrism3dDiagnostics(),
    fleet: getFleetUiDiagnostics(),
    updateCenter: updateCenterUi.getDiagnostics(),
    login: loginUi.getDiagnostics(),
    prefs: getPrefsDiagnostics(),
    pwa: window.__pwaNotifyState || null,
  });
}

boot();

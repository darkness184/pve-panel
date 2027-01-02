import { apiGet, apiPost } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import {
  clearUpdateSnooze,
  formatUpdateStatusSummary,
  isUpdateVersionSnoozed,
  snoozeUpdateVersion,
} from "../lib/prefs.js";
import { getState, setMeta, subscribe } from "../lib/store.js";
import { openModal, showToast } from "./modal.js";

let pillBtn = null;
let lastStatus = null;
let toastShownFor = null;
let activeModal = null;
let subscribed = false;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function copyText(text) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through
    }
  }
  if (typeof document === "undefined" || !document.body) return false;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.top = "-9999px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    const ok = document.execCommand("copy");
    return ok;
  } catch {
    return false;
  } finally {
    ta.value = "";
    ta.remove();
  }
}

function updateVersion(upd) {
  return upd?.latestVersion || upd?.securityMinVersion || "";
}

function renderPill() {
  if (!pillBtn) return;
  const upd = lastStatus;
  const hasUpdate = Boolean(upd?.updateAvailable || upd?.securityAdvisoryRequired);
  const version = updateVersion(upd);
  if (!hasUpdate || !version) {
    pillBtn.hidden = true;
    pillBtn.textContent = "";
    pillBtn.dataset.updateAvailable = "0";
    delete pillBtn.dataset.updateVersion;
    return;
  }
  const security = Boolean(upd.securityAdvisoryRequired);
  pillBtn.hidden = false;
  pillBtn.className = `update-pill badge ${security ? "update-pill-security badge-err" : "update-pill-normal badge-info"}`;
  pillBtn.dataset.updateAvailable = "1";
  pillBtn.dataset.updateVersion = version;
  pillBtn.dataset.updateSecurity = security ? "1" : "0";
  pillBtn.textContent = t("update.pill", { version });
  const title = security
    ? t("update.pillSecurityTitle", { version })
    : t("update.pillTitle", { version });
  pillBtn.title = title;
  pillBtn.setAttribute("aria-label", title);
}

function removeToast() {
  const existing = document.querySelector("[data-update-toast]");
  if (existing?.parentNode) existing.parentNode.removeChild(existing);
}

function maybeShowToast() {
  const upd = lastStatus;
  const hasUpdate = Boolean(upd?.updateAvailable || upd?.securityAdvisoryRequired);
  const version = updateVersion(upd);
  if (!hasUpdate || !version) return;
  if (isUpdateVersionSnoozed(version)) return;
  if (toastShownFor === version) return;
  const root = document.getElementById("toast-root");
  if (!root || document.querySelector("[data-update-toast]")) return;
  toastShownFor = version;
  const security = Boolean(upd.securityAdvisoryRequired);
  const toast = el("div", {
    className: `toast update-toast ${security ? "err" : "info"}`,
    role: security ? "alert" : "status",
    dataset: {
      updateToast: version,
      updateSecurity: security ? "1" : "0",
    },
  });
  const openBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { updateToastOpen: "1" },
    text: t("update.toastView"),
    onClick: () => {
      removeToast();
      openUpdateModal();
    },
  });
  const dismissBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { updateToastDismiss: "1" },
    text: t("update.toastDismiss"),
    onClick: () => removeToast(),
  });
  const skipBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    dataset: { updateToastSkip: "1" },
    text: t("update.toastSkip", { version }),
    onClick: () => {
      snoozeUpdateVersion(version);
      removeToast();
      showToast(t("update.snoozedToast", { version }), "info");
    },
  });
  toast.append(
    el("div", {
      className: "update-toast-message",
      text: security
        ? t("update.toastSecurityTitle", { version })
        : t("update.toastTitle", { version }),
    }),
    el("div", { className: "update-toast-actions" }, openBtn, dismissBtn, skipBtn)
  );
  root.appendChild(toast);
}

function applyMeta(meta) {
  lastStatus = formatUpdateStatusSummary(meta);
  renderPill();
  maybeShowToast();
}

function renderModalBody(bodyEl, modalRef) {
  const upd = lastStatus || formatUpdateStatusSummary(getState().meta);
  bodyEl.dataset.updateModal = "1";
  bodyEl.dataset.updateCurrentVersion = upd?.currentVersion || "";
  bodyEl.dataset.updateLatestVersion = upd?.latestVersion || "";
  bodyEl.dataset.updateUpdateAvailable = upd?.updateAvailable ? "1" : "0";
  bodyEl.dataset.updateSecurityRequired = upd?.securityAdvisoryRequired ? "1" : "0";
  bodyEl.dataset.updateWritable = upd?.selfUpdateSupported ? "1" : "0";

  const latest = upd?.latestVersion || upd?.securityMinVersion || "—";
  const current = upd?.currentVersion || "—";

  const statusLine = el(
    "div",
    { className: "update-version-transition", dataset: { updateVersions: "1" } },
    el("span", { className: "badge mono", dataset: { updateCurrent: "1" }, text: `v${current}` }),
    el("span", { className: "update-version-arrow", "aria-hidden": "true", text: "→" }),
    el("span", {
      className: `badge mono ${upd?.securityAdvisoryRequired ? "badge-err" : upd?.updateAvailable ? "badge-info" : "badge-ok"}`,
      dataset: { updateLatest: "1" },
      text: `v${latest}`,
    })
  );

  const children = [statusLine];

  if (upd?.securityAdvisoryRequired) {
    const advisory = el(
      "div",
      { className: "notice error update-security-notice", role: "alert" },
      el(
        "div",
        { className: "actions-row" },
        el("strong", { text: t("update.securityHeading") }),
        upd.securityMinVersion
          ? badge(t("advisory.minVersion", { version: upd.securityMinVersion }), "err")
          : null,
        ...upd.cveIds.map((cve) => badge(cve, "err"))
      ),
      upd.advisoryNotesSummary
        ? el("div", { className: "security-advisory-notes", text: upd.advisoryNotesSummary })
        : null,
      upd.advisoryUrl
        ? el("a", {
            className: "btn btn-sm btn-secondary",
            href: upd.advisoryUrl,
            target: "_blank",
            rel: "noopener noreferrer",
            text: t("advisory.openDetails"),
          })
        : null
    );
    children.push(advisory);
  }

  const metaGrid = el("div", { className: "update-meta-grid" });
  const metaRows = [
    [t("update.currentVersion"), `Version v${current}`],
    [t("update.latestVersion"), upd?.latestVersion ? `v${upd.latestVersion}` : "—"],
    [t("update.lastChecked"), upd?.lastCheckedAt || t("update.neverChecked")],
    [t("update.runtimeMode"), upd?.runtimeMode || "Host Service"],
  ];
  for (const [label, value] of metaRows) {
    metaGrid.append(
      el(
        "div",
        { className: "update-meta-item" },
        el("span", { className: "muted", text: label }),
        el("span", { className: "mono", text: String(value) })
      )
    );
  }
  children.push(metaGrid);

  if (upd?.releaseUrl) {
    children.push(
      el("div", { className: "actions-row update-links" }, [
        el("a", {
          className: "btn btn-sm btn-secondary",
          href: upd.releaseUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          dataset: { updateReleaseLink: "1" },
          text: t("update.releaseNotes"),
        }),
      ])
    );
  }

  const operationStatus = el("div", {
    className: "notice update-operation-status",
    dataset: { updateStatus: "1" },
    hidden: true,
  });
  children.push(operationStatus);

  if (upd?.updateAvailable) {
    if (upd.selfUpdateSupported) {
      const applyBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        dataset: { updateApplyBtn: "1" },
        text: t("update.applyNow"),
        onClick: async () => {
          if (applyBtn.disabled) return;
          applyBtn.disabled = true;
          applyBtn.textContent = t("update.applying");
          operationStatus.hidden = false;
          operationStatus.className = "notice info update-operation-status";
          operationStatus.textContent = t("update.applying");
          try {
            const res = await apiPost("/api/system/update/apply", {});
            const applied = Boolean(res?.applied ?? res?.data?.applied);
            if (!applied) {
              applyBtn.disabled = false;
              applyBtn.textContent = t("update.applyNow");
              operationStatus.className = "notice warn update-operation-status";
              operationStatus.textContent = t("update.alreadyUpToDate");
              return;
            }
            operationStatus.className = "notice info update-operation-status";
            operationStatus.textContent = t("update.restarting");
            await waitForPanelReconnect(operationStatus, latest);
          } catch (err) {
            applyBtn.disabled = false;
            applyBtn.textContent = t("update.applyNow");
            operationStatus.hidden = false;
            operationStatus.className = "notice error update-operation-status";
            operationStatus.textContent = `${t("update.applyFailed")}: ${err?.message || err}`;
          }
        },
      });
      children.push(el("div", { className: "actions-row" }, applyBtn));
    }

    const commandValue = upd.upgradeCommand;
    const commandEl = el("code", {
      className: "update-command-value",
      dataset: { updateCommandValue: "1" },
      text: commandValue,
    });
    const copyBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { updateCopyCommand: "1" },
      text: t("update.copyCommand"),
      onClick: async () => {
        const ok = await copyText(commandValue);
        copyBtn.textContent = ok ? t("update.copied") : t("update.copyFailed");
        setTimeout(() => {
          copyBtn.textContent = t("update.copyCommand");
        }, 1800);
      },
    });
    children.push(
      el(
        "div",
        { className: "update-command-block" },
        upd.selfUpdateSupported
          ? el("div", { className: "muted update-command-hint", text: t("update.commandHint") })
          : el("div", { className: "muted update-command-hint", text: t("update.readOnlyHint") }),
        el("pre", { className: "update-command-pre" }, commandEl),
        el("div", { className: "actions-row" }, copyBtn)
      )
    );
  } else {
    children.push(
      el("div", {
        className: "notice ok update-up-to-date",
        dataset: { updateUpToDate: "1" },
        text: t("update.upToDateModal", { version: current }),
      })
    );
    const refreshBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { updateModalCheck: "1" },
      text: t("settings.checkUpdates"),
      onClick: async () => {
        refreshBtn.disabled = true;
        refreshBtn.textContent = t("settings.checkingUpdates");
        operationStatus.hidden = false;
        operationStatus.className = "notice info update-operation-status";
        operationStatus.textContent = t("settings.checkingUpdates");
        try {
          await forceCheckUpdateStatus();
          modalRef.close();
          openUpdateModal();
        } catch (err) {
          operationStatus.className = "notice error update-operation-status";
          operationStatus.textContent =
            err?.status === 429
              ? t("update.rateLimited")
              : `${t("update.checkFailed")}: ${err?.message || err}`;
          refreshBtn.disabled = false;
          refreshBtn.textContent = t("settings.checkUpdates");
        }
      },
    });
    children.push(el("div", { className: "actions-row" }, refreshBtn));
  }
  return el("div", { className: "update-modal-content" }, ...children);
}

async function waitForPanelReconnect(statusEl, targetVersion) {
  const start = Date.now();
  let observedDown = false;
  while (Date.now() - start < 45_000) {
    await sleep(1000);
    try {
      const res = await fetch(`/api/meta?t=${Date.now()}`, {
        cache: "no-store",
        credentials: "same-origin",
      });
      if (res.ok) {
        if (observedDown) {
          if (statusEl) statusEl.textContent = t("update.reconnected");
          await sleep(450);
          if (typeof window !== "undefined") window.location.reload();
          return;
        }
        const body = await res.json().catch(() => null);
        if (body?.panel?.version && String(body.panel.version) === String(targetVersion)) {
          if (statusEl) statusEl.textContent = t("update.reconnected");
          await sleep(450);
          if (typeof window !== "undefined") window.location.reload();
          return;
        }
      } else {
        observedDown = true;
      }
    } catch {
      observedDown = true;
    }
  }
  if (statusEl) statusEl.textContent = t("update.restartTimeout");
}

export function openUpdateModal() {
  if (activeModal) {
    const firstInput = activeModal.dialog?.querySelector("button");
    if (firstInput && typeof firstInput.focus === "function") firstInput.focus();
    return activeModal;
  }
  const modal = openModal({
    title: t("update.modalTitle"),
    subtitle: t("update.modalSubtitle"),
    width: 640,
    className: "update-modal",
    renderBody: renderModalBody,
    actions: [{ label: t("update.close"), variant: "secondary" }],
    onClose: () => {
      activeModal = null;
    },
  });
  activeModal = modal;
  return modal;
}

function mergeUpdatePayload(raw) {
  const data = raw?.data && typeof raw.data === "object" ? raw.data : raw;
  if (!data || typeof data !== "object") return null;
  const cur = getState().meta && typeof getState().meta === "object" ? getState().meta : {};
  setMeta({
    ...cur,
    security_advisory_required: Boolean(data.security_required ?? data.security_advisory_required),
    security_min_version: data.security_min_version ?? cur.security_min_version ?? null,
    cve_ids: Array.isArray(data.cve_ids) ? data.cve_ids : cur.cve_ids || [],
    advisory_url: data.advisory_url ?? cur.advisory_url ?? null,
    advisory_notes_summary:
      data.notes_summary ?? data.advisory_notes_summary ?? cur.advisory_notes_summary ?? null,
    in_container: data.in_container ?? cur.in_container,
    self_update_supported:
      typeof data.self_update_writable === "boolean"
        ? data.self_update_writable
        : (data.self_update_supported ?? cur.self_update_supported),
    runtime_mode: data.runtime_mode ?? cur.runtime_mode,
    update_status: data,
  });
  return data;
}

export async function refreshUpdateStatus() {
  return mergeUpdatePayload(await apiGet("/api/system/update"));
}

export async function forceCheckUpdateStatus() {
  return mergeUpdatePayload(await apiPost("/api/system/update/check", {}));
}

export function initUpdateCenter({ pillBtn: pillEl = null } = {}) {
  pillBtn = pillEl;
  if (pillBtn && !pillBtn.dataset.updateBound) {
    pillBtn.dataset.updateBound = "1";
    pillBtn.addEventListener("click", () => openUpdateModal());
  }
  if (!subscribed) {
    subscribed = true;
    subscribe((state) => {
      if (state.meta) {
        applyMeta(state.meta);
      } else if (!state.auth.authenticated) {
        lastStatus = null;
        renderPill();
        removeToast();
        if (activeModal) {
          activeModal.close();
          activeModal = null;
        }
      }
    });
  }
  if (getState().meta) applyMeta(getState().meta);
  return {
    refresh: refreshUpdateStatus,
    forceCheck: forceCheckUpdateStatus,
    openModal: openUpdateModal,
    clearSnooze: clearUpdateSnooze,
    getStatus: () => lastStatus,
    getDiagnostics: () => ({
      shownVersion: lastStatus?.latestVersion || null,
      updateAvailable: Boolean(lastStatus?.updateAvailable),
      securityRequired: Boolean(lastStatus?.securityAdvisoryRequired),
      selfUpdateWritable: Boolean(lastStatus?.selfUpdateSupported),
      toastShownFor,
      snoozedVersion: (() => {
        try {
          return localStorage.getItem("pve_panel_snoozed_update_version");
        } catch {
          return null;
        }
      })(),
    }),
  };
}

export function syncUpdateCenterFromMeta(meta) {
  if (meta) applyMeta(meta);
}

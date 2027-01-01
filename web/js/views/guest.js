/**
 * Phase 4: Full QEMU VM & LXC Container Workspace Views
 * (Summary + Guest Agent IPs + Safe Markdown Notes, Hardware/Resources + PCI IOMMU + Pending Diffs,
 * Cloud-Init, Options + Boot Order + Protection, Snapshot Tree + Rollback, Raw key: value Editor).
 *
 * 100% XSS-safe DOM builders — ZERO innerHTML usage.
 */

import {
  apiDelete,
  apiGet,
  apiGetSwr,
  apiPost,
  apiPut,
  fetchGuestRrd,
  isAbortError,
  peekApiCache,
} from "../lib/api.js";
import {
  badge,
  clear,
  el,
  errorBanner as makeErrorBanner,
  formatBytes,
  formatPct,
  formatTimestamp,
  formatUptime,
  skeletonBlock,
  skeletonTable,
} from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import { PropString } from "../lib/pve-propstring.js";
import { getNodes, openTaskInDrawer } from "../lib/store.js";
import { destroyRrdChart, renderRrdChart } from "../ui/charts.js";
import { createDataTable } from "../ui/data-table.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { openSchemaModal } from "../ui/schema-form.js";
import { createSnapshotDagView } from "../ui/snapshot-graph.js";
import { createTimeMachinePanel, openTimeMachineModal } from "../ui/time-machine.js";
import {
  openIacExporterModal,
  openSaveAsBlueprintModal,
} from "./blueprints.js";
import {
  mountGuestBackupsTab,
  openBackupNowModal,
} from "./storage.js";
import {
  openCloneGuestModal,
  openConvertToTemplateModal,
  openDestroyGuestModal,
  openMassCloneModal,
  openMigrateGuestModal,
} from "./wizards.js";

let activeTimeframe = "1H";

function guestBase(guest) {
  return `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}`;
}

function isTruthy(v) {
  return v === 1 || v === "1" || v === true || v === "true" || v === "on";
}

function progressVariant(ratio) {
  if (ratio >= 0.85) return "err";
  if (ratio >= 0.7) return "warn";
  return "ok";
}

/**
 * Pure DOM-builder Markdown renderer (XSS-safe: zero innerHTML).
 * Supports headings (#/##/###), bullet lists (- / *), fenced code blocks (```),
 * inline `code`, and **bold** spans.
 */
export function renderSafeMarkdown(container, rawText) {
  clear(container);
  const text = String(rawText || "").trim();
  if (!text) {
    container.appendChild(
      el("div", { className: "muted", text: "No notes set. Click 'Edit Notes' to add Markdown documentation." })
    );
    return;
  }

  function appendInline(parent, line) {
    const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*)/g;
    let last = 0;
    let match;
    while ((match = tokenRe.exec(line)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(line.slice(last, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("`") && tok.endsWith("`")) {
        parent.appendChild(el("code", { className: "md-inline-code", text: tok.slice(1, -1) }));
      } else if (tok.startsWith("**") && tok.endsWith("**")) {
        parent.appendChild(el("strong", { text: tok.slice(2, -2) }));
      }
      last = match.index + tok.length;
    }
    if (last < line.length) {
      parent.appendChild(document.createTextNode(line.slice(last)));
    }
  }

  const lines = text.replace(/\r\n/g, "\n").split("\n");
  let inCode = false;
  let codeLines = [];
  let activeList = null;

  const flushList = () => {
    if (activeList) {
      container.appendChild(activeList);
      activeList = null;
    }
  };

  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      flushList();
      if (inCode) {
        container.appendChild(el("pre", { className: "md-code-block", text: codeLines.join("\n") }));
        codeLines = [];
        inCode = false;
      } else {
        inCode = true;
      }
      continue;
    }
    if (inCode) {
      codeLines.push(line);
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed) {
      flushList();
      continue;
    }
    const headingMatch = trimmed.match(/^(#{1,3})\s+(.*)$/);
    if (headingMatch) {
      flushList();
      const level = headingMatch[1].length;
      const h = el(level === 1 ? "h4" : level === 2 ? "h5" : "h6", { className: "md-heading" });
      appendInline(h, headingMatch[2]);
      container.appendChild(h);
      continue;
    }
    const listMatch = trimmed.match(/^[-*]\s+(.*)$/);
    if (listMatch) {
      if (!activeList) {
        activeList = el("ul", { className: "md-list" });
      }
      const li = el("li");
      appendInline(li, listMatch[1]);
      activeList.appendChild(li);
      continue;
    }
    flushList();
    const p = el("p", { className: "md-para" });
    appendInline(p, trimmed);
    container.appendChild(p);
  }
  if (inCode && codeLines.length > 0) {
    container.appendChild(el("pre", { className: "md-code-block", text: codeLines.join("\n") }));
  }
  flushList();
}

export async function runGuestPower(guest, action, body = {}, { skipConfirm = false } = {}) {
  if (
    !skipConfirm &&
    (action === "stop" ||
      action === "reset" ||
      action === "shutdown" ||
      action === "reboot" ||
      action === "suspend")
  ) {
    const isDanger = action === "stop" || action === "reset";
    const label =
      action === "stop"
        ? "Force Stop"
        : action === "reset"
          ? "Hard Reset"
          : action === "shutdown"
            ? "Shutdown"
            : action === "reboot"
              ? "Reboot"
              : body?.todisk
                ? "Hibernate"
                : "Pause / Suspend";
    const message = isDanger
      ? `${label} ${guest.name || guest.vmid} on ${guest.node}? Unsaved in-memory data may be lost.`
      : `${label} ${guest.name || guest.vmid} on ${guest.node}?`;
    const ok = await confirmModal({
      title: `${label} ${guest.type.toUpperCase()} ${guest.vmid}`,
      message,
      confirmLabel: label,
      danger: isDanger,
    });
    if (!ok) return;
  }
  try {
    const res = await apiPost(`${guestBase(guest)}/status/${action}`, body);
    const label = body?.todisk ? "HIBERNATE" : action.toUpperCase();
    showToast(`${label} queued for ${guest.type}/${guest.vmid}`, "ok");
    const upid = res?.data;
    if (typeof upid === "string" && upid.startsWith("UPID:")) {
      openTaskInDrawer(upid);
    }
  } catch (err) {
    showToast(`Failed to ${action} ${guest.vmid}: ${err.message}`, "err");
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("click", (ev) => {
    for (const m of document.querySelectorAll(".ws-header .console-menu-wrap .dropdown-menu")) {
      if (
        !m.hidden &&
        (typeof ev.target?.closest !== "function" || !m.parentElement?.contains(ev.target))
      ) {
        m.hidden = true;
      }
    }
  });
}

function makeDropdownButton(label, items, variant = "secondary") {
  const menu = el("div", { className: "dropdown-menu", role: "menu", hidden: true });
  for (const item of items) {
    if (!item) continue;
    menu.appendChild(
      el("button", {
        type: "button",
        role: "menuitem",
        className: `dropdown-item ${item.danger ? "dropdown-item-danger" : ""}`,
        disabled: Boolean(item.disabled),
        text: item.label,
        onClick: async () => {
          menu.hidden = true;
          await item.onClick();
        },
      })
    );
  }
  const btn = el("button", {
    type: "button",
    className: `btn btn-sm btn-${variant}`,
    text: `${label} ▾`,
    onClick: (ev) => {
      ev.stopPropagation();
      const next = menu.hidden;
      for (const m of document.querySelectorAll(".ws-header .dropdown-menu")) {
        m.hidden = true;
      }
      menu.hidden = !next;
    },
  });
  return el("div", { className: "console-menu-wrap" }, btn, menu);
}

export function renderGuestHeaderActions(container, guest, activeTab, { onOpenConsole }) {
  clear(container);
  const isQemu = guest.type === "qemu";
  const isTemplate = Boolean(guest.template);
  const running = guest.status === "running";
  const paused = guest.status === "paused";
  const stopped = guest.status === "stopped";

  const triggerDestroy = async () => {
    try {
      const cfgResp = await apiGet(`${guestBase(guest)}/config`);
      openDestroyGuestModal(guest, cfgResp?.data?.config || {});
    } catch {
      openDestroyGuestModal(guest, {});
    }
  };

  if (isTemplate) {
    container.append(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Clone...",
        onClick: () => openCloneGuestModal(guest),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Mass-Clone (N)...",
        onClick: () => openMassCloneModal(guest),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Migrate...",
        onClick: () => openMigrateGuestModal(guest),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { guestSaveBlueprint: "1" },
        text: "Save as Blueprint",
        onClick: () => openSaveAsBlueprintModal(guest),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { guestExportIac: "1" },
        text: "Export / IaC",
        onClick: () => openIacExporterModal({ guest }),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-danger",
        text: "Destroy",
        onClick: () => triggerDestroy(),
      })
    );
    return;
  }

  container.append(
    el("button", {
      type: "button",
      className: `btn btn-sm ${activeTab === "console" ? "btn-primary" : "btn-secondary"}`,
      text: "Console",
      onClick: () => onOpenConsole(),
    }),
    paused
      ? el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Resume",
          onClick: () => runGuestPower(guest, "resume"),
        })
      : el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Start",
          disabled: running,
          onClick: () => runGuestPower(guest, "start"),
        }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Shutdown",
      disabled: !running,
      onClick: () => runGuestPower(guest, "shutdown"),
    }),
    makeDropdownButton("Power", [
      {
        label: "Reboot",
        disabled: !running,
        onClick: () => runGuestPower(guest, "reboot"),
      },
      {
        label: "Pause / Suspend",
        disabled: !running,
        onClick: () => runGuestPower(guest, "suspend", { todisk: false }),
      },
      isQemu
        ? {
            label: "Hibernate (Suspend to Disk)",
            disabled: !running,
            onClick: () => runGuestPower(guest, "suspend", { todisk: true }),
          }
        : null,
      isQemu
        ? {
            label: "Hard Reset",
            disabled: !running,
            danger: true,
            onClick: () => runGuestPower(guest, "reset"),
          }
        : null,
      {
        label: "Force Stop",
        disabled: stopped,
        danger: true,
        onClick: () => runGuestPower(guest, "stop"),
      },
    ]),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Migrate",
      onClick: () => openMigrateGuestModal(guest),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { guestSaveBlueprint: "1" },
      text: "Save as Blueprint",
      onClick: () => openSaveAsBlueprintModal(guest),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { guestExportIac: "1" },
      text: "Export / IaC",
      onClick: () => openIacExporterModal({ guest }),
    }),
    makeDropdownButton("More", [
      {
        label: "Backup Now (vzdump)...",
        onClick: () =>
          openBackupNowModal({
            defaultNode: guest.node,
            defaultVmid: guest.vmid,
          }),
      },
      { label: "Clone...", onClick: () => openCloneGuestModal(guest) },
      { label: "Mass-Clone (N Instances)...", onClick: () => openMassCloneModal(guest) },
      {
        label: "Convert to Template",
        disabled: !stopped,
        onClick: () => openConvertToTemplateModal(guest),
      },
      {
        label: "Destroy Guest...",
        danger: true,
        onClick: () => triggerDestroy(),
      },
    ])
  );
}

function isQemuDiskKey(k) {
  return /^(scsi|virtio|sata|ide)\d+$/.test(k);
}

function isLxcVolKey(k) {
  return k === "rootfs" || /^mp\d+$/.test(k);
}

function isCdromValue(v) {
  return typeof v === "string" && (v.includes("media=cdrom") || v.includes("cloudinit"));
}

function findNextFreeKey(config, pendingMap, prefix, maxIdx = 15) {
  for (let i = 0; i <= maxIdx; i++) {
    const k = `${prefix}${i}`;
    if (config[k] === undefined && !pendingMap[k]) {
      return k;
    }
  }
  return `${prefix}${maxIdx + 1}`;
}

/**
 * Mounts any Phase 4 Guest tab (`summary`, `hardware`, `cloudinit`, `options`, `snapshots`, `raw`).
 * Returns `{ update(nextGuest), destroy() }` so SSE ticks never clobber forms or charts.
 */
export function mountGuestView(container, initialGuest, tab) {
  let guest = initialGuest;
  let destroyed = false;
  clear(container);

  if (tab === "summary") {
    return mountSummaryTab(container, guest, () => destroyed);
  }
  if (tab === "hardware") {
    return mountHardwareTab(container, guest, () => destroyed);
  }
  if (tab === "cloudinit") {
    return mountCloudInitTab(container, guest, () => destroyed);
  }
  if (tab === "options") {
    return mountOptionsTab(container, guest, () => destroyed);
  }
  if (tab === "snapshots") {
    return mountSnapshotsTab(container, guest, () => destroyed);
  }
  if (tab === "backup") {
    return mountGuestBackupsTab(container, guest);
  }
  if (tab === "replication") {
    return mountReplicationTab(container, guest);
  }
  if (tab === "timemachine") {
    const label = `${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`;
    const panel = createTimeMachinePanel({
      scope: "guest",
      resourceId: String(guest.vmid),
      resourceLabel: label,
      onRestored: async () => {
        await apiGet("/api/cluster/snapshot").catch(() => {});
      },
    });
    container.appendChild(panel.element);
    return {
      update(nextGuest) {
        guest = nextGuest;
      },
      destroy() {
        destroyed = true;
        panel.destroy();
      },
    };
  }
  if (tab === "raw") {
    return mountRawConfigTab(container, guest, () => destroyed);
  }

  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
    },
  };
}

/* ============================================================================
 * 1. SUMMARY TAB (Live KPIs + Guest Agent IPs + Safe Markdown Notes + RRD)
 * ============================================================================ */
function mountSummaryTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  let latestConfig = {};
  let latestDigest = "";
  let summaryAbort = new AbortController();
  let rrdRaf = null;

  const kpiGrid = el("div", { className: "kpi-grid" });
  const statusVal = el("div", { className: "kpi-value" });
  const statusSub = el("div", { className: "kpi-sub" });
  const cpuVal = el("div", { className: "kpi-value" });
  const cpuSub = el("div", { className: "kpi-sub" });
  const cpuFill = el("div", { className: "progress-fill" });
  const memVal = el("div", { className: "kpi-value" });
  const memSub = el("div", { className: "kpi-sub" });
  const memFill = el("div", { className: "progress-fill" });
  const diskVal = el("div", { className: "kpi-value" });
  const diskSub = el("div", { className: "kpi-sub" });
  const uptimeVal = el("div", { className: "kpi-value" });
  const uptimeSub = el("div", { className: "kpi-sub" });

  kpiGrid.append(
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Status" }), statusVal, statusSub),
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "CPU" }),
      cpuVal,
      cpuSub,
      el("div", { className: "progress-track" }, cpuFill)
    ),
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "Memory" }),
      memVal,
      memSub,
      el("div", { className: "progress-track" }, memFill)
    ),
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Disk Allocation" }), diskVal, diskSub),
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Uptime" }), uptimeVal, uptimeSub)
  );

  function syncKpis(g) {
    const running = g.status === "running";
    const cpuRatio = running ? Number(g.cpu) || 0 : 0;
    const memRatio = g.maxmem ? (Number(g.mem) || 0) / Number(g.maxmem) : 0;
    statusVal.textContent = g.template ? "Template" : g.status || "—";
    statusSub.textContent = `Node: ${g.node} · Pool: ${g.pool || "—"}`;
    cpuVal.textContent = formatPct(cpuRatio);
    cpuSub.textContent = `${g.maxcpu || 0} vCPUs`;
    cpuFill.style.width = `${Math.min(100, Math.round(cpuRatio * 100))}%`;
    cpuFill.className = `progress-fill ${progressVariant(cpuRatio)}`;
    memVal.textContent = formatPct(memRatio);
    memSub.textContent = `${formatBytes(g.mem)} / ${formatBytes(g.maxmem)}`;
    memFill.style.width = `${Math.min(100, Math.round(memRatio * 100))}%`;
    memFill.className = `progress-fill ${progressVariant(memRatio)}`;
    diskVal.textContent = formatBytes(g.maxdisk);
    diskSub.textContent = `Tags: ${g.tags || "none"}`;
    uptimeVal.textContent = formatUptime(g.uptime);
    uptimeSub.textContent = `${g.type.toUpperCase()} ID ${g.vmid}`;
  }
  syncKpis(guest);

  // Guest Agent / Container IPs Card + Markdown Notes Card side by side
  let agentAvailable = false;
  const ipsBody = el("div", { className: "muted", text: "Querying guest network interfaces..." });
  const qgaMenuHost = el("div", { className: "actions-row" });

  function parseCommandArgv(raw) {
    const tokens = [];
    let cur = "";
    let quote = null;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (quote) {
        if (ch === quote) {
          quote = null;
        } else {
          cur += ch;
        }
      } else if (ch === "'" || ch === '"') {
        quote = ch;
      } else if (/\s/.test(ch)) {
        if (cur) {
          tokens.push(cur);
          cur = "";
        }
      } else {
        cur += ch;
      }
    }
    if (cur) tokens.push(cur);
    return tokens;
  }

  function openGuestAgentExecModal() {
    let cmdVal = "uname -a";
    let stdinVal = "";
    openModal({
      title: t("qga.execTitle", { vmid: guest.vmid }),
      subtitle: t("qga.execSubtitle"),
      width: 640,
      renderBody: (bodyEl, modalRef) => {
        const errEl = el("div", { className: "notice error", hidden: true });
        const cmdInput = el("input", {
          type: "text",
          className: "mono",
          name: "qgaCommand",
          dataset: { qgaCommandInput: "1" },
          value: cmdVal,
          placeholder: "uname -a",
          onInput: (ev) => {
            cmdVal = ev.target.value;
          },
        });
        const stdinInput = el("textarea", {
          rows: 3,
          className: "mono",
          name: "qgaStdin",
          placeholder: "Optional stdin payload (<= 32 KiB)...",
          onInput: (ev) => {
            stdinVal = ev.target.value;
          },
        });
        const presetsRow = el(
          "div",
          { className: "actions-row" },
          ...["uname -a", "ip addr", "df -h", "uptime"].map((preset) =>
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary mono",
              text: preset,
              onClick: () => {
                cmdVal = preset;
                cmdInput.value = preset;
              },
            })
          )
        );
        const resultHost = el("div", { className: "form-stack", dataset: { qgaExecOutput: "1" }, hidden: true });
        const statusLine = el("div", { className: "actions-row" });
        const stdoutPre = el("pre", { className: "journal-viewer mono" });
        const stderrPre = el("pre", { className: "journal-viewer mono", hidden: true });
        resultHost.append(statusLine, stdoutPre, stderrPre);

        const runBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          dataset: { qgaExecSubmit: "1" },
          text: t("qga.runBtn"),
          onClick: async () => {
            errEl.hidden = true;
            const argv = parseCommandArgv(cmdVal.trim());
            if (argv.length === 0) {
              errEl.textContent = "Enter a command to execute.";
              errEl.hidden = false;
              return;
            }
            if (new TextEncoder().encode(stdinVal).length > 32 * 1024) {
              errEl.textContent = "Standard input exceeds maximum 32 KiB limit.";
              errEl.hidden = false;
              return;
            }
            runBtn.disabled = true;
            runBtn.textContent = "Running...";
            try {
              const execRes = await apiPost(
                `/api/nodes/${encodeURIComponent(guest.node)}/qemu/${guest.vmid}/agent/exec`,
                {
                  command: argv,
                  input_data: stdinVal || undefined,
                }
              );
              const pid = execRes?.pid ?? execRes?.data?.pid;
              if (!pid) throw new Error("Guest agent did not return a process PID");
              let st = null;
              for (let attempt = 0; attempt < 20; attempt++) {
                const stRes = await apiGet(
                  `/api/nodes/${encodeURIComponent(guest.node)}/qemu/${guest.vmid}/agent/exec-status?pid=${encodeURIComponent(pid)}`
                );
                st = stRes?.data || stRes;
                if (st && (st.exited === 1 || st.exited === true)) break;
                await new Promise((r) => setTimeout(r, 150));
              }
              const exitCode = st?.exitcode ?? 0;
              clear(statusLine);
              statusLine.append(
                badge(`PID ${pid}`, "info"),
                badge(`Exit ${exitCode}`, exitCode === 0 ? "ok" : "err")
              );
              stdoutPre.textContent = st?.["out-data"] || "(no stdout)";
              const errTxt = st?.["err-data"] || "";
              stderrPre.textContent = errTxt;
              stderrPre.hidden = !errTxt;
              resultHost.hidden = false;
            } catch (err) {
              errEl.textContent = err.message || "Guest agent exec failed";
              errEl.hidden = false;
            } finally {
              runBtn.disabled = false;
              runBtn.textContent = t("qga.runBtn");
            }
          },
        });

        bodyEl.append(
          errEl,
          el(
            "div",
            { className: "form-stack" },
            el("div", { className: "field" }, el("label", { text: "Quick Presets" }), presetsRow),
            el("div", { className: "field" }, el("label", { text: t("qga.commandLabel") }), cmdInput),
            el("div", { className: "field" }, el("label", { text: t("qga.stdinLabel") }), stdinInput),
            resultHost
          ),
          el(
            "div",
            { className: "wiz-footer" },
            el("span", { className: "muted", text: "Output is sanitized and rendered as plain text." }),
            el(
              "div",
              { className: "actions-row" },
              el("button", { type: "button", className: "btn btn-secondary", text: t("common.close"), onClick: () => modalRef.close() }),
              runBtn
            )
          )
        );
      },
    });
  }

  async function runGuestAgentFstrim() {
    const ok = await confirmModal({
      title: t("qga.fstrimConfirmTitle", { vmid: guest.vmid }),
      message: t("qga.fstrimConfirmMsg", { vmid: guest.vmid }),
      confirmLabel: "Run fstrim",
    });
    if (!ok) return;
    try {
      await apiPost(`/api/nodes/${encodeURIComponent(guest.node)}/qemu/${guest.vmid}/agent/fstrim`, {});
      showToast(t("qga.fstrimDone", { vmid: guest.vmid }), "ok");
    } catch (err) {
      showToast(`fstrim failed: ${err.message}`, "err");
    }
  }

  function openGuestAgentPasswordModal() {
    let scrubInputs = null;
    openModal({
      title: t("qga.passwdTitle", { vmid: guest.vmid }),
      subtitle: t("qga.passwdSubtitle"),
      width: 500,
      onClose: () => {
        if (scrubInputs) scrubInputs();
      },
      renderBody: (bodyEl, modalRef) => {
        const errEl = el("div", { className: "notice error", hidden: true });
        const userInput = el("input", {
          type: "text",
          name: "qgaUsername",
          value: "root",
          placeholder: "root",
        });
        const passInput = el("input", {
          type: "password",
          name: "qgaPassword",
          autocomplete: "new-password",
          placeholder: "Enter new OS password...",
        });
        const confirmInput = el("input", {
          type: "password",
          name: "qgaPasswordConfirm",
          autocomplete: "new-password",
          placeholder: "Confirm new OS password...",
        });
        const cryptedCb = el("input", { type: "checkbox", checked: false });
        const ackCb = el("input", { type: "checkbox", checked: false });

        scrubInputs = () => {
          passInput.value = "";
          confirmInput.value = "";
        };

        const submitBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          text: "Update OS Password",
          onClick: async () => {
            errEl.hidden = true;
            const username = userInput.value.trim();
            const password = passInput.value;
            const confirmPw = confirmInput.value;
            if (!username) {
              errEl.textContent = "Username is required.";
              errEl.hidden = false;
              return;
            }
            if (!password) {
              errEl.textContent = "Password is required.";
              errEl.hidden = false;
              return;
            }
            if (password !== confirmPw) {
              errEl.textContent = "Passwords do not match.";
              errEl.hidden = false;
              return;
            }
            if (!ackCb.checked) {
              errEl.textContent = "Confirm that you want to update the guest OS account password.";
              errEl.hidden = false;
              return;
            }
            submitBtn.disabled = true;
            try {
              await apiPost(
                `/api/nodes/${encodeURIComponent(guest.node)}/qemu/${guest.vmid}/agent/set-user-password`,
                {
                  username,
                  password,
                  crypted: cryptedCb.checked,
                }
              );
              scrubInputs();
              showToast(t("qga.passwdDone", { username, vmid: guest.vmid }), "ok");
              modalRef.close();
            } catch (err) {
              scrubInputs();
              errEl.textContent = err.message || "Password reset failed";
              errEl.hidden = false;
              submitBtn.disabled = false;
            }
          },
        });

        bodyEl.append(
          errEl,
          el(
            "div",
            { className: "form-stack" },
            el("div", { className: "field" }, el("label", { text: "Guest OS Username" }), userInput),
            el("div", { className: "field" }, el("label", { text: "New Password" }), passInput),
            el("div", { className: "field" }, el("label", { text: "Confirm Password" }), confirmInput),
            el(
              "label",
              { className: "sf-checkbox-row" },
              cryptedCb,
              el("span", { text: "Password is already crypt(3)-hashed (crypted=1)" })
            ),
            el(
              "label",
              { className: "sf-checkbox-row" },
              ackCb,
              el("span", { text: `Confirm changing OS password on VM ${guest.vmid}` })
            )
          ),
          el(
            "div",
            { className: "wiz-footer" },
            el("span", { className: "muted", text: "Password is scrubbed from DOM immediately and masked in Time-Machine." }),
            el(
              "div",
              { className: "actions-row" },
              el("button", {
                type: "button",
                className: "btn btn-secondary",
                text: t("common.cancel"),
                onClick: () => {
                  scrubInputs();
                  modalRef.close();
                },
              }),
              submitBtn
            )
          )
        );
      },
    });
  }

  function renderQgaActions() {
    clear(qgaMenuHost);
    if (guest.type === "qemu" && !guest.template) {
      const canUseQga = guest.status === "running" && agentAvailable;
      const menu = makeDropdownButton(
        t("qga.menuLabel"),
        [
          {
            label: t("qga.runCommand"),
            disabled: !canUseQga,
            onClick: () => openGuestAgentExecModal(),
          },
          {
            label: t("qga.trimFilesystems"),
            disabled: !canUseQga,
            onClick: () => runGuestAgentFstrim(),
          },
          {
            label: t("qga.setPassword"),
            disabled: !canUseQga,
            onClick: () => openGuestAgentPasswordModal(),
          },
        ],
        canUseQga ? "primary" : "secondary"
      );
      menu.dataset.qgaMenu = "1";
      if (!canUseQga) {
        menu.title = t("qga.unavailable");
      }
      qgaMenuHost.appendChild(menu);
    }
    qgaMenuHost.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: t("common.refresh"),
        onClick: () => loadInterfaces(true),
      })
    );
  }
  renderQgaActions();

  const ipsCard = el(
    "div",
    { className: "card" },
    el(
      "div",
      { className: "card-header" },
      el("h3", {
        className: "card-title",
        text: guest.type === "qemu" ? "Guest Agent IPs" : "Container Network Interfaces",
      }),
      qgaMenuHost
    ),
    ipsBody
  );

  const notesBody = el("div", { className: "md-notes" });
  const notesCard = el(
    "div",
    { className: "card" },
    el(
      "div",
      { className: "card-header" },
      el("h3", { className: "card-title", text: "Notes (Markdown)" }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Edit Notes",
        onClick: async () => {
          await loadNotes(true);
          if (destroyed) return;
          openSchemaModal({
            title: `Edit Notes — ${guest.type.toUpperCase()} ${guest.vmid}`,
            subtitle: "Markdown-safe rendering (headings, bullet lists, inline code, bold)",
            width: 580,
            schema: [
              {
                name: "description",
                label: "Notes (Markdown)",
                type: "textarea",
                rows: 8,
                placeholder: "# Service Role\n\n- Owner: SRE\n- Runbook: **internal**",
              },
            ],
            initialValues: { description: latestConfig.description || "" },
            submitLabel: "Save Notes",
            onSubmit: async (vals) => {
              const res = await apiPut(`${guestBase(guest)}/config`, {
                digest: latestDigest,
                description: vals.description ?? "",
              });
              latestConfig = res?.data?.config || latestConfig;
              latestDigest = res?.data?.digest || latestDigest;
              renderSafeMarkdown(notesBody, latestConfig.description || "");
              showToast("Saved guest notes", "ok");
            },
          });
        },
      })
    ),
    notesBody
  );

  const twoCol = el("div", { className: "guest-summary-grid" }, ipsCard, notesCard);

  // RRD Charts Card (U7: synced crosshair across CPU, Memory, Network I/O & Disk I/O)
  const tfGroup = el("div", { className: "actions-row" });
  const metaNote = el("span", { className: "muted mono" });
  const cpuCanvas = el("canvas");
  const memCanvas = el("canvas");
  const netCanvas = el("canvas");
  const diskCanvas = el("canvas");
  const guestSyncGroup = `guest-rrd-${guest.type}-${guest.vmid}`;
  const rrdCard = el(
    "div",
    { className: "card" },
    el(
      "div",
      { className: "card-header" },
      el(
        "div",
        { className: "actions-row" },
        el("h3", {
          className: "card-title",
          text: `${guest.type.toUpperCase()} ${guest.vmid} RRD Telemetry`,
        }),
        metaNote
      ),
      tfGroup
    ),
    el(
      "div",
      { className: "charts-grid" },
      el("div", { className: "chart-canvas-wrap" }, cpuCanvas),
      el("div", { className: "chart-canvas-wrap" }, memCanvas),
      el("div", { className: "chart-canvas-wrap" }, netCanvas),
      el("div", { className: "chart-canvas-wrap" }, diskCanvas)
    )
  );

  container.append(kpiGrid, twoCol, rrdCard);

  async function loadInterfaces(force = false) {
    try {
      const res = await apiGetSwr(`${guestBase(guest)}/interfaces`, {
        freshMs: 4000,
        force,
        signal: summaryAbort.signal,
      });
      if (destroyed) return;
      clear(ipsBody);
      const data = res?.data;
      agentAvailable = Boolean(data?.available);
      renderQgaActions();
      if (!data?.available) {
        ipsBody.appendChild(
          el("div", {
            className: "muted",
            text:
              guest.status !== "running"
                ? "Guest is not running."
                : guest.type === "qemu"
                  ? "QEMU Guest Agent unavailable (enable Agent in Options and install qemu-guest-agent)."
                  : "Container interface information unavailable.",
          })
        );
        return;
      }
      const nonLoop = (data.interfaces || []).filter((i) => !i.loopback);
      const list = nonLoop.length > 0 ? nonLoop : data.interfaces || [];
      if (list.length === 0) {
        ipsBody.appendChild(el("div", { className: "muted", text: "No active interfaces reported." }));
        return;
      }
      const tbl = el("table", { className: "kv-table" });
      for (const iface of list) {
        const ips = [...(iface.ipv4 || []), ...(iface.ipv6 || [])];
        const cell = el("td", { className: "mono" });
        for (const ip of ips) {
          cell.appendChild(el("div", { text: ip }));
        }
        if (iface.hwaddr) {
          cell.appendChild(el("div", { className: "muted", text: `MAC: ${iface.hwaddr}` }));
        }
        tbl.appendChild(el("tr", {}, el("th", { text: iface.name }), cell));
      }
      ipsBody.appendChild(tbl);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(ipsBody);
      ipsBody.appendChild(
        makeErrorBanner(`Interface query failed: ${err.message}`, () => loadInterfaces(true))
      );
    }
  }

  async function loadNotes(force = false) {
    try {
      const res = await apiGetSwr(`${guestBase(guest)}/config`, {
        freshMs: 3000,
        force,
        signal: summaryAbort.signal,
      });
      if (destroyed) return;
      latestConfig = res?.data?.config || {};
      latestDigest = res?.data?.digest || "";
      renderSafeMarkdown(notesBody, latestConfig.description || "");
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(notesBody);
      notesBody.appendChild(
        makeErrorBanner(`Failed to load notes: ${err.message}`, () => loadNotes(true))
      );
    }
  }

  async function loadRrd(tf, force = false) {
    activeTimeframe = tf;
    clear(tfGroup);
    for (const item of ["1H", "24H", "7D", "30D", "1Y"]) {
      tfGroup.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${tf === item ? "btn-primary" : "btn-secondary"}`,
          text: item,
          onClick: () => loadRrd(item, false),
        })
      );
    }
    const drawSeries = (resp) => {
      if (destroyed) return;
      const series = resp?.data || [];
      metaNote.textContent = resp?.pve_timeframe ? `(PVE tf=${resp.pve_timeframe})` : "";
      if (rrdRaf !== null) {
        cancelAnimationFrame(rrdRaf);
        rrdRaf = null;
      }
      rrdRaf = requestAnimationFrame(() => {
        rrdRaf = null;
        if (destroyed) return;
        renderRrdChart(cpuCanvas, series, [{ key: "cpu", label: "CPU" }], {
          unit: "pct",
          syncGroup: guestSyncGroup,
        });
        renderRrdChart(
          memCanvas,
          series,
          [
            {
              key: "mem",
              label: "Memory",
              transform: (pt) => Number(pt.mem ?? pt.memused ?? 0),
            },
          ],
          { unit: "bytes", syncGroup: guestSyncGroup }
        );
        renderRrdChart(
          netCanvas,
          series,
          [
            { key: "netin", label: "Net In" },
            { key: "netout", label: "Net Out" },
          ],
          { unit: "rate", syncGroup: guestSyncGroup }
        );
        renderRrdChart(
          diskCanvas,
          series,
          [
            { key: "diskread", label: "Disk Read" },
            { key: "diskwrite", label: "Disk Write" },
          ],
          { unit: "rate", syncGroup: guestSyncGroup }
        );
      });
    };
    try {
      const resp = await fetchGuestRrd(guest.type, guest.node, guest.vmid, tf, {
        force,
        signal: summaryAbort.signal,
        onRevalidate: drawSeries,
      });
      drawSeries(resp);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      metaNote.textContent = `RRD error: ${err.message}`;
    }
  }

  loadInterfaces(false);
  loadNotes(false);
  loadRrd(activeTimeframe, false);

  return {
    update(nextGuest) {
      guest = nextGuest;
      syncKpis(nextGuest);
    },
    destroy() {
      destroyed = true;
      if (rrdRaf !== null) {
        cancelAnimationFrame(rrdRaf);
        rrdRaf = null;
      }
      destroyRrdChart(cpuCanvas);
      destroyRrdChart(memCanvas);
      destroyRrdChart(netCanvas);
      destroyRrdChart(diskCanvas);
      summaryAbort.abort();
    },
  };
}

/* ============================================================================
 * 2. HARDWARE / RESOURCES TAB (with PCI IOMMU Badges, Resize, Move, /pending)
 * ============================================================================ */
function mountHardwareTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  const isQemu = guest.type === "qemu";
  let config = {};
  let digest = "";
  let pendingList = [];
  let pendingMap = {};
  let pciCatalog = [];

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const cfgUrl = `${guestBase(guest)}/config`;
    if (!digest && !peekApiCache(cfgUrl).hit) {
      clear(root);
      root.appendChild(skeletonTable({ rows: 6, cols: 4 }));
    }
    try {
      const [cfgRes, pciRes] = await Promise.all([
        apiGetSwr(cfgUrl, { freshMs: 3000, force, signal: abortCtrl.signal }),
        isQemu
          ? apiGetSwr(`/api/nodes/${encodeURIComponent(guest.node)}/hardware/pci`, {
              freshMs: 10000,
              force,
              signal: abortCtrl.signal,
            }).catch(() => ({ data: [] }))
          : Promise.resolve({ data: [] }),
      ]);
      if (destroyed) return;
      config = cfgRes?.data?.config || {};
      digest = cfgRes?.data?.digest || "";
      pendingList = cfgRes?.data?.pending || [];
      pendingMap = cfgRes?.data?.pending_map || {};
      pciCatalog = pciRes?.data || [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  async function putConfig(payload, toastMsg) {
    const res = await apiPut(`${guestBase(guest)}/config`, {
      digest,
      ...payload,
    });
    config = res?.data?.config || config;
    digest = res?.data?.digest || digest;
    pendingList = res?.data?.pending || [];
    pendingMap = res?.data?.pending_map || {};
    showToast(toastMsg, "ok");
    render();
  }

  async function revertPendingKeys(keys) {
    try {
      const res = await apiPost(`${guestBase(guest)}/pending/revert`, {
        keys,
        digest,
      });
      config = res?.data?.config || config;
      digest = res?.data?.digest || digest;
      pendingList = res?.data?.pending || [];
      pendingMap = res?.data?.pending_map || {};
      showToast(`Reverted pending change(s): ${keys.join(", ")}`, "ok");
      render();
    } catch (err) {
      showToast(`Revert failed: ${err.message}`, "err");
    }
  }

  function openAddDiskModal() {
    if (!isQemu) {
      const nextMp = findNextFreeKey(config, pendingMap, "mp", 7);
      openSchemaModal({
        title: `Add Mount Point (${nextMp})`,
        subtitle: `Container ${guest.vmid} on ${guest.node}`,
        schema: [
          {
            name: "storage",
            label: "Storage",
            type: "storage-picker",
            content: "rootdir",
            required: true,
          },
          { name: "size", label: "Disk Size (GiB)", type: "number", min: 1, default: 16, required: true },
          { name: "mp", label: "Mount Path", type: "text", placeholder: "/mnt/data", required: true },
          { name: "backup", label: "Include in Backups", type: "checkbox", default: true },
          { name: "ro", label: "Read-only", type: "checkbox", default: false, advanced: true },
        ],
        initialValues: { storage: "local-nvme", size: 16, mp: `/mnt/data${nextMp.slice(2)}`, backup: true },
        context: { node: guest.node },
        submitLabel: `Add ${nextMp}`,
        onSubmit: async (vals) => {
          const ps = new PropString();
          ps.setLeading(`${vals.storage}:${Number(vals.size)}`);
          ps.set("mp", vals.mp.trim());
          if (vals.backup) ps.set("backup", "1");
          if (vals.ro) ps.set("ro", "1");
          await putConfig({ [nextMp]: ps.toString() }, `Added mount point ${nextMp}`);
        },
      });
      return;
    }

    const nextScsi = findNextFreeKey(config, pendingMap, "scsi", 15);
    openSchemaModal({
      title: "Add Hard Disk (QEMU)",
      subtitle: `Node ${guest.node} · Defaults to VirtIO SCSI + Discard + IOThread`,
      schema: [
        {
          name: "bus",
          label: "Bus / Device Key",
          type: "select",
          options: [
            { value: nextScsi, label: `SCSI (${nextScsi})` },
            { value: findNextFreeKey(config, pendingMap, "virtio", 15), label: `VirtIO Block (${findNextFreeKey(config, pendingMap, "virtio", 15)})` },
            { value: findNextFreeKey(config, pendingMap, "sata", 5), label: `SATA (${findNextFreeKey(config, pendingMap, "sata", 5)})` },
          ],
          default: nextScsi,
        },
        {
          name: "storage",
          label: "Target Storage",
          type: "storage-picker",
          content: "images",
          required: true,
        },
        { name: "size", label: "Disk Size (GiB)", type: "number", min: 1, max: 65536, default: 32, required: true },
        { name: "discard", label: "Discard (TRIM)", type: "checkbox", default: true },
        { name: "iothread", label: "IO Thread", type: "checkbox", default: true },
        { name: "ssd", label: "SSD Emulation", type: "checkbox", default: true },
        { name: "cache", label: "Cache Mode", type: "select", advanced: true, options: [
          { value: "", label: "Default (none)" },
          { value: "writeback", label: "Write back" },
          { value: "writethrough", label: "Write through" },
        ] },
        { name: "backup", label: "Include in Backups", type: "checkbox", default: true, advanced: true },
      ],
      initialValues: { bus: nextScsi, storage: "local-nvme", size: 32, discard: true, iothread: true, ssd: true, backup: true },
      context: { node: guest.node },
      submitLabel: "Add Disk",
      onSubmit: async (vals) => {
        const ps = new PropString();
        ps.setLeading(`${vals.storage}:${Number(vals.size)}`);
        if (vals.discard) ps.set("discard", "on");
        if (vals.iothread && (vals.bus.startsWith("scsi") || vals.bus.startsWith("virtio"))) {
          ps.set("iothread", "1");
        }
        if (vals.ssd && !vals.bus.startsWith("virtio")) ps.set("ssd", "1");
        if (vals.cache) ps.set("cache", vals.cache);
        if (!vals.backup) ps.set("backup", "0");
        await putConfig({ [vals.bus]: ps.toString() }, `Added disk ${vals.bus}`);
      },
    });
  }

  function openAddNicModal() {
    const nextNet = findNextFreeKey(config, pendingMap, "net", 7);
    if (!isQemu) {
      openSchemaModal({
        title: `Add Network Interface (${nextNet})`,
        schema: [
          { name: "name", label: "Interface Name", type: "text", default: `eth${nextNet.slice(3)}`, required: true },
          { name: "bridge", label: "Bridge", type: "bridge-picker", required: true },
          { name: "ip", label: "IPv4/CIDR or dhcp", type: "cidr", allowDhcp: true, default: "dhcp" },
          { name: "gw", label: "Gateway (IPv4)", type: "text", placeholder: "192.168.10.1" },
          { name: "tag", label: "VLAN Tag", type: "number", min: 1, max: 4094 },
          { name: "firewall", label: "Firewall", type: "checkbox", default: true },
        ],
        initialValues: { name: `eth${nextNet.slice(3)}`, bridge: "vmbr0", ip: "dhcp", firewall: true },
        context: { node: guest.node },
        submitLabel: `Add ${nextNet}`,
        onSubmit: async (vals) => {
          const ps = new PropString();
          ps.set("name", vals.name.trim());
          ps.set("bridge", vals.bridge);
          if (vals.ip) ps.set("ip", vals.ip.trim());
          if (vals.gw) ps.set("gw", vals.gw.trim());
          if (vals.tag) ps.set("tag", String(vals.tag));
          if (vals.firewall) ps.set("firewall", "1");
          await putConfig({ [nextNet]: ps.toString() }, `Added ${nextNet}`);
        },
      });
      return;
    }

    openSchemaModal({
      title: `Add Network Device (${nextNet})`,
      schema: [
        {
          name: "model",
          label: "Model",
          type: "select",
          options: [
            { value: "virtio", label: "VirtIO (paravirtualized)" },
            { value: "e1000", label: "Intel E1000" },
            { value: "vmxnet3", label: "VMware vmxnet3" },
            { value: "rtl8139", label: "Realtek RTL8139" },
          ],
          default: "virtio",
        },
        { name: "bridge", label: "Bridge", type: "bridge-picker", required: true },
        { name: "tag", label: "VLAN Tag", type: "number", min: 1, max: 4094 },
        { name: "mac", label: "MAC Address (optional)", type: "text", placeholder: "auto (BC:24:11:...)" },
        { name: "firewall", label: "Firewall", type: "checkbox", default: true },
        { name: "queues", label: "Multiqueue", type: "number", min: 1, max: 64, advanced: true },
      ],
      initialValues: { model: "virtio", bridge: "vmbr0", firewall: true },
      context: { node: guest.node },
      submitLabel: `Add ${nextNet}`,
      onSubmit: async (vals) => {
        const ps = new PropString();
        if (vals.mac && vals.mac.trim()) {
          ps.set(vals.model, vals.mac.trim());
        } else {
          ps.setLeading(vals.model);
        }
        ps.set("bridge", vals.bridge);
        if (vals.tag) ps.set("tag", String(vals.tag));
        if (vals.firewall) ps.set("firewall", "1");
        if (vals.queues) ps.set("queues", String(vals.queues));
        await putConfig({ [nextNet]: ps.toString() }, `Added network device ${nextNet}`);
      },
    });
  }

  function openAddIsoModal(existingKey = null) {
    const key = existingKey || (config.ide2 === undefined ? "ide2" : findNextFreeKey(config, pendingMap, "ide", 3));
    const curPs = existingKey && typeof config[existingKey] === "string"
      ? PropString.parse(config[existingKey])
      : null;
    const curVol = curPs?.leading() && curPs.leading() !== "none" ? curPs.leading() : "";

    openSchemaModal({
      title: existingKey ? `Edit CD/DVD Drive (${key})` : `Add CD/DVD ISO Drive (${key})`,
      subtitle: "Changing or ejecting an ISO applies immediately even on a running VM",
      schema: [
        {
          name: "iso",
          label: "ISO Image (leave blank to eject / none)",
          type: "iso-picker",
          content: "iso",
          placeholder: "None (Do not use any media)",
        },
      ],
      initialValues: { iso: curVol },
      context: { node: guest.node },
      submitLabel: existingKey ? "Update CD/DVD" : `Attach ${key}`,
      onSubmit: async (vals) => {
        const vol = vals.iso && vals.iso.trim() ? vals.iso.trim() : "none";
        await putConfig({ [key]: `${vol},media=cdrom` }, `Updated ${key}`);
      },
    });
  }

  async function openAddPciModal() {
    const nextPci = findNextFreeKey(config, pendingMap, "hostpci", 7);
    const [mapRes, rawPciRes] = await Promise.all([
      apiGet("/api/cluster/mapping/pci").catch(() => ({ data: [], supported: false })),
      apiGet(`/api/nodes/${encodeURIComponent(guest.node)}/hardware/pci`).catch(() => ({ data: [] })),
    ]);
    const mappings = Array.isArray(mapRes?.data) ? mapRes.data : [];
    const rawDevs = Array.isArray(rawPciRes?.data) ? rawPciRes.data : [];
    let sourceMode = mappings.length > 0 ? "mapped" : "raw";
    let selectedMapping = mappings[0]?.id || "";
    let selectedRaw = rawDevs[0]?.id || "";
    let allFunctions = false;
    let pcie = true;
    let xvga = false;
    let rombar = true;

    openModal({
      title: `Add PCI / GPU Passthrough (${nextPci})`,
      subtitle: `Node ${guest.node} · Choose a cluster Mapped Resource (PVE 8+) or Raw Host PCI Device`,
      width: 560,
      renderBody: (bodyEl, modalRef) => {
        const errEl = el("div", { className: "notice error", hidden: true });
        const modeBar = el("div", { className: "dc-subtabs", dataset: { hwSourceMode: "pci" } });
        const pickerHost = el("div", { className: "form-stack" });

        function renderMode() {
          clear(modeBar);
          clear(pickerHost);
          modeBar.append(
            el("button", {
              type: "button",
              className: `btn btn-sm ${sourceMode === "mapped" ? "btn-primary" : "btn-secondary"}`,
              dataset: { hwModeBtn: "mapped" },
              disabled: mappings.length === 0,
              text: `${t("mappings.mappedMode")} (${mappings.length})`,
              onClick: () => {
                sourceMode = "mapped";
                renderMode();
              },
            }),
            el("button", {
              type: "button",
              className: `btn btn-sm ${sourceMode === "raw" ? "btn-primary" : "btn-secondary"}`,
              dataset: { hwModeBtn: "raw" },
              text: `${t("mappings.rawMode")} (${rawDevs.length})`,
              onClick: () => {
                sourceMode = "raw";
                renderMode();
              },
            })
          );

          if (sourceMode === "mapped") {
            const sel = el("select", {
              name: "pciMapping",
              onChange: (ev) => {
                selectedMapping = ev.target.value;
              },
            });
            for (const m of mappings) {
              const opt = el("option", {
                value: m.id,
                text: `${m.id}${m.description ? ` — ${m.description}` : ""}`,
              });
              if (m.id === selectedMapping) opt.selected = true;
              sel.appendChild(opt);
            }
            pickerHost.appendChild(
              el("div", { className: "field" }, el("label", { text: "Cluster PCI Mapping" }), sel)
            );
          } else {
            const sel = el("select", {
              name: "pciRawDevice",
              onChange: (ev) => {
                selectedRaw = ev.target.value;
              },
            });
            for (const d of rawDevs) {
              const opt = el("option", {
                value: d.id,
                text: `${d.id} — ${d.vendor_name || ""} ${d.device_name || ""} (IOMMU ${d.iommugroup ?? "?"})`.trim(),
              });
              if (d.id === selectedRaw) opt.selected = true;
              sel.appendChild(opt);
            }
            pickerHost.append(
              el("div", { className: "field" }, el("label", { text: "Host PCI Device" }), sel),
              el(
                "label",
                { className: "sf-checkbox-row" },
                el("input", {
                  type: "checkbox",
                  checked: allFunctions,
                  onChange: (ev) => {
                    allFunctions = ev.target.checked;
                  },
                }),
                el("span", { text: "All Functions (pass whole device slot)" })
              )
            );
          }
        }
        renderMode();

        const submitBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          text: `Attach ${nextPci}`,
          onClick: async () => {
            errEl.hidden = true;
            const ps = new PropString();
            if (sourceMode === "mapped") {
              if (!selectedMapping) {
                errEl.textContent = "Select a mapped PCI resource.";
                errEl.hidden = false;
                return;
              }
              ps.set("mapping", selectedMapping);
            } else {
              let bdf = String(selectedRaw || "").trim();
              if (!bdf) {
                errEl.textContent = "Select a host PCI device.";
                errEl.hidden = false;
                return;
              }
              if (allFunctions && bdf.includes(".")) {
                bdf = bdf.slice(0, bdf.lastIndexOf("."));
              }
              ps.setLeading(bdf);
            }
            if (pcie) ps.set("pcie", "1");
            if (xvga) ps.set("x-vga", "1");
            if (!rombar) ps.set("rombar", "0");
            submitBtn.disabled = true;
            try {
              await putConfig({ [nextPci]: ps.toString() }, `Staged PCI passthrough ${nextPci}`);
              modalRef.close();
            } catch (err) {
              errEl.textContent = err.message || "Failed to attach PCI device";
              errEl.hidden = false;
              submitBtn.disabled = false;
            }
          },
        });

        bodyEl.append(
          errEl,
          modeBar,
          pickerHost,
          el(
            "div",
            { className: "form-stack", style: { marginTop: "8px" } },
            el(
              "label",
              { className: "sf-checkbox-row" },
              el("input", {
                type: "checkbox",
                checked: pcie,
                onChange: (ev) => {
                  pcie = ev.target.checked;
                },
              }),
              el("span", { text: "PCI-Express (requires q35 machine)" })
            ),
            el(
              "label",
              { className: "sf-checkbox-row" },
              el("input", {
                type: "checkbox",
                checked: xvga,
                onChange: (ev) => {
                  xvga = ev.target.checked;
                },
              }),
              el("span", { text: "Primary GPU (x-vga=1)" })
            ),
            el(
              "label",
              { className: "sf-checkbox-row" },
              el("input", {
                type: "checkbox",
                checked: rombar,
                onChange: (ev) => {
                  rombar = ev.target.checked;
                },
              }),
              el("span", { text: "ROM-Bar" })
            )
          ),
          el(
            "div",
            { className: "wiz-footer" },
            el("span", { className: "muted", text: "Mapped resources simplify live-migration & multi-node HA." }),
            el(
              "div",
              { className: "actions-row" },
              el("button", { type: "button", className: "btn btn-secondary", text: t("common.cancel"), onClick: () => modalRef.close() }),
              submitBtn
            )
          )
        );
      },
    });
  }

  async function openAddUsbModal() {
    const nextUsb = findNextFreeKey(config, pendingMap, "usb", 4);
    const [mapRes, usbRes] = await Promise.all([
      apiGet("/api/cluster/mapping/usb").catch(() => ({ data: [], supported: false })),
      apiGet(`/api/nodes/${encodeURIComponent(guest.node)}/hardware/usb`).catch(() => ({ data: [] })),
    ]);
    const mappings = Array.isArray(mapRes?.data) ? mapRes.data : [];
    const usbList = Array.isArray(usbRes?.data) ? usbRes.data : [];
    const rawOptions = [
      ...usbList.map((u) => ({
        value: `${u.vendid}:${u.prodid}`,
        label: `${u.vendid}:${u.prodid} — ${u.manufacturer || ""} ${u.product || "USB Device"} (port ${u.port})`.trim(),
      })),
      { value: "spice", label: "SPICE Port (USB Redirection)" },
    ];
    let sourceMode = mappings.length > 0 ? "mapped" : "raw";
    let selectedMapping = mappings[0]?.id || "";
    let selectedRaw = rawOptions[0]?.value || "";
    let customHost = "";
    let usb3 = true;

    openModal({
      title: `Add USB Device (${nextUsb})`,
      subtitle: `Node ${guest.node} · Choose a cluster Mapped Resource (PVE 8+) or Raw USB Device`,
      width: 540,
      renderBody: (bodyEl, modalRef) => {
        const errEl = el("div", { className: "notice error", hidden: true });
        const modeBar = el("div", { className: "dc-subtabs", dataset: { hwSourceMode: "usb" } });
        const pickerHost = el("div", { className: "form-stack" });

        function renderMode() {
          clear(modeBar);
          clear(pickerHost);
          modeBar.append(
            el("button", {
              type: "button",
              className: `btn btn-sm ${sourceMode === "mapped" ? "btn-primary" : "btn-secondary"}`,
              dataset: { hwModeBtn: "mapped" },
              disabled: mappings.length === 0,
              text: `${t("mappings.mappedMode")} (${mappings.length})`,
              onClick: () => {
                sourceMode = "mapped";
                renderMode();
              },
            }),
            el("button", {
              type: "button",
              className: `btn btn-sm ${sourceMode === "raw" ? "btn-primary" : "btn-secondary"}`,
              dataset: { hwModeBtn: "raw" },
              text: `${t("mappings.rawMode")} (${usbList.length})`,
              onClick: () => {
                sourceMode = "raw";
                renderMode();
              },
            })
          );

          if (sourceMode === "mapped") {
            const sel = el("select", {
              name: "usbMapping",
              onChange: (ev) => {
                selectedMapping = ev.target.value;
              },
            });
            for (const m of mappings) {
              const opt = el("option", {
                value: m.id,
                text: `${m.id}${m.description ? ` — ${m.description}` : ""}`,
              });
              if (m.id === selectedMapping) opt.selected = true;
              sel.appendChild(opt);
            }
            pickerHost.appendChild(
              el("div", { className: "field" }, el("label", { text: "Cluster USB Mapping" }), sel)
            );
          } else {
            const sel = el("select", {
              name: "usbRawDevice",
              onChange: (ev) => {
                selectedRaw = ev.target.value;
              },
            });
            for (const o of rawOptions) {
              const opt = el("option", { value: o.value, text: o.label });
              if (o.value === selectedRaw) opt.selected = true;
              sel.appendChild(opt);
            }
            pickerHost.append(
              el("div", { className: "field" }, el("label", { text: "Host USB Device" }), sel),
              el(
                "div",
                { className: "field" },
                el("label", { text: "Custom Vendor:Product or Port (optional override)" }),
                el("input", {
                  type: "text",
                  value: customHost,
                  placeholder: "1050:0407 or 1-2",
                  onInput: (ev) => {
                    customHost = ev.target.value.trim();
                  },
                })
              )
            );
          }
        }
        renderMode();

        const submitBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          text: `Attach ${nextUsb}`,
          onClick: async () => {
            errEl.hidden = true;
            const ps = new PropString();
            if (sourceMode === "mapped") {
              if (!selectedMapping) {
                errEl.textContent = "Select a mapped USB resource.";
                errEl.hidden = false;
                return;
              }
              ps.set("mapping", selectedMapping);
              if (usb3) ps.set("usb3", "1");
            } else {
              const hostVal = (customHost || selectedRaw || "").trim();
              if (!hostVal) {
                errEl.textContent = "Select a USB device or enter a Vendor:Product ID.";
                errEl.hidden = false;
                return;
              }
              ps.set("host", hostVal);
              if (hostVal !== "spice" && usb3) ps.set("usb3", "1");
            }
            submitBtn.disabled = true;
            try {
              await putConfig({ [nextUsb]: ps.toString() }, `Added USB device ${nextUsb}`);
              modalRef.close();
            } catch (err) {
              errEl.textContent = err.message || "Failed to attach USB device";
              errEl.hidden = false;
              submitBtn.disabled = false;
            }
          },
        });

        bodyEl.append(
          errEl,
          modeBar,
          pickerHost,
          el(
            "label",
            { className: "sf-checkbox-row", style: { marginTop: "8px" } },
            el("input", {
              type: "checkbox",
              checked: usb3,
              onChange: (ev) => {
                usb3 = ev.target.checked;
              },
            }),
            el("span", { text: "Use USB3 (xHCI)" })
          ),
          el(
            "div",
            { className: "wiz-footer" },
            el("span", { className: "muted", text: "USB mappings resolve host device paths per node." }),
            el(
              "div",
              { className: "actions-row" },
              el("button", { type: "button", className: "btn btn-secondary", text: t("common.cancel"), onClick: () => modalRef.close() }),
              submitBtn
            )
          )
        );
      },
    });
  }

  function openAddEfiModal() {
    openSchemaModal({
      title: "Add EFI Disk (efidisk0)",
      subtitle: "Required for OVMF (UEFI) boot & Secure Boot",
      schema: [
        { name: "storage", label: "EFI Storage", type: "storage-picker", content: "images", required: true },
        { name: "efitype", label: "EFI Format", type: "select", options: ["4m", "2m"], default: "4m" },
        { name: "pre_enrolled", label: "Pre-Enroll Secure Boot Keys", type: "checkbox", default: true },
        { name: "set_ovmf", label: "Also switch BIOS to OVMF (UEFI)", type: "checkbox", default: config.bios !== "ovmf" },
      ],
      initialValues: { storage: "local-nvme", efitype: "4m", pre_enrolled: true, set_ovmf: config.bios !== "ovmf" },
      context: { node: guest.node },
      submitLabel: "Add EFI Disk",
      onSubmit: async (vals) => {
        const payload = {
          efidisk0: `${vals.storage}:1,efitype=${vals.efitype},pre-enrolled-keys=${vals.pre_enrolled ? 1 : 0}`,
        };
        if (vals.set_ovmf) payload.bios = "ovmf";
        await putConfig(payload, "Added EFI Disk (efidisk0)");
      },
    });
  }

  function openAddTpmModal() {
    openSchemaModal({
      title: "Add TPM State (tpmstate0)",
      schema: [
        { name: "storage", label: "TPM Storage", type: "storage-picker", content: "images", required: true },
        {
          name: "version",
          label: "TPM Version",
          type: "select",
          options: [
            { value: "v2.0", label: "v2.0 (Windows 11 / modern OS)" },
            { value: "v1.2", label: "v1.2" },
          ],
          default: "v2.0",
        },
      ],
      initialValues: { storage: "local-nvme", version: "v2.0" },
      context: { node: guest.node },
      submitLabel: "Add TPM",
      onSubmit: async (vals) => {
        await putConfig(
          { tpmstate0: `${vals.storage}:1,version=${vals.version}` },
          "Added TPM State (tpmstate0)"
        );
      },
    });
  }

  function openAddCloudInitDriveModal() {
    const key = config.ide2 === undefined ? "ide2" : findNextFreeKey(config, pendingMap, "scsi", 15);
    openSchemaModal({
      title: `Add Cloud-Init Drive (${key})`,
      schema: [
        { name: "storage", label: "Storage", type: "storage-picker", content: "images", required: true },
      ],
      initialValues: { storage: "local-nvme" },
      context: { node: guest.node },
      submitLabel: `Attach ${key}`,
      onSubmit: async (vals) => {
        await putConfig({ [key]: `${vals.storage}:cloudinit,media=cdrom` }, `Attached Cloud-Init drive (${key})`);
      },
    });
  }

  function openResizeDiskModal(diskKey, rawVal) {
    const curSize = PropString.parse(String(rawVal || "")).get("size") || "unknown";
    openSchemaModal({
      title: `Resize ${diskKey} (Current: ${curSize})`,
      subtitle: "Proxmox VE grows volumes online; shrinking is not supported.",
      width: 440,
      schema: [
        {
          name: "increment",
          label: "Size Increment (GiB)",
          type: "number",
          min: 1,
          max: 65536,
          default: 10,
          required: true,
          help: "Sent as +<N>G to Proxmox resize endpoint.",
        },
      ],
      initialValues: { increment: 10 },
      submitLabel: "Resize Disk",
      onSubmit: async (vals) => {
        const res = await apiPut(`${guestBase(guest)}/disk/resize`, {
          disk: diskKey,
          size: `+${Number(vals.increment)}G`,
        });
        showToast(`Resized ${diskKey} by +${vals.increment} GiB`, "ok");
        const upid = res?.data;
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        await refresh();
      },
    });
  }

  function openMoveDiskModal(diskKey) {
    openSchemaModal({
      title: `Move Storage — ${diskKey}`,
      subtitle: `Relocate volume on ${guest.node} while preserving disk options`,
      width: 480,
      schema: [
        {
          name: "storage",
          label: "Target Storage",
          type: "storage-picker",
          content: isQemu ? "images" : "rootdir",
          required: true,
        },
        ...(isQemu
          ? [
              {
                name: "format",
                label: "Format (optional)",
                type: "select",
                options: [
                  { value: "", label: "Storage Default" },
                  { value: "raw", label: "Raw (raw)" },
                  { value: "qcow2", label: "QEMU image (qcow2)" },
                ],
                advanced: true,
              },
            ]
          : []),
        {
          name: "delete_source",
          label: "Delete source volume after move (uncheck to keep as unused disk)",
          type: "checkbox",
          default: true,
        },
      ],
      initialValues: { storage: "ceph-rbd", delete_source: true },
      context: { node: guest.node },
      submitLabel: "Move Volume",
      onSubmit: async (vals) => {
        const res = await apiPost(`${guestBase(guest)}/disk/move`, {
          disk: diskKey,
          storage: vals.storage,
          format: vals.format || undefined,
          delete_source: Boolean(vals.delete_source),
        });
        showToast(`Moved ${diskKey} → ${vals.storage}`, "ok");
        const upid = res?.data;
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        await refresh();
      },
    });
  }

  function openEditHardwareRowModal(row) {
    const k = row.key;
    const rawVal = row.pending !== undefined ? row.pending : row.value;

    if (k === "memory") {
      openSchemaModal({
        title: "Edit Memory",
        width: 440,
        schema: [
          { name: "memory", label: "Memory (MiB)", type: "number", min: 64, max: 1048576, required: true },
          ...(isQemu
            ? [{ name: "balloon", label: "Minimum Balloon MiB (0 to disable)", type: "number", min: 0, advanced: true }]
            : [{ name: "swap", label: "Swap (MiB)", type: "number", min: 0 }]),
        ],
        initialValues: {
          memory: Number(rawVal || 2048),
          balloon: config.balloon ?? "",
          swap: Number(config.swap || 512),
        },
        submitLabel: "Save Memory",
        onSubmit: async (vals) => {
          const payload = { memory: Number(vals.memory) };
          if (!isQemu && vals.swap !== "") payload.swap = Number(vals.swap);
          if (isQemu && vals.balloon !== "" && vals.balloon !== undefined) {
            payload.balloon = Number(vals.balloon);
          }
          await putConfig(payload, "Updated memory configuration");
        },
      });
      return;
    }

    if (k === "cores") {
      openSchemaModal({
        title: "Edit Processors",
        width: 480,
        schema: [
          ...(isQemu
            ? [{ name: "sockets", label: "Sockets", type: "number", min: 1, max: 8, required: true }]
            : []),
          { name: "cores", label: "Cores", type: "number", min: 1, max: 256, required: true },
          ...(isQemu
            ? [
                {
                  name: "cpu",
                  label: "CPU Type",
                  type: "select",
                  options: ["x86-64-v2-AES", "x86-64-v3", "host", "kvm64", "qemu64"],
                },
                { name: "numa", label: "Enable NUMA", type: "checkbox", pveBool: true, advanced: true },
              ]
            : []),
        ],
        initialValues: {
          sockets: Number(config.sockets || 1),
          cores: Number(rawVal || 2),
          cpu: config.cpu || "x86-64-v2-AES",
          numa: isTruthy(config.numa),
        },
        submitLabel: "Save Processors",
        onSubmit: async (vals) => {
          const payload = { cores: Number(vals.cores) };
          if (isQemu) {
            payload.sockets = Number(vals.sockets);
            payload.cpu = vals.cpu;
            if (vals.numa) payload.numa = 1;
          }
          await putConfig(payload, "Updated CPU configuration");
        },
      });
      return;
    }

    if (k === "bios" || k === "machine" || k === "scsihw" || k === "vga") {
      const optMap = {
        bios: ["seabios", "ovmf"],
        machine: ["i440fx", "q35", "pc-q35-9.0"],
        scsihw: ["virtio-scsi-single", "virtio-scsi-pci", "lsi"],
        vga: ["default", "std", "virtio", "qxl", "serial0"],
      };
      openSchemaModal({
        title: `Edit ${row.label}`,
        width: 440,
        schema: [{ name: k, label: row.label, type: "select", options: optMap[k] }],
        initialValues: { [k]: String(rawVal || optMap[k][0]) },
        submitLabel: "Save",
        onSubmit: async (vals) => {
          await putConfig({ [k]: vals[k] }, `Updated ${row.label}`);
        },
      });
      return;
    }

    if (isQemu && isQemuDiskKey(k) && isCdromValue(rawVal)) {
      openAddIsoModal(k);
      return;
    }

    if (k.startsWith("net")) {
      openSchemaModal({
        title: `Edit Network Device (${k})`,
        subtitle: "Lossless PropString edit — MAC and unknown flags preserved",
        schema: [
          {
            name: k,
            label: `${k} Property String`,
            type: "propstring-group",
            fields: isQemu
              ? [
                  { key: "bridge", label: "Bridge", type: "text", placeholder: "vmbr0" },
                  { key: "tag", label: "VLAN Tag", type: "number" },
                  { key: "firewall", label: "Firewall", type: "checkbox", onValue: "1", offValue: "0" },
                  { key: "queues", label: "Multiqueue", type: "number" },
                  { key: "rate", label: "Rate Limit (MB/s)", type: "number" },
                ]
              : [
                  { key: "name", label: "Interface", type: "text", placeholder: "eth0" },
                  { key: "bridge", label: "Bridge", type: "text", placeholder: "vmbr0" },
                  { key: "ip", label: "IPv4/CIDR", type: "text", placeholder: "dhcp" },
                  { key: "gw", label: "Gateway", type: "text" },
                  { key: "tag", label: "VLAN Tag", type: "number" },
                  { key: "firewall", label: "Firewall", type: "checkbox", onValue: "1", offValue: "0" },
                ],
          },
        ],
        initialValues: { [k]: String(rawVal || "") },
        submitLabel: `Save ${k}`,
        onSubmit: async (vals) => {
          await putConfig({ [k]: vals[k] }, `Updated ${k}`);
        },
      });
      return;
    }

    if (isQemuDiskKey(k) || isLxcVolKey(k)) {
      openSchemaModal({
        title: `Edit ${row.label} (${k})`,
        subtitle: "Lossless PropString edit — volume ID, size, and unknown flags preserved",
        schema: [
          {
            name: k,
            label: `${k} Options`,
            type: "propstring-group",
            fields: isQemu
              ? [
                  { key: "discard", label: "Discard (TRIM)", type: "checkbox", onValue: "on", offValue: "ignore" },
                  { key: "iothread", label: "IO Thread", type: "checkbox", onValue: "1", offValue: "0" },
                  { key: "ssd", label: "SSD Emulation", type: "checkbox", onValue: "1", offValue: "0" },
                  { key: "backup", label: "Backup", type: "checkbox", onValue: "1", offValue: "0" },
                  { key: "cache", label: "Cache", type: "select", options: ["", "writeback", "writethrough", "none"] },
                ]
              : [
                  ...(k !== "rootfs" ? [{ key: "mp", label: "Mount Path", type: "text" }] : []),
                  { key: "backup", label: "Backup", type: "checkbox", onValue: "1", offValue: "0" },
                  { key: "ro", label: "Read-Only", type: "checkbox", onValue: "1", offValue: "0" },
                ],
          },
        ],
        initialValues: { [k]: String(rawVal || "") },
        submitLabel: `Save ${k}`,
        onSubmit: async (vals) => {
          await putConfig({ [k]: vals[k] }, `Updated ${k}`);
        },
      });
      return;
    }

    // Generic property-string / raw value edit for hostpci*, usb*, efidisk0, tpmstate0
    openSchemaModal({
      title: `Edit ${row.label} (${k})`,
      width: 520,
      schema: [{ name: k, label: `${k} Value`, type: "text", required: true }],
      initialValues: { [k]: String(rawVal || "") },
      submitLabel: "Save",
      onSubmit: async (vals) => {
        await putConfig({ [k]: vals[k] }, `Updated ${k}`);
      },
    });
  }

  function renderPciIommuBadge(rawVal) {
    const parsed = PropString.parse(String(rawVal || ""));
    const mappedId = parsed.get("mapping");
    if (mappedId) {
      return el(
        "div",
        { className: "hw-iommu-row" },
        badge(`Mapped Resource: ${mappedId}`, "info")
      );
    }
    const bdf = parsed.leading() || "";
    const dev = pciCatalog.find(
      (d) => d.id === bdf || d.id.startsWith(`${bdf}.`)
    );
    if (!dev) return null;
    if (dev.iommu_shared) {
      const peerText = (dev.iommu_peers || [])
        .map((p) => `${p.id} (${p.device_name})`)
        .join(", ");
      return el(
        "div",
        { className: "hw-iommu-row" },
        badge(`IOMMU Group ${dev.iommugroup} · Shared`, "warn"),
        el("span", {
          className: "muted",
          text: `Shared with ${peerText}`,
        })
      );
    }
    return el(
      "div",
      { className: "hw-iommu-row" },
      badge(`IOMMU Group ${dev.iommugroup} · Isolated`, "ok"),
      el("span", { className: "muted", text: `${dev.vendor_name || ""} ${dev.device_name || ""}`.trim() })
    );
  }

  function buildHardwareRows() {
    const allKeys = new Set([...Object.keys(config), ...Object.keys(pendingMap)]);
    const rows = [];
    const pushRow = (key, label, { removable = false, resizable = false, movable = false } = {}) => {
      const val = config[key];
      const pEntry = pendingMap[key];
      rows.push({
        key,
        label,
        value: val,
        pending: pEntry?.pending,
        pendingDelete: isTruthy(pEntry?.delete),
        removable,
        resizable,
        movable,
      });
    };

    pushRow("memory", "Memory (MiB)");
    if (!isQemu) pushRow("swap", "Swap (MiB)");
    pushRow("cores", "Processors (vCPUs)");
    if (isQemu) {
      pushRow("bios", "BIOS");
      pushRow("machine", "Machine");
      pushRow("scsihw", "SCSI Controller");
      if (allKeys.has("vga")) pushRow("vga", "Display (VGA)");
    }

    const sortedKeys = Array.from(allKeys).sort();
    for (const k of sortedKeys) {
      if (isQemu && isQemuDiskKey(k)) {
        const effective = pendingMap[k]?.pending ?? config[k];
        const cdrom = isCdromValue(effective);
        pushRow(k, cdrom ? `CD/DVD Drive (${k})` : `Hard Disk (${k})`, {
          removable: true,
          resizable: !cdrom && config[k] !== undefined,
          movable: !cdrom && config[k] !== undefined,
        });
      } else if (!isQemu && isLxcVolKey(k)) {
        pushRow(k, k === "rootfs" ? "Root Disk (rootfs)" : `Mount Point (${k})`, {
          removable: k !== "rootfs",
          resizable: config[k] !== undefined,
          movable: config[k] !== undefined,
        });
      }
    }
    for (const k of sortedKeys) {
      if (/^unused\d+$/.test(k)) {
        pushRow(k, `Unused Disk (${k})`, { removable: true });
      }
    }
    for (const k of sortedKeys) {
      if (/^net\d+$/.test(k)) {
        pushRow(k, `Network Device (${k})`, { removable: true });
      }
    }
    if (isQemu) {
      if (allKeys.has("efidisk0")) pushRow("efidisk0", "EFI Disk (efidisk0)", { removable: true, movable: true });
      if (allKeys.has("tpmstate0")) pushRow("tpmstate0", "TPM State (tpmstate0)", { removable: true, movable: true });
      for (const k of sortedKeys) {
        if (/^hostpci\d+$/.test(k)) pushRow(k, `PCI / GPU Passthrough (${k})`, { removable: true });
      }
      for (const k of sortedKeys) {
        if (/^usb\d+$/.test(k)) pushRow(k, `USB Device (${k})`, { removable: true });
      }
    }
    return rows;
  }

  function render() {
    clear(root);

    // Pending Reboot Banner
    if (pendingList.length > 0) {
      root.appendChild(
        el(
          "div",
          { className: "notice warn hw-pending-banner" },
          el(
            "div",
            {},
            el("strong", { text: `${pendingList.length} Pending Reboot Change(s): ` }),
            el("span", {
              text: "Highlighted amber rows will take effect after a guest stop/start or reboot.",
            })
          ),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Revert All Pending",
            onClick: async () => {
              const keys = pendingList.map((p) => p.key);
              const ok = await confirmModal({
                title: "Revert All Pending Changes",
                message: `Discard ${keys.length} pending reboot change(s) (${keys.join(", ")}) on ${guest.type.toUpperCase()} ${guest.vmid}?`,
                confirmLabel: "Revert All",
                danger: true,
              });
              if (ok) await revertPendingKeys(keys);
            },
          })
        )
      );
    }

    // Add Hardware Toolbar
    const addButtons = isQemu
      ? [
          { label: "+ Hard Disk", onClick: openAddDiskModal },
          { label: "+ Network", onClick: openAddNicModal },
          { label: "+ CD/DVD ISO", onClick: () => openAddIsoModal(null) },
          { label: "+ PCI / GPU", onClick: openAddPciModal },
          { label: "+ USB", onClick: openAddUsbModal },
          !config.efidisk0 && !pendingMap.efidisk0 ? { label: "+ EFI Disk", onClick: openAddEfiModal } : null,
          !config.tpmstate0 && !pendingMap.tpmstate0 ? { label: "+ TPM", onClick: openAddTpmModal } : null,
          { label: "+ Cloud-Init Drive", onClick: openAddCloudInitDriveModal },
        ]
      : [
          { label: "+ Mount Point", onClick: openAddDiskModal },
          { label: "+ Network", onClick: openAddNicModal },
        ];

    const toolbar = el(
      "div",
      { className: "card-header" },
      el(
        "div",
        { className: "actions-row" },
        el("h3", { className: "card-title", text: isQemu ? "Virtual Hardware" : "Container Resources" }),
        digest ? badge(`SHA1: ${digest.slice(0, 10)}...`) : null,
        pendingList.length > 0 ? badge(`${pendingList.length} Pending Reboot`, "warn") : null
      ),
      el(
        "div",
        { className: "actions-row" },
        ...addButtons
          .filter(Boolean)
          .map((b) =>
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: b.label,
              onClick: b.onClick,
            })
          ),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          dataset: { guestOpenTimemachine: "hardware" },
          text: "⏱ Time-Machine",
          onClick: () =>
            openTimeMachineModal({
              scope: "guest",
              resourceId: String(guest.vmid),
              resourceLabel: `${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`,
              onRestored: () => refresh(true),
            }),
        })
      )
    );

    const rows = buildHardwareRows();
    const tbl = el("table", { className: "dt-table" });
    tbl.appendChild(
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", { text: "Device / Key" }),
          el("th", { text: "Configuration" }),
          el("th", { text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");

    for (const row of rows) {
      const hasDiff = row.pending !== undefined || row.pendingDelete;
      const valCell = el("td", { className: "mono", style: { whiteSpace: "normal" } });

      if (row.value !== undefined) {
        valCell.appendChild(el("div", { text: String(row.value) }));
      } else {
        valCell.appendChild(el("div", { className: "muted", text: "(not active yet)" }));
      }

      if (row.pending !== undefined) {
        valCell.appendChild(
          el(
            "div",
            { style: { marginTop: "4px" } },
            badge(`Pending Reboot → ${row.pending}`, "warn")
          )
        );
      }
      if (row.pendingDelete) {
        valCell.appendChild(
          el("div", { style: { marginTop: "4px" } }, badge("Pending Removal on Reboot", "warn"))
        );
      }

      if (row.key.startsWith("hostpci")) {
        const iommuBadge = renderPciIommuBadge(row.pending ?? row.value);
        if (iommuBadge) valCell.appendChild(iommuBadge);
      }

      const actionsCell = el("td");
      const actRow = el("div", { className: "actions-row" });
      if (!row.key.startsWith("unused")) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { hwEditKey: row.key },
            text: "Edit",
            onClick: () => openEditHardwareRowModal(row),
          })
        );
      }
      if (row.resizable) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Resize",
            onClick: () => openResizeDiskModal(row.key, row.value),
          })
        );
      }
      if (row.movable) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Move",
            onClick: () => openMoveDiskModal(row.key),
          })
        );
      }
      if (hasDiff) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Revert",
            onClick: async () => {
              const ok = await confirmModal({
                title: `Revert Pending '${row.key}'`,
                message: `Discard staged pending change for '${row.key}' on ${guest.type.toUpperCase()} ${guest.vmid}?`,
                confirmLabel: "Revert",
                danger: true,
              });
              if (ok) await revertPendingKeys([row.key]);
            },
          })
        );
      }
      if (row.removable) {
        const isDetach = isQemu && isQemuDiskKey(row.key) && !isCdromValue(row.value);
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-danger",
            text: isDetach ? "Detach" : "Remove",
            onClick: async () => {
              const ok = await confirmModal({
                title: `${isDetach ? "Detach" : "Remove"} ${row.key}`,
                message: isDetach
                  ? `Detach ${row.key} from VM ${guest.vmid}? The volume will become an unused disk.`
                  : `Remove ${row.key} from ${guest.type.toUpperCase()} ${guest.vmid}?`,
                confirmLabel: isDetach ? "Detach" : "Remove",
                danger: true,
              });
              if (!ok) return;
              try {
                await putConfig({ delete: row.key }, `${isDetach ? "Detached" : "Removed"} ${row.key}`);
              } catch (err) {
                showToast(`Failed: ${err.message}`, "err");
              }
            },
          })
        );
      }
      actionsCell.appendChild(actRow);

      tbody.appendChild(
        el(
          "tr",
          { className: hasDiff ? "kv-row-pending" : "" },
          el(
            "td",
            {},
            el("div", { text: row.label }),
            el("div", { className: "muted mono", text: row.key })
          ),
          valCell,
          actionsCell
        )
      );
    }

    tbl.appendChild(tbody);
    root.appendChild(el("div", { className: "card" }, toolbar, el("div", { className: "dt-scroll" }, tbl)));
  }

  refresh();

  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

/* ============================================================================
 * 3. CLOUD-INIT TAB (QEMU & LXC)
 * ============================================================================ */
function mountCloudInitTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  const isQemu = guest.type === "qemu";
  let config = {};
  let digest = "";
  let pendingMap = {};

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const cfgUrl = `${guestBase(guest)}/config`;
    if (!digest && !peekApiCache(cfgUrl).hit) {
      clear(root);
      root.appendChild(skeletonBlock({ lines: 5 }));
    }
    try {
      const res = await apiGetSwr(cfgUrl, { freshMs: 3000, force, signal: abortCtrl.signal });
      if (destroyed) return;
      config = res?.data?.config || {};
      digest = res?.data?.digest || "";
      pendingMap = res?.data?.pending_map || {};
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  function render() {
    clear(root);
    const hasCiDrive =
      !isQemu ||
      Object.values(config).some((v) => typeof v === "string" && v.includes("cloudinit"));

    if (isQemu && !hasCiDrive) {
      root.appendChild(
        el(
          "div",
          { className: "notice warn hw-pending-banner" },
          el("span", { text: "No Cloud-Init drive attached to this VM yet." }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "+ Add Cloud-Init Drive",
            onClick: () => {
              openSchemaModal({
                title: "Add Cloud-Init Drive",
                schema: [
                  { name: "storage", label: "Storage", type: "storage-picker", content: "images", required: true },
                ],
                initialValues: { storage: "local-nvme" },
                context: { node: guest.node },
                submitLabel: "Attach Cloud-Init Drive",
                onSubmit: async (vals) => {
                  const key = config.ide2 === undefined ? "ide2" : "scsi10";
                  const res = await apiPut(`${guestBase(guest)}/config`, {
                    digest,
                    [key]: `${vals.storage}:cloudinit,media=cdrom`,
                  });
                  config = res?.data?.config || config;
                  digest = res?.data?.digest || digest;
                  pendingMap = res?.data?.pending_map || {};
                  showToast(`Attached Cloud-Init drive on ${key}`, "ok");
                  render();
                },
              });
            },
          })
        )
      );
    }

    const ipKey = isQemu ? "ipconfig0" : "net0";
    const displayedKeys = isQemu
      ? ["ciuser", "cipassword", "ciupgrade", "searchdomain", "nameserver", "sshkeys", "cicustom", ipKey]
      : ["searchdomain", "nameserver", ipKey];
    const pendingCiKeys = displayedKeys.filter((k) => Boolean(pendingMap[k]));

    if (pendingCiKeys.length > 0) {
      root.appendChild(
        el(
          "div",
          { className: "notice warn hw-pending-banner" },
          el(
            "div",
            {},
            el("strong", { text: `${pendingCiKeys.length} Pending Reboot Change(s): ` }),
            el("span", { className: "mono", text: pendingCiKeys.join(", ") })
          ),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Revert Pending",
            onClick: async () => {
              const ok = await confirmModal({
                title: "Revert Pending Cloud-Init Changes",
                message: `Discard pending changes for ${pendingCiKeys.join(", ")}?`,
                confirmLabel: "Revert",
                danger: true,
              });
              if (!ok) return;
              try {
                const res = await apiPost(`${guestBase(guest)}/pending/revert`, {
                  keys: pendingCiKeys,
                  digest,
                });
                config = res?.data?.config || config;
                digest = res?.data?.digest || digest;
                pendingMap = res?.data?.pending_map || {};
                showToast(`Reverted pending changes: ${pendingCiKeys.join(", ")}`, "ok");
                render();
              } catch (err) {
                showToast(`Revert failed: ${err.message}`, "err");
              }
            },
          })
        )
      );
    }

    const ipPs = PropString.parse(String(pendingMap[ipKey]?.pending ?? config[ipKey] ?? ""));

    const form = {
      ciuser: pendingMap.ciuser?.pending ?? config.ciuser ?? "",
      cipassword: "",
      ciupgrade:
        (pendingMap.ciupgrade?.pending ?? config.ciupgrade) === undefined
          ? true
          : isTruthy(pendingMap.ciupgrade?.pending ?? config.ciupgrade),
      searchdomain: pendingMap.searchdomain?.pending ?? config.searchdomain ?? "",
      nameserver: pendingMap.nameserver?.pending ?? config.nameserver ?? "",
      sshkeys: config.sshkeys_decoded || config.sshkeys || "",
      ip: ipPs.get("ip") || "dhcp",
      gw: ipPs.get("gw") || "",
      ip6: ipPs.get("ip6") || "",
      gw6: ipPs.get("gw6") || "",
      cicustom: pendingMap.cicustom?.pending ?? config.cicustom ?? "",
    };

    const passInput = el("input", {
      type: "password",
      autocomplete: "new-password",
      placeholder: config.cipassword ? "********** (leave blank to keep)" : "Enter password...",
      onInput: (ev) => {
        form.cipassword = ev.target.value;
      },
    });

    const fields = [];
    if (isQemu) {
      fields.push(
        el(
          "div",
          { className: "sf-field" },
          el("label", { className: "sf-label", text: "User (ciuser)" }),
          el("input", {
            type: "text",
            placeholder: "ubuntu / debian",
            value: form.ciuser,
            onInput: (ev) => {
              form.ciuser = ev.target.value;
            },
          })
        ),
        el(
          "div",
          { className: "sf-field" },
          el("label", { className: "sf-label", text: "Password (cipassword)" }),
          passInput
        )
      );
    }
    fields.push(
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: "DNS Domain (searchdomain)" }),
        el("input", {
          type: "text",
          placeholder: "prod.local",
          value: form.searchdomain,
          onInput: (ev) => {
            form.searchdomain = ev.target.value;
          },
        })
      ),
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: "DNS Servers (nameserver)" }),
        el("input", {
          type: "text",
          placeholder: "1.1.1.1 8.8.8.8",
          value: form.nameserver,
          onInput: (ev) => {
            form.nameserver = ev.target.value;
          },
        })
      ),
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: `${ipKey} IPv4 (CIDR or dhcp)` }),
        el("input", {
          type: "text",
          placeholder: "192.168.10.100/24 or dhcp",
          value: form.ip,
          onInput: (ev) => {
            form.ip = ev.target.value;
          },
        })
      ),
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: `${ipKey} IPv4 Gateway` }),
        el("input", {
          type: "text",
          placeholder: "192.168.10.1",
          value: form.gw,
          onInput: (ev) => {
            form.gw = ev.target.value;
          },
        })
      ),
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: `${ipKey} IPv6 (auto / dhcp / CIDR)` }),
        el("input", {
          type: "text",
          placeholder: "auto",
          value: form.ip6,
          onInput: (ev) => {
            form.ip6 = ev.target.value;
          },
        })
      ),
      el(
        "div",
        { className: "sf-field" },
        el("label", { className: "sf-label", text: `${ipKey} IPv6 Gateway` }),
        el("input", {
          type: "text",
          placeholder: "fe80::1",
          value: form.gw6,
          onInput: (ev) => {
            form.gw6 = ev.target.value;
          },
        })
      )
    );
    if (isQemu) {
      fields.push(
        el(
          "div",
          { className: "sf-field full" },
          el("label", { className: "sf-label", text: "Custom Cloud-Init Snippets (cicustom)" }),
          el("input", {
            type: "text",
            placeholder: "user=local:snippets/user-data.yaml",
            value: form.cicustom,
            onInput: (ev) => {
              form.cicustom = ev.target.value;
            },
          })
        ),
        el(
          "div",
          { className: "sf-field full" },
          el("label", { className: "sf-label", text: "SSH Public Keys (sshkeys — auto URL-encoded for PVE)" }),
          el("textarea", {
            rows: 4,
            placeholder: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... admin@host",
            value: form.sshkeys,
            onInput: (ev) => {
              form.sshkeys = ev.target.value;
            },
          })
        ),
        el(
          "div",
          { className: "sf-field full" },
          el(
            "label",
            { className: "sf-checkbox-row" },
            el("input", {
              type: "checkbox",
              checked: form.ciupgrade,
              onChange: (ev) => {
                form.ciupgrade = ev.target.checked;
              },
            }),
            el("span", { text: "Upgrade packages on first boot (ciupgrade=1)" })
          )
        )
      );
    }

    const grid = el("div", { className: "sf-grid" }, ...fields);

    const errorBanner = el("div", { className: "notice error", hidden: true });

    const saveBtn = el("button", {
      type: "button",
      className: "btn btn-primary",
      text: isQemu ? "Save Cloud-Init" : "Save Network & DNS",
      onClick: async () => {
        errorBanner.hidden = true;
        saveBtn.disabled = true;
        try {
          const payload = {
            digest,
            searchdomain: form.searchdomain.trim(),
            nameserver: form.nameserver.trim(),
          };
          if (isQemu) {
            payload.ciuser = form.ciuser.trim();
            payload.sshkeys = form.sshkeys.trim();
            payload.cicustom = form.cicustom.trim();
            payload.ciupgrade = form.ciupgrade ? 1 : 0;
            if (form.cipassword) {
              payload.cipassword = form.cipassword;
              form.cipassword = "";
              passInput.value = "";
            }
          }
          const updatedIp = PropString.parse(String(config[ipKey] || ""));
          if (!isQemu) {
            if (!updatedIp.get("name")) updatedIp.set("name", "eth0");
            if (!updatedIp.get("bridge")) updatedIp.set("bridge", "vmbr0");
          }
          if (form.ip.trim()) updatedIp.set("ip", form.ip.trim());
          else updatedIp.remove("ip");
          if (form.gw.trim()) updatedIp.set("gw", form.gw.trim());
          else updatedIp.remove("gw");
          if (form.ip6.trim()) updatedIp.set("ip6", form.ip6.trim());
          else updatedIp.remove("ip6");
          if (form.gw6.trim()) updatedIp.set("gw6", form.gw6.trim());
          else updatedIp.remove("gw6");
          if (!updatedIp.isEmpty()) {
            payload[ipKey] = updatedIp.toString();
          }

          const res = await apiPut(`${guestBase(guest)}/config`, payload);
          config = res?.data?.config || config;
          digest = res?.data?.digest || digest;
          pendingMap = res?.data?.pending_map || {};
          showToast(
            isQemu ? "Saved Cloud-Init configuration" : "Saved container network & DNS settings",
            "ok"
          );
          render();
        } catch (err) {
          errorBanner.textContent = err.message || "Failed to save configuration";
          errorBanner.hidden = false;
        } finally {
          saveBtn.disabled = false;
        }
      },
    });

    const regenBtn = isQemu
      ? el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Regenerate Image",
          onClick: async () => {
            try {
              await apiPut(
                `/api/nodes/${encodeURIComponent(guest.node)}/qemu/${guest.vmid}/cloudinit`,
                {}
              );
              showToast(`Regenerated Cloud-Init ISO image for VM ${guest.vmid}`, "ok");
            } catch (err) {
              showToast(`Regenerate failed: ${err.message}`, "err");
            }
          },
        })
      : null;

    root.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el(
            "div",
            { className: "actions-row" },
            el("h3", {
              className: "card-title",
              text: isQemu ? "Cloud-Init Provisioning" : "Container Cloud-Init & DNS",
            }),
            digest ? badge(`SHA1: ${digest.slice(0, 10)}...`) : null
          ),
          el("div", { className: "actions-row" }, regenBtn, saveBtn)
        ),
        errorBanner,
        grid
      )
    );
  }

  refresh();
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

/* ============================================================================
 * 4. OPTIONS TAB (Boot Order Editor, Protection Guard, OnBoot, Features, etc.)
 * ============================================================================ */
function mountOptionsTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  const isQemu = guest.type === "qemu";
  let config = {};
  let digest = "";
  let pendingMap = {};

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const cfgUrl = `${guestBase(guest)}/config`;
    if (!digest && !peekApiCache(cfgUrl).hit) {
      clear(root);
      root.appendChild(skeletonTable({ rows: 5, cols: 3 }));
    }
    try {
      const res = await apiGetSwr(cfgUrl, { freshMs: 3000, force, signal: abortCtrl.signal });
      if (destroyed) return;
      config = res?.data?.config || {};
      digest = res?.data?.digest || "";
      pendingMap = res?.data?.pending_map || {};
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  async function saveOption(payload, msg) {
    const res = await apiPut(`${guestBase(guest)}/config`, { digest, ...payload });
    config = res?.data?.config || config;
    digest = res?.data?.digest || digest;
    pendingMap = res?.data?.pending_map || {};
    showToast(msg, "ok");
    render();
  }

  function openBootOrderModal() {
    const bootable = Object.keys(config).filter(
      (k) => isQemuDiskKey(k) || /^net\d+$/.test(k) || /^hostpci\d+$/.test(k)
    );
    const curPs = PropString.parse(String(config.boot || ""));
    const curOrder = (curPs.get("order") || "")
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean);

    const items = [];
    for (const dev of curOrder) {
      items.push({ dev, enabled: true });
    }
    for (const dev of bootable) {
      if (!items.some((i) => i.dev === dev)) {
        items.push({ dev, enabled: false });
      }
    }

    openModal({
      title: `Boot Order — VM ${guest.vmid}`,
      subtitle: "Enable and reorder bootable disks, ISOs, and network interfaces",
      width: 500,
      renderBody: (bodyEl, modal) => {
        const listEl = el("div", { className: "form-stack" });
        const renderList = () => {
          clear(listEl);
          items.forEach((it, idx) => {
            listEl.appendChild(
              el(
                "div",
                { className: "boot-order-row" },
                el(
                  "label",
                  { className: "sf-checkbox-row", style: { paddingTop: "0" } },
                  el("input", {
                    type: "checkbox",
                    checked: it.enabled,
                    onChange: (ev) => {
                      it.enabled = ev.target.checked;
                    },
                  }),
                  el("span", { className: "mono", text: it.dev }),
                  el("span", { className: "muted", text: String(config[it.dev] || "").slice(0, 38) })
                ),
                el(
                  "div",
                  { className: "actions-row" },
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "↑",
                    disabled: idx === 0,
                    onClick: () => {
                      [items[idx - 1], items[idx]] = [items[idx], items[idx - 1]];
                      renderList();
                    },
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "↓",
                    disabled: idx === items.length - 1,
                    onClick: () => {
                      [items[idx + 1], items[idx]] = [items[idx], items[idx + 1]];
                      renderList();
                    },
                  })
                )
              )
            );
          });
        };
        renderList();
        bodyEl.appendChild(listEl);
        modal._getOrder = () => items.filter((i) => i.enabled).map((i) => i.dev).join(";");
      },
      actions: [
        { label: "Cancel", variant: "secondary" },
        {
          label: "Save Boot Order",
          variant: "primary",
          onClick: async (modal, btn) => {
            btn.disabled = true;
            try {
              const order = modal._getOrder();
              if (order) {
                await saveOption({ boot: `order=${order}` }, "Updated boot order");
              } else {
                await saveOption({ delete: "boot" }, "Cleared boot order override");
              }
              modal.close();
            } catch (err) {
              showToast(err.message, "err");
            } finally {
              btn.disabled = false;
            }
          },
        },
      ],
    });
  }

  function render() {
    clear(root);
    const opts = isQemu
      ? [
          {
            key: "name",
            label: "Name",
            display: config.name || guest.name || "—",
            edit: () =>
              openSchemaModal({
                title: "Edit VM Name",
                width: 420,
                schema: [{ name: "name", label: "VM Name", type: "text", required: true }],
                initialValues: { name: config.name || guest.name || "" },
                onSubmit: (v) => saveOption({ name: v.name.trim() }, "Updated VM name"),
              }),
          },
          {
            key: "onboot",
            label: "Start at boot",
            display: isTruthy(config.onboot) ? "Yes" : "No",
            edit: () =>
              openSchemaModal({
                title: "Start at Boot",
                width: 400,
                schema: [{ name: "onboot", label: "Start automatically when node boots", type: "checkbox", pveBool: true }],
                initialValues: { onboot: isTruthy(config.onboot) },
                onSubmit: (v) => saveOption({ onboot: v.onboot ? 1 : 0 }, "Updated Start at boot"),
              }),
          },
          {
            key: "startup",
            label: "Start/Shutdown Order",
            display: config.startup || "order=any",
            edit: () =>
              openSchemaModal({
                title: "Start / Shutdown Order",
                width: 460,
                schema: [
                  {
                    name: "startup",
                    label: "Startup Settings",
                    type: "propstring-group",
                    fields: [
                      { key: "order", label: "Order (number)", type: "number" },
                      { key: "up", label: "Startup delay (s)", type: "number" },
                      { key: "down", label: "Shutdown timeout (s)", type: "number" },
                    ],
                  },
                ],
                initialValues: { startup: config.startup || "" },
                onSubmit: (v) => saveOption({ startup: v.startup }, "Updated startup order"),
              }),
          },
          {
            key: "ostype",
            label: "OS Type",
            display: config.ostype || "l26",
            edit: () =>
              openSchemaModal({
                title: "OS Type",
                width: 420,
                schema: [
                  {
                    name: "ostype",
                    label: "Guest OS Type",
                    type: "select",
                    options: [
                      { value: "l26", label: "Linux 6.x - 2.6 Kernel (l26)" },
                      { value: "win11", label: "Windows 11 / 2022 / 2025 (win11)" },
                      { value: "win10", label: "Windows 10 / 2016 / 2019 (win10)" },
                      { value: "other", label: "Other (other)" },
                    ],
                  },
                ],
                initialValues: { ostype: config.ostype || "l26" },
                onSubmit: (v) => saveOption({ ostype: v.ostype }, "Updated OS Type"),
              }),
          },
          {
            key: "boot",
            label: "Boot Order",
            display: config.boot || "order=scsi0",
            edit: openBootOrderModal,
          },
          {
            key: "agent",
            label: "QEMU Guest Agent",
            display: config.agent ? String(config.agent) : "Disabled",
            edit: () =>
              openSchemaModal({
                title: "QEMU Guest Agent",
                width: 420,
                schema: [
                  { name: "enabled", label: "Use QEMU Guest Agent", type: "checkbox" },
                  { name: "fstrim", label: "Run guest-trim after clone/move", type: "checkbox" },
                ],
                initialValues: {
                  enabled: isTruthy(config.agent) || String(config.agent || "").includes("1"),
                  fstrim: String(config.agent || "").includes("fstrim_cloned_disks=1"),
                },
                onSubmit: (v) =>
                  saveOption(
                    {
                      agent: v.enabled
                        ? `enabled=1,fstrim_cloned_disks=${v.fstrim ? 1 : 0}`
                        : "0",
                    },
                    "Updated QEMU Guest Agent"
                  ),
              }),
          },
          {
            key: "protection",
            label: "Protection",
            display: isTruthy(config.protection) ? "Enabled (Protected from removal)" : "No",
            badgeVariant: isTruthy(config.protection) ? "warn" : "",
            edit: () =>
              openSchemaModal({
                title: "Protection Mode",
                subtitle: "Prevents accidental guest destruction and disk removal",
                width: 420,
                schema: [
                  {
                    name: "protection",
                    label: "Enable Protection Guard",
                    type: "checkbox",
                    pveBool: true,
                  },
                ],
                initialValues: { protection: isTruthy(config.protection) },
                onSubmit: (v) => saveOption({ protection: v.protection ? 1 : 0 }, "Updated Protection mode"),
              }),
          },
        ]
      : [
          {
            key: "hostname",
            label: "Hostname",
            display: config.hostname || guest.name || "—",
            edit: () =>
              openSchemaModal({
                title: "Edit Hostname",
                width: 420,
                schema: [{ name: "hostname", label: "Hostname", type: "text", required: true }],
                initialValues: { hostname: config.hostname || guest.name || "" },
                onSubmit: (v) => saveOption({ hostname: v.hostname.trim() }, "Updated hostname"),
              }),
          },
          {
            key: "onboot",
            label: "Start at boot",
            display: isTruthy(config.onboot) ? "Yes" : "No",
            edit: () =>
              openSchemaModal({
                title: "Start at Boot",
                width: 400,
                schema: [{ name: "onboot", label: "Start automatically when node boots", type: "checkbox", pveBool: true }],
                initialValues: { onboot: isTruthy(config.onboot) },
                onSubmit: (v) => saveOption({ onboot: v.onboot ? 1 : 0 }, "Updated Start at boot"),
              }),
          },
          {
            key: "ostype",
            label: "OS Type",
            display: config.ostype || "debian",
            edit: null,
          },
          {
            key: "arch",
            label: "Architecture",
            display: config.arch || "amd64",
            edit: null,
          },
          {
            key: "unprivileged",
            label: "Unprivileged Container",
            display: isTruthy(config.unprivileged) ? "Yes (Unprivileged)" : "No (Privileged)",
            badgeVariant: isTruthy(config.unprivileged) ? "ok" : "warn",
            edit: null,
          },
          {
            key: "features",
            label: "Features",
            display: config.features || "none",
            edit: () => {
              const ps = PropString.parse(String(config.features || ""));
              openSchemaModal({
                title: "Container Features",
                width: 440,
                schema: [
                  { name: "nesting", label: "Nesting (systemd / Docker)", type: "checkbox" },
                  { name: "keyctl", label: "keyctl (unprivileged only)", type: "checkbox" },
                  { name: "fuse", label: "FUSE", type: "checkbox" },
                ],
                initialValues: {
                  nesting: ps.get("nesting") === "1",
                  keyctl: ps.get("keyctl") === "1",
                  fuse: ps.get("fuse") === "1",
                },
                onSubmit: (v) => {
                  const next = PropString.parse(String(config.features || ""));
                  if (v.nesting) next.set("nesting", "1");
                  else next.remove("nesting");
                  if (v.keyctl) next.set("keyctl", "1");
                  else next.remove("keyctl");
                  if (v.fuse) next.set("fuse", "1");
                  else next.remove("fuse");
                  return saveOption({ features: next.toString() }, "Updated container features");
                },
              });
            },
          },
          {
            key: "protection",
            label: "Protection",
            display: isTruthy(config.protection) ? "Enabled (Protected from removal)" : "No",
            badgeVariant: isTruthy(config.protection) ? "warn" : "",
            edit: () =>
              openSchemaModal({
                title: "Protection Mode",
                width: 420,
                schema: [{ name: "protection", label: "Enable Protection Guard", type: "checkbox", pveBool: true }],
                initialValues: { protection: isTruthy(config.protection) },
                onSubmit: (v) => saveOption({ protection: v.protection ? 1 : 0 }, "Updated Protection mode"),
              }),
          },
        ];

    const tbl = el("table", { className: "dt-table" });
    tbl.appendChild(
      el("thead", {}, el("tr", {}, el("th", { text: "Option" }), el("th", { text: "Value" }), el("th", { text: "Action" })))
    );
    const tbody = el("tbody");
    for (const o of opts) {
      const pEntry = pendingMap[o.key];
      const hasPending = Boolean(pEntry && (pEntry.pending !== undefined || isTruthy(pEntry.delete)));
      const valCell = el(
        "td",
        { className: "mono" },
        o.badgeVariant ? badge(o.display, o.badgeVariant) : el("div", { text: o.display })
      );
      if (hasPending) {
        valCell.appendChild(
          el(
            "div",
            { style: { marginTop: "4px" } },
            badge(
              isTruthy(pEntry.delete)
                ? "Pending Removal on Reboot"
                : `Pending Reboot → ${pEntry.pending}`,
              "warn"
            )
          )
        );
      }
      const actRow = el("div", { className: "actions-row" });
      if (o.edit) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Edit",
            onClick: o.edit,
          })
        );
      } else {
        actRow.appendChild(badge("Read-only"));
      }
      if (hasPending) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Revert",
            onClick: async () => {
              const ok = await confirmModal({
                title: `Revert Pending '${o.key}'`,
                message: `Discard staged pending change for '${o.key}'?`,
                confirmLabel: "Revert",
                danger: true,
              });
              if (!ok) return;
              try {
                const res = await apiPost(`${guestBase(guest)}/pending/revert`, {
                  keys: [o.key],
                  digest,
                });
                config = res?.data?.config || config;
                digest = res?.data?.digest || digest;
                pendingMap = res?.data?.pending_map || {};
                showToast(`Reverted pending '${o.key}'`, "ok");
                render();
              } catch (err) {
                showToast(`Revert failed: ${err.message}`, "err");
              }
            },
          })
        );
      }
      tbody.appendChild(
        el(
          "tr",
          { className: hasPending ? "kv-row-pending" : "" },
          el("td", {}, el("strong", { text: o.label }), el("div", { className: "muted mono", text: o.key })),
          valCell,
          el("td", {}, actRow)
        )
      );
    }
    tbl.appendChild(tbody);

    root.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el(
            "div",
            { className: "actions-row" },
            el("h3", { className: "card-title", text: "Guest Options" }),
            digest ? badge(`SHA1: ${digest.slice(0, 10)}...`) : null
          ),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { guestOpenTimemachine: "options" },
            text: "⏱ Time-Machine",
            onClick: () =>
              openTimeMachineModal({
                scope: "guest",
                resourceId: String(guest.vmid),
                resourceLabel: `${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`,
                onRestored: () => refresh(true),
              }),
          })
        ),
        tbl
      )
    );
  }

  refresh();
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

/* ============================================================================
 * 5. SNAPSHOTS TAB (Wave 2 U2: Git-Style Interactive Snapshot DAG + Rollback)
 * ============================================================================ */
function mountSnapshotsTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  const isQemu = guest.type === "qemu";
  let snapList = [];
  let activeDagView = null;

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  function flattenTreeFallback(nodes, out = []) {
    for (const n of nodes || []) {
      out.push(n);
      if (Array.isArray(n.children) && n.children.length > 0) {
        flattenTreeFallback(n.children, out);
      }
    }
    return out;
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const url = `${guestBase(guest)}/snapshots`;
    if (snapList.length === 0 && !peekApiCache(url).hit) {
      clear(root);
      root.appendChild(skeletonTable({ rows: 4, cols: 5 }));
    }
    try {
      const res = await apiGetSwr(url, { freshMs: 3000, force, signal: abortCtrl.signal });
      if (destroyed) return;
      snapList = Array.isArray(res?.data?.snapshots)
        ? res.data.snapshots
        : flattenTreeFallback(res?.data?.tree || []);
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  function openTakeSnapshotModal() {
    const canRam = isQemu && guest.status === "running";
    openSchemaModal({
      title: `Take Snapshot — ${guest.type.toUpperCase()} ${guest.vmid}`,
      subtitle: canRam
        ? "Guest is running — optionally include live RAM state (vmstate)"
        : "Captures current disk & configuration state",
      width: 480,
      schema: [
        {
          name: "snapname",
          label: "Snapshot Name",
          type: "text",
          required: true,
          placeholder: "pre-upgrade",
          help: "Must start with a letter; letters, digits, hyphens, underscores only.",
        },
        ...(canRam
          ? [{ name: "vmstate", label: "Include RAM (live state snapshot)", type: "checkbox", default: true }]
          : []),
        {
          name: "description",
          label: "Description",
          type: "textarea",
          rows: 3,
          placeholder: "Reason for snapshot...",
        },
      ],
      initialValues: { vmstate: canRam },
      submitLabel: "Take Snapshot",
      onSubmit: async (vals) => {
        const res = await apiPost(`${guestBase(guest)}/snapshots`, {
          snapname: vals.snapname.trim(),
          description: vals.description || "",
          vmstate: Boolean(vals.vmstate),
        });
        showToast(`Created snapshot '${vals.snapname.trim()}'`, "ok");
        const upid = res?.data;
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        await refresh(true);
      },
    });
  }

  async function handleRollback(node) {
    const ok = await confirmModal({
      title: `Rollback to Snapshot '${node.name}'`,
      message: `Discard current state of ${guest.type.toUpperCase()} ${guest.vmid} and revert to snapshot '${node.name}'?`,
      confirmLabel: "Rollback Now",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await apiPost(
        `${guestBase(guest)}/snapshots/${encodeURIComponent(node.name)}/rollback`,
        {}
      );
      showToast(`Rolled back ${guest.vmid} to '${node.name}'`, "ok");
      const upid = res?.data;
      if (typeof upid === "string" && upid.startsWith("UPID:")) {
        openTaskInDrawer(upid);
      }
      await refresh(true);
    } catch (err) {
      showToast(`Rollback failed: ${err.message}`, "err");
    }
  }

  async function handleViewConfig(node) {
    try {
      const res = await apiGet(
        `${guestBase(guest)}/snapshots/${encodeURIComponent(node.name)}/config`
      );
      const cfgObj = res?.data || {};
      openModal({
        title: `Snapshot Config — ${node.name}`,
        subtitle: `${guest.type.toUpperCase()} ${guest.vmid} on ${guest.node}`,
        width: 600,
        renderBody: (bodyEl) => {
          const kv = el("table", { className: "kv-table" });
          const entries = Object.entries(cfgObj).sort(([a], [b]) => a.localeCompare(b));
          if (entries.length === 0) {
            bodyEl.appendChild(
              el("div", { className: "muted", text: "No snapshot configuration keys returned." })
            );
            return;
          }
          for (const [k, v] of entries) {
            kv.appendChild(
              el(
                "tr",
                {},
                el("th", { className: "mono", text: k }),
                el("td", { className: "mono", text: String(v ?? "") })
              )
            );
          }
          bodyEl.appendChild(kv);
        },
        actions: [{ label: "Close", variant: "secondary" }],
      });
    } catch (err) {
      showToast(`Failed to load snapshot config: ${err.message}`, "err");
    }
  }

  function handleEdit(node) {
    openSchemaModal({
      title: `Edit Snapshot '${node.name}'`,
      width: 460,
      schema: [{ name: "description", label: "Description", type: "textarea", rows: 3 }],
      initialValues: { description: node.description || "" },
      submitLabel: "Save Description",
      onSubmit: async (vals) => {
        await apiPut(`${guestBase(guest)}/snapshots/${encodeURIComponent(node.name)}/config`, {
          description: vals.description || "",
        });
        showToast(`Updated description for '${node.name}'`, "ok");
        await refresh(true);
      },
    });
  }

  async function handleDelete(node) {
    const ok = await confirmModal({
      title: `Delete Snapshot '${node.name}'`,
      message: `Permanently delete snapshot '${node.name}'? Child snapshots will be reparented automatically.`,
      confirmLabel: "Delete Snapshot",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await apiDelete(
        `${guestBase(guest)}/snapshots/${encodeURIComponent(node.name)}`
      );
      showToast(`Deleted snapshot '${node.name}'`, "warn");
      const upid = res?.data;
      if (typeof upid === "string" && upid.startsWith("UPID:")) {
        openTaskInDrawer(upid);
      }
      await refresh(true);
    } catch (err) {
      showToast(`Delete failed: ${err.message}`, "err");
    }
  }

  function render() {
    if (activeDagView) {
      activeDagView.destroy();
      activeDagView = null;
    }
    clear(root);

    activeDagView = createSnapshotDagView({
      guest,
      snapshots: snapList,
      onTakeSnapshot: openTakeSnapshotModal,
      onRollback: handleRollback,
      onViewConfig: handleViewConfig,
      onEdit: handleEdit,
      onDelete: handleDelete,
    });

    const dagMeta = activeDagView.layout;
    const card = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", { className: "card-title", text: "Snapshot Commit Graph" }),
          badge(`${dagMeta.snapshotCount} snapshot(s)`),
          dagMeta.branchCount > 0
            ? badge(`${dagMeta.branchCount + 1} branches`, "info")
            : null
        ),
        el(
          "div",
          { className: "actions-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Refresh",
            onClick: () => refresh(true),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "+ Take Snapshot",
            onClick: () => openTakeSnapshotModal(),
          })
        )
      ),
      activeDagView.element
    );

    root.appendChild(card);
  }

  refresh();
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
      if (activeDagView) {
        activeDagView.destroy();
        activeDagView = null;
      }
    },
  };
}

/* ============================================================================
 * 6. RAW CONFIG TAB (key: value Proxmox .conf Editor with SHA1 digest lock)
 * ============================================================================ */
function mountRawConfigTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  let config = {};
  let digest = "";
  let pendingList = [];

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  function configToRawText(cfg) {
    return Object.entries(cfg)
      .filter(([k]) => k !== "digest" && k !== "sshkeys_decoded")
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}: ${String(v).replace(/\n/g, "\\n")}`)
      .join("\n");
  }

  function parseRawText(raw) {
    const parsed = {};
    const lines = String(raw || "").replace(/\r\n/g, "\n").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;
      const colon = line.indexOf(":");
      if (colon <= 0) {
        throw new Error(`Line ${i + 1}: expected 'key: value' syntax`);
      }
      const key = line.slice(0, colon).trim();
      const val = line.slice(colon + 1).trim().replace(/\\n/g, "\n");
      if (!/^[a-zA-Z0-9_-]+$/.test(key)) {
        throw new Error(`Line ${i + 1}: invalid config key '${key}'`);
      }
      parsed[key] = val;
    }
    return parsed;
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const url = `${guestBase(guest)}/config`;
    if (!digest && !peekApiCache(url).hit) {
      clear(root);
      root.appendChild(skeletonBlock({ lines: 6 }));
    }
    try {
      const res = await apiGetSwr(url, { freshMs: 3000, force, signal: abortCtrl.signal });
      if (destroyed) return;
      config = res?.data?.config || {};
      digest = res?.data?.digest || "";
      pendingList = res?.data?.pending || [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  function render() {
    clear(root);
    const errorBanner = el("div", { className: "notice error", hidden: true });
    const textarea = el("textarea", {
      className: "raw-editor mono",
      rows: 18,
      spellcheck: false,
      value: configToRawText(config),
    });

    const applyBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      text: "Apply Raw Config",
      onClick: async () => {
        errorBanner.hidden = true;
        applyBtn.disabled = true;
        try {
          const nextMap = parseRawText(textarea.value);
          const updates = {};
          const deletes = [];

          for (const [k, v] of Object.entries(nextMap)) {
            if (k === "cipassword" && v === "**********") continue;
            if (String(config[k] ?? "") !== String(v)) {
              updates[k] = v;
            }
          }
          for (const k of Object.keys(config)) {
            if (k === "digest" || k === "sshkeys_decoded") continue;
            if (!(k in nextMap)) {
              deletes.push(k);
            }
          }
          if (Object.keys(updates).length === 0 && deletes.length === 0) {
            showToast("No raw configuration changes detected", "info");
            return;
          }
          if (deletes.length > 0) {
            const ok = await confirmModal({
              title: "Confirm Raw Config Key Removal",
              message: `Applying these raw edits will delete ${deletes.length} configuration key(s): ${deletes.join(", ")}. Continue?`,
              confirmLabel: "Apply & Delete Keys",
              danger: true,
            });
            if (!ok) return;
          }

          const res = await apiPut(`${guestBase(guest)}/config`, {
            digest,
            updates,
            delete: deletes,
          });
          config = res?.data?.config || config;
          digest = res?.data?.digest || digest;
          pendingList = res?.data?.pending || [];
          showToast("Applied raw configuration changes", "ok");
          render();
        } catch (err) {
          errorBanner.textContent =
            err.status === 409
              ? `${err.message} — Click Reload to fetch the latest digest.`
              : err.message;
          errorBanner.hidden = false;
        } finally {
          applyBtn.disabled = false;
        }
      },
    });

    const card = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", { className: "card-title", text: `Raw Configuration (${guest.type}/${guest.vmid}.conf)` }),
          digest ? badge(`digest: ${digest.slice(0, 12)}...`) : null
        ),
        el(
          "div",
          { className: "actions-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Reload",
            onClick: () => refresh(),
          }),
          applyBtn
        )
      ),
      errorBanner,
      textarea
    );

    if (pendingList.length > 0) {
      const pendingLines = pendingList
        .map((p) => (p.delete ? `delete: ${p.key}` : `${p.key}: ${p.pending}`))
        .join("\n");
      card.appendChild(
        el(
          "div",
          { style: { marginTop: "12px" } },
          el("div", { className: "sf-label", text: "[PENDING] (read-only preview — use Hardware tab to revert)" }),
          el("pre", { className: "md-code-block", text: pendingLines })
        )
      );
    }

    root.appendChild(card);
  }

  refresh();
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

/* ============================================================================
 * 7. GUEST REPLICATION TAB (Per-Guest ZFS Replication Schedules)
 * ============================================================================ */
function mountReplicationTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  let jobs = [];

  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  function openReplModal(existing = null) {
    const peerNodes = getNodes().filter((n) => n.node !== guest.node);
    const usedNums = new Set(
      jobs.map((j) => Number(String(j.id || "").split("-")[1])).filter(Number.isFinite)
    );
    let nextNum = 0;
    while (usedNums.has(nextNum)) nextNum += 1;

    openSchemaModal({
      title: existing
        ? `Edit Replication Job: ${existing.id}`
        : `Add ZFS Replication — ${guest.type.toUpperCase()} ${guest.vmid}`,
      subtitle: `Source node: ${guest.node}`,
      submitLabel: existing ? "Save Replication Job" : "Create Replication Job",
      width: 540,
      schema: [
        ...(existing
          ? []
          : [
              {
                name: "target",
                label: "Target Node",
                type: "select",
                required: true,
                options: (peerNodes.length ? peerNodes : getNodes()).map((n) => ({
                  value: n.node,
                  label: n.node,
                })),
              },
            ]),
        {
          name: "schedule",
          label: "Schedule",
          type: "text",
          required: true,
          default: "*/15",
          placeholder: "*/15 or */30 or 02:00",
        },
        { name: "rate", label: "Rate Limit (MB/s, optional)", type: "number", min: 1, max: 10000 },
        { name: "comment", label: "Comment", type: "text", placeholder: "DR replication" },
        {
          name: "disable",
          label: "Disable",
          type: "checkbox",
          checkboxLabel: "Disable this replication job",
          default: false,
        },
      ],
      initialValues: existing
        ? {
            schedule: existing.schedule || "*/15",
            rate: existing.rate ?? "",
            comment: existing.comment || "",
            disable: isTruthy(existing.disable),
          }
        : {
            target: peerNodes[0]?.node || getNodes()[0]?.node || "pve-02",
            schedule: "*/15",
            rate: "",
            comment: "",
            disable: false,
          },
      onSubmit: async (vals) => {
        const body = {
          schedule: vals.schedule.trim(),
          rate: vals.rate === "" || vals.rate === undefined ? undefined : Number(vals.rate),
          comment: vals.comment ?? "",
          disable: Boolean(vals.disable),
        };
        if (existing) {
          await apiPut(`/api/cluster/replication/${encodeURIComponent(existing.id)}`, {
            ...body,
            digest: existing.digest,
          });
          showToast(`Replication job '${existing.id}' updated`, "ok");
        } else {
          const jobId = `${guest.vmid}-${nextNum}`;
          await apiPost("/api/cluster/replication", {
            id: jobId,
            target: vals.target,
            ...body,
          });
          showToast(`Replication job '${jobId}' created`, "ok");
        }
        await refresh();
      },
    });
  }

  function render() {
    clear(root);
    root.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("h3", {
            className: "card-title",
            text: `ZFS Replication Schedules (${guest.type.toUpperCase()} ${guest.vmid})`,
          }),
          badge(`${jobs.length} job(s)`)
        ),
        createDataTable({
          rows: jobs,
          rowKey: (j) => j.id,
          selectable: true,
          searchPlaceholder: "Filter replication jobs...",
          emptyText: `No ZFS replication jobs configured for ${guest.type.toUpperCase()} ${guest.vmid}.`,
          toolbarActions: [
            { label: "+ Add Replication", variant: "primary", onClick: () => openReplModal(null) },
            {
              label: "Run Now",
              variant: "primary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const job = sel[0];
                if (!job) return;
                try {
                  const res = await apiPost(
                    `/api/cluster/replication/${encodeURIComponent(job.id)}/run`,
                    {}
                  );
                  showToast(`ZFS replication '${job.id}' triggered`, "ok");
                  const upid = res?.data?.upid;
                  if (typeof upid === "string" && upid.startsWith("UPID:")) {
                    openTaskInDrawer(upid);
                  }
                  await refresh();
                } catch (err) {
                  showToast(`Replication failed: ${err.message}`, "err");
                }
              },
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openReplModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const job = sel[0];
                if (!job) return;
                const ok = await confirmModal({
                  title: `Delete Replication '${job.id}'`,
                  message: `Remove ZFS replication job '${job.id}' (${job.source} -> ${job.target})?`,
                  confirmLabel: "Delete",
                  danger: true,
                });
                if (!ok) return;
                try {
                  await apiDelete(`/api/cluster/replication/${encodeURIComponent(job.id)}`);
                  showToast(`Replication job '${job.id}' deleted`, "ok");
                  await refresh();
                } catch (err) {
                  showToast(`Delete failed: ${err.message}`, "err");
                }
              },
            },
            { label: "Refresh", variant: "secondary", onClick: () => refresh() },
          ],
          columns: [
            { key: "id", label: "Job ID", mono: true },
            { key: "source", label: "Source", mono: true },
            { key: "target", label: "Target", mono: true },
            { key: "schedule", label: "Schedule", mono: true },
            {
              key: "rate",
              label: "Rate Limit",
              mono: true,
              render: (j) => (j.rate ? `${j.rate} MB/s` : "Unlimited"),
            },
            {
              key: "last_sync",
              label: "Last Sync",
              mono: true,
              render: (j) => formatTimestamp(j.last_sync),
            },
            {
              key: "disable",
              label: "Status",
              render: (j) => (isTruthy(j.disable) ? badge("Disabled", "warn") : badge("Active", "ok")),
            },
            { key: "comment", label: "Comment", render: (j) => j.comment || "—" },
          ],
        }).element
      )
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (jobs.length === 0 && !peekApiCache("/api/cluster/replication").hit) {
      clear(root);
      root.appendChild(skeletonTable({ rows: 4, cols: 7 }));
    }
    try {
      const res = await apiGetSwr("/api/cluster/replication", {
        freshMs: 4000,
        force,
        signal: abortCtrl.signal,
      });
      if (destroyed) return;
      jobs = (res?.data || []).filter((j) => Number(j.guest) === Number(guest.vmid));
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(root);
      root.appendChild(makeErrorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

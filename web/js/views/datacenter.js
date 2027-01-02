/**
 * Phase 7: Datacenter Administration Views
 * - Overview & Top-10 CPU / RAM / I/O Guest Consumers
 * - Bulk Guest Operations (Start, Shutdown, Stop, Migrate, Snapshot, Backup, Tag Assignment)
 * - Storage Plugin CRUD (dir, lvm, lvmthin, zfspool, nfs, cifs, pbs, rbd, cephfs, iscsi; hides glusterfs on PVE >= 9)
 * - Backup Jobs & ZFS Replication Scheduler CRUD + Retention + Run Now
 * - High Availability (Status, Resources, Groups, Affinity Rules, Node Maintenance on PVE >= 9.3)
 * - SDN (Zones, VNets, Subnets/IPAM, Controllers + Pending Staging & Apply/Revert)
 * - Firewall (Options with Anti-Lockout Guard warning/override flow, Rules, Security Groups, Aliases, IPSets)
 * - Access Control (Users, API Tokens with 1-time secret modal, Groups, Pools, Roles, ACLs, Realms, 2FA/TOTP)
 * - Notifications (SMTP/Gotify/Webhook + Matchers, capability-gated PVE 8.1+) & Datacenter ACME
 *
 * 100% XSS-safe pure DOM builders — ZERO innerHTML usage.
 */

import {
  apiDelete,
  apiGet,
  apiGetSwr,
  apiPost,
  apiPut,
  getActiveClusterId,
  getCsrfToken,
  isAbortError,
  peekApiCache,
} from "../lib/api.js";
import { createAdvisorInsightsCard, createAdvisorSummaryBanner } from "../lib/advisor.js";
import { t } from "../lib/i18n.js";
import { formatSelfTelemetrySummary, resolveBrandTitle } from "../lib/prefs.js";
import { renderPbsProtectionBadge } from "./storage.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatPct,
  formatRate,
  formatTimestamp,
  formatUptime,
  skeletonBlock,
  skeletonTable,
  statusBadge,
} from "../lib/dom.js";
import {
  consumeFirewallRuleHighlight,
  getClusterSummary,
  getGuests,
  getNodes,
  getState,
  getStorages,
  openTaskInDrawer,
  parseFlexBool,
  selectResource,
  setActiveTab,
  setCheckedResources,
} from "../lib/store.js";
import { createDataTable } from "../ui/data-table.js";
import { createFirewallPacketTracer } from "../ui/firewall-sim.js";
import { mountFleetGalaxyView } from "../ui/fleet-switcher.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { renderMcpTokensTable } from "../ui/mcp-tokens.js";
import { createPrism3dView } from "../ui/prism-3d.js";
import { openSchemaModal } from "../ui/schema-form.js";
import { createTopologyMapView } from "../ui/topology-map.js";
import { openTimeMachineModal } from "../ui/time-machine.js";
import { mountBlueprintsStudio } from "./blueprints.js";

function enc(s) {
  return encodeURIComponent(String(s ?? ""));
}

export function progressVariant(ratio) {
  const r = Math.max(0, Number(ratio) || 0);
  if (r >= 0.9) return "err";
  if (r >= 0.7) return "warn";
  return "ok";
}

/**
 * Inverted health semantics for Quorum & Nodes KPI:
 * - Standalone single-node online (1/1) => green ('ok', 100%, '1/1 Quorate (Standalone)')
 * - Full online (100%) AND quorate => green ('ok', 100%)
 * - Quorate but partial (<100%) => amber ('warn', proportional)
 * - Not quorate or zero nodes => red ('err', proportional)
 */
export function computeQuorumHealth(onlineNodes, totalNodes, quorate, standalone = false) {
  const total = Math.max(0, Number(totalNodes) || 0);
  const online = Math.max(0, Math.min(total, Number(onlineNodes) || 0));
  const isQuorate = parseFlexBool(quorate) === true;
  const isStandalone = parseFlexBool(standalone) === true;
  const ratio = total > 0 ? online / total : 0;
  const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
  if (isStandalone) {
    if (isQuorate && total === 1 && online === 1) {
      return {
        variant: "ok",
        ratio: 1,
        pct: 100,
        standalone: true,
        label: "1/1 Quorate (Standalone)",
      };
    }
    return {
      variant: "err",
      ratio,
      pct,
      standalone: true,
      label: `${online}/${total} Offline (Standalone)`,
    };
  }
  if (!isQuorate || total === 0) {
    return { variant: "err", ratio, pct };
  }
  if (online >= total) {
    return { variant: "ok", ratio: 1, pct: 100 };
  }
  return { variant: "warn", ratio, pct };
}

/**
 * Inverted health semantics for Running Guests KPI:
 * - All guests running (100%) => green ('ok', 100%)
 * - Partial running (>0 and <total) => amber ('warn', proportional)
 * - None running (0/total or 0 total) => red ('err', 0%)
 */
export function computeGuestsHealth(runningGuests, totalGuests) {
  const total = Math.max(0, Number(totalGuests) || 0);
  const running = Math.max(0, Math.min(total, Number(runningGuests) || 0));
  const ratio = total > 0 ? running / total : 0;
  const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
  if (total === 0 || running <= 0) {
    return { variant: "err", ratio: 0, pct: 0 };
  }
  if (running >= total) {
    return { variant: "ok", ratio: 1, pct: 100 };
  }
  return { variant: "warn", ratio, pct };
}

function isTruthy(v) {
  return v === true || v === 1 || v === "1" || v === "true" || v === "on";
}

function maybeOpenUpid(upid, message) {
  if (typeof upid === "string" && upid.startsWith("UPID:")) {
    openTaskInDrawer(upid);
  }
  if (message) {
    showToast(message, "ok");
  }
}

function buildSubTabs(items, activeId, onChange) {
  const row = el("div", { className: "dc-subtabs", role: "tablist" });
  for (const item of items) {
    row.appendChild(
      el("button", {
        type: "button",
        role: "tab",
        className: `btn btn-sm ${item.id === activeId ? "btn-primary" : "btn-secondary"}`,
        "aria-selected": String(item.id === activeId),
        text: item.label,
        onClick: () => onChange(item.id),
      })
    );
  }
  return row;
}

function buildKpi(label, value, sub = "", ratio = null) {
  const card = el(
    "div",
    { className: "kpi-card" },
    el("div", { className: "kpi-label", text: label }),
    el("div", { className: "kpi-value", text: value }),
    el("div", { className: "kpi-sub", text: sub || "" })
  );
  if (ratio !== null && ratio !== undefined) {
    const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
    const variant = progressVariant(ratio);
    card.dataset.health = variant;
    card.appendChild(
      el(
        "div",
        { className: "kpi-progress progress-track", dataset: { health: variant } },
        el("div", {
          className: `progress-fill ${variant}`,
          dataset: { health: variant },
          style: { width: `${pct}%` },
        })
      )
    );
  }
  return card;
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through
    }
  }
  const ta = el("textarea", {
    value: text,
    style: { position: "fixed", opacity: "0", left: "-9999px" },
  });
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

// =============================================================================
// 1. Datacenter Overview & Top-10 CPU / RAM / I/O Guest Consumers
// =============================================================================

function mountOverviewTab(container) {
  let destroyed = false;
  let activeHogMetric = "cpu";
  let overviewData = null;
  let abortCtrl = null;

  function clampPct(ratio) {
    return Math.max(0, Math.min(100, Math.round((Number(ratio) || 0) * 100)));
  }

  function makeLiveKpi(kpiKey, label) {
    const valEl = el("div", { className: "kpi-value", text: "—" });
    const subEl = el("div", { className: "kpi-sub", text: "" });
    const fillEl = el("div", {
      className: "progress-fill ok",
      dataset: { health: "ok" },
      style: { width: "0%" },
    });
    const trackEl = el(
      "div",
      { className: "kpi-progress progress-track", dataset: { health: "ok" } },
      fillEl
    );
    const card = el(
      "div",
      { className: "kpi-card", dataset: { kpi: kpiKey, health: "ok" } },
      el("div", { className: "kpi-label", text: label }),
      valEl,
      subEl,
      trackEl
    );
    let lastVal = "";
    let lastSub = "";
    let lastBarSig = "";
    return {
      element: card,
      set(val, sub, { pct = 0, variant = "ok" } = {}) {
        if (lastVal !== val) {
          valEl.textContent = val;
          valEl.title = val;
          lastVal = val;
        }
        if (lastSub !== sub) {
          subEl.textContent = sub;
          subEl.title = sub;
          lastSub = sub;
        }
        const safePct = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
        const safeVar = variant === "err" || variant === "warn" ? variant : "ok";
        const sig = `${safePct}|${safeVar}`;
        if (lastBarSig !== sig) {
          fillEl.style.width = `${safePct}%`;
          fillEl.className = `progress-fill ${safeVar}`;
          fillEl.dataset.health = safeVar;
          trackEl.dataset.health = safeVar;
          card.dataset.health = safeVar;
          lastBarSig = sig;
        }
      },
    };
  }

  const quorumKpi = makeLiveKpi("quorum", "Quorum & Nodes");
  const cpuKpi = makeLiveKpi("cpu", "Cluster CPU");
  const memKpi = makeLiveKpi("memory", "Cluster Memory");
  const diskKpi = makeLiveKpi("storage", "Cluster Storage");
  const guestsKpi = makeLiveKpi("guests", "Running Guests");

  const kpiSlot = el(
    "div",
    { className: "kpi-grid dc-kpi-grid" },
    quorumKpi.element,
    cpuKpi.element,
    memKpi.element,
    diskKpi.element,
    guestsKpi.element
  );
  const advisorBanner = createAdvisorSummaryBanner({
    scope: "cluster",
    onOpenAll: () => setActiveTab("advisor"),
  });
  const nodesSlot = el("div", { className: "dc-nodes-grid dc-summary-nodes" });
  const nodeCardsMap = new Map(); // nodeName -> { card, badgeEl, detailEl, lastStatus, lastCls, lastDetail }
  const hogsHeader = el("div", { className: "card-header" });
  const hogsBody = el("div");
  const hogsCard = el(
    "div",
    { className: "card top-consumers-card dc-summary-hogs" },
    hogsHeader,
    hogsBody
  );

  const summaryWrap = el(
    "div",
    { className: "dc-summary" },
    kpiSlot,
    advisorBanner.element,
    nodesSlot,
    hogsCard
  );

  clear(container);
  container.append(summaryWrap);

  function renderSummaryCards() {
    const summary = getClusterSummary();
    const totals = overviewData?.totals;
    const quorum = overviewData?.quorum;
    const quorate = quorum ? parseFlexBool(quorum.quorate) === true : Boolean(summary.quorate);
    const standalone =
      quorum && quorum.standalone !== undefined
        ? parseFlexBool(quorum.standalone) === true
        : Boolean(summary.standalone);
    const onlineNodes = quorum ? quorum.online_nodes : summary.onlineNodes;
    const totalNodes = quorum ? quorum.total_nodes : summary.totalNodes;
    const cpuRatio = totals ? totals.cpu_ratio : summary.cpuRatio;
    const maxCpu = totals ? totals.maxcpu : summary.totalMaxCpu;
    const memUsed = totals ? totals.mem_used : summary.memUsed;
    const memTotal = totals ? totals.mem_total : summary.memTotal;
    const memRatio = totals ? totals.mem_ratio : summary.memRatio;
    const diskUsed = totals ? totals.disk_used : summary.diskUsed;
    const diskTotal = totals ? totals.disk_total : summary.diskTotal;
    const diskRatio = totals ? totals.disk_ratio : summary.diskRatio;
    const runVms = totals ? totals.running_vms : summary.runningVms;
    const totVms = totals ? totals.total_vms : summary.totalVms;
    const runCts = totals ? totals.running_cts : summary.runningCts;
    const totCts = totals ? totals.total_cts : summary.totalCts;

    const quorumHealth = computeQuorumHealth(onlineNodes, totalNodes, quorate, standalone);
    const quorumSub = standalone
      ? quorate
        ? "1/1 Quorate (Standalone)"
        : "0/1 Offline (Standalone)"
      : quorate
        ? "Cluster quorate"
        : "Quorum degraded";
    quorumKpi.set(`${onlineNodes} / ${totalNodes}`, quorumSub, quorumHealth);
    cpuKpi.set(formatPct(cpuRatio), `${maxCpu} total vCPUs`, {
      pct: clampPct(cpuRatio),
      variant: progressVariant(cpuRatio),
    });
    memKpi.set(
      formatPct(memRatio),
      `${formatBytes(memUsed)} / ${formatBytes(memTotal)}`,
      {
        pct: clampPct(memRatio),
        variant: progressVariant(memRatio),
      }
    );
    diskKpi.set(
      formatPct(diskRatio),
      `${formatBytes(diskUsed)} / ${formatBytes(diskTotal)}`,
      {
        pct: clampPct(diskRatio),
        variant: progressVariant(diskRatio),
      }
    );
    const guestsHealth = computeGuestsHealth(runVms + runCts, totVms + totCts);
    guestsKpi.set(
      `${runVms + runCts} / ${totVms + totCts}`,
      `${runVms}/${totVms} VMs · ${runCts}/${totCts} LXCs`,
      guestsHealth
    );

    const nodes = getNodes();
    const activeNames = new Set(nodes.map((n) => n.node));
    for (const [name, rec] of nodeCardsMap.entries()) {
      if (!activeNames.has(name)) {
        if (rec.card.parentNode === nodesSlot) nodesSlot.removeChild(rec.card);
        nodeCardsMap.delete(name);
      }
    }
    nodes.forEach((n, idx) => {
      const nMemRatio = n.maxmem ? n.mem / n.maxmem : 0;
      const statusText = n.status || "online";
      const badgeCls = statusText === "online" ? "badge badge-ok" : "badge badge-err";
      const detailText = `CPU ${formatPct(n.cpu)} (${n.maxcpu} cores) · RAM ${formatBytes(n.mem)} / ${formatBytes(n.maxmem)} (${formatPct(nMemRatio)}) · Up ${formatUptime(n.uptime)}`;
      let rec = nodeCardsMap.get(n.node);
      if (!rec) {
        const badgeEl = el("span", { className: badgeCls, text: statusText });
        const detailEl = el("div", {
          className: "muted mono dc-node-detail",
          text: detailText,
          title: detailText,
        });
        const card = el(
          "div",
          {
            className: "card dc-node-card",
            tabIndex: 0,
            style: { cursor: "pointer" },
            onClick: () => selectResource(n.id),
            onKeydown: (ev) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                selectResource(n.id);
              }
            },
          },
          el(
            "div",
            { className: "card-header" },
            el("h3", { className: "card-title mono", text: n.node }),
            badgeEl
          ),
          detailEl
        );
        rec = {
          card,
          badgeEl,
          detailEl,
          lastStatus: statusText,
          lastCls: badgeCls,
          lastDetail: detailText,
        };
        nodeCardsMap.set(n.node, rec);
      } else {
        if (rec.lastStatus !== statusText) {
          rec.badgeEl.textContent = statusText;
          rec.lastStatus = statusText;
        }
        if (rec.lastCls !== badgeCls) {
          rec.badgeEl.className = badgeCls;
          rec.lastCls = badgeCls;
        }
        if (rec.lastDetail !== detailText) {
          rec.detailEl.textContent = detailText;
          rec.detailEl.title = detailText;
          rec.lastDetail = detailText;
        }
      }
      if (nodesSlot.children[idx] !== rec.card) {
        nodesSlot.insertBefore(rec.card, nodesSlot.children[idx] || null);
      }
    });
  }

  function renderTopConsumers() {
    clear(hogsHeader);
    clear(hogsBody);

    hogsHeader.append(
      el("h3", { className: "card-title", text: "Top-10 Guest Consumers" }),
      buildSubTabs(
        [
          { id: "cpu", label: "Top CPU" },
          { id: "mem", label: "Top RAM" },
          { id: "io", label: "Top Disk & Net I/O" },
        ],
        activeHogMetric,
        (next) => {
          activeHogMetric = next;
          renderTopConsumers();
        }
      )
    );

    if (!overviewData) {
      hogsBody.appendChild(skeletonBlock({ lines: 4 }));
      return;
    }

    const rows =
      activeHogMetric === "cpu"
        ? overviewData.top_cpu || []
        : activeHogMetric === "mem"
          ? overviewData.top_mem || []
          : overviewData.top_io || [];

    if (rows.length === 0) {
      hogsBody.appendChild(el("div", { className: "muted", text: "No active guests found." }));
      return;
    }

    const tableEl = el("div", {
      className: "top-consumers-table top-consumers-list",
      role: "table",
      "aria-label": "Top-10 Guest Consumers",
    });

    const headCols = [
      { col: "vmid", label: "VMID" },
      { col: "name", label: "Guest" },
      { col: "node", label: "Node" },
      { col: "cpu", label: "CPU" },
      { col: "mem", label: "Memory" },
      { col: "io", label: "Disk & Net I/O" },
    ];
    const headRow = el("div", { className: "top-consumers-head", role: "row" });
    for (const h of headCols) {
      headRow.appendChild(
        el("div", {
          className: `tc-cell tc-col-${h.col}${activeHogMetric === h.col ? " is-sorted" : ""}`,
          role: "columnheader",
          dataset: { col: h.col },
          text: h.label,
        })
      );
    }
    tableEl.appendChild(headRow);

    for (const g of rows) {
      const typePrefix = g.type === "lxc" ? "CT" : "VM";
      const vmidText = `${typePrefix} ${g.vmid}`;
      const guestName = g.name || g.id;
      const nodeName = g.node || "—";
      const cpuRatio = Math.max(0, Math.min(1, Number(g.cpu) || 0));
      const cpuPct = Math.round(cpuRatio * 100);
      const memRatio = Math.max(
        0,
        Math.min(1, Number(g.mem_ratio ?? (g.maxmem ? g.mem / g.maxmem : 0)) || 0)
      );
      const memPct = Math.round(memRatio * 100);
      const totalBps = Number(g.total_io_bps) || 0;
      const diskBps = Number(g.disk_io_bps) || 0;
      const netBps = Number(g.net_io_bps) || 0;
      const ioTitle = `Total ${formatRate(totalBps)} · Disk ${formatRate(diskBps)} · Net ${formatRate(netBps)}`;
      const memTitle = `${formatBytes(g.mem)} / ${formatBytes(g.maxmem)} (${formatPct(memRatio)})`;
      const cpuTitle = `${formatPct(cpuRatio)} (${g.maxcpu || 1} vCPU)`;

      tableEl.appendChild(
        el(
          "div",
          {
            className: "top-consumer-row tc-grid-row",
            role: "row",
            tabIndex: 0,
            dataset: { guestId: g.id, vmid: String(g.vmid) },
            "aria-label": `${vmidText} ${guestName} on ${nodeName}, CPU ${formatPct(cpuRatio)}, Memory ${formatPct(memRatio)}, I/O ${formatRate(totalBps)}`,
            onClick: () => selectResource(g.id),
            onKeydown: (ev) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                selectResource(g.id);
              }
            },
          },
          el(
            "div",
            { className: "tc-cell tc-col-vmid", role: "cell", dataset: { col: "vmid" } },
            el("span", {
              className: `badge tc-vmid-badge ${g.status === "running" ? "badge-ok" : "badge-muted"}`,
              text: vmidText,
              title: `${vmidText} (${g.status || "unknown"})`,
            })
          ),
          el(
            "div",
            { className: "tc-cell tc-col-name", role: "cell", dataset: { col: "name" } },
            el("strong", {
              className: "tc-guest-name",
              text: guestName,
              title: `${guestName} (${g.status || "unknown"})`,
            })
          ),
          el(
            "div",
            { className: "tc-cell tc-col-node", role: "cell", dataset: { col: "node" } },
            el("span", {
              className: "badge badge-muted mono tc-node-badge",
              text: nodeName,
              title: nodeName,
            })
          ),
          el(
            "div",
            { className: "tc-cell tc-col-cpu", role: "cell", dataset: { col: "cpu" } },
            el(
              "div",
              { className: "tc-meter", title: cpuTitle },
              el(
                "div",
                { className: "progress-track", dataset: { tcTrack: "cpu" } },
                el("div", {
                  className: `progress-fill ${progressVariant(cpuRatio)}`,
                  style: { width: `${cpuPct}%` },
                })
              ),
              el("span", { className: "mono tc-meter-val", text: formatPct(cpuRatio) })
            )
          ),
          el(
            "div",
            { className: "tc-cell tc-col-mem", role: "cell", dataset: { col: "mem" } },
            el(
              "div",
              { className: "tc-meter", title: memTitle },
              el(
                "div",
                { className: "progress-track", dataset: { tcTrack: "mem" } },
                el("div", {
                  className: `progress-fill ${progressVariant(memRatio)}`,
                  style: { width: `${memPct}%` },
                })
              ),
              el("span", { className: "mono tc-meter-val", text: formatPct(memRatio) })
            )
          ),
          el(
            "div",
            { className: "tc-cell tc-col-io", role: "cell", dataset: { col: "io" } },
            el("span", {
              className: "mono tc-io-val",
              dataset: { tcIoVal: "1" },
              text: formatRate(totalBps),
              title: ioTitle,
            })
          )
        )
      );
    }

    hogsBody.appendChild(el("div", { className: "top-consumers-scroll" }, tableEl));
  }

  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    try {
      const res = await apiGetSwr("/api/cluster/overview", {
        freshMs: 3000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          overviewData = fresh.data;
          renderSummaryCards();
          renderTopConsumers();
        },
      });
      if (destroyed) return;
      overviewData = res.data;
      renderSummaryCards();
      renderTopConsumers();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(hogsBody);
      hogsBody.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  renderSummaryCards();
  renderTopConsumers();
  refresh(false);

  return {
    update() {
      renderSummaryCards();
    },
    destroy() {
      destroyed = true;
      advisorBanner.destroy();
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 2. Bulk Operations Table (Multi-Select synced with Left Resource Tree)
// =============================================================================

function mountBulkOpsTab(container, initialState) {
  let destroyed = false;
  let tableApi = null;
  const statusBanner = el("div", { className: "notice", hidden: true });

  async function runBulk(action, selectedRows, extraPayload = {}) {
    if (!selectedRows || selectedRows.length === 0) {
      showToast("Select at least one guest first.", "warn");
      return;
    }
    const targets = selectedRows.map((g) => ({
      id: g.id,
      vmid: g.vmid,
      node: g.node,
      guest_type: g.type,
    }));
    statusBanner.className = "notice";
    statusBanner.textContent = `Running bulk '${action}' across ${targets.length} guest(s)...`;
    statusBanner.hidden = false;

    try {
      const res = await apiPost("/api/cluster/bulk", {
        action,
        targets,
        ...extraPayload,
      });
      if (destroyed) return;
      const d = res.data || {};
      const msg = `Bulk ${action}: ${d.succeeded || 0}/${d.total || targets.length} succeeded${d.failed ? `, ${d.failed} failed` : ""}.`;
      statusBanner.className = d.failed ? "notice warn" : "notice";
      statusBanner.textContent = msg;
      showToast(msg, d.failed ? "warn" : "ok");
      if (Array.isArray(d.upids) && d.upids.length > 0) {
        openTaskInDrawer(d.upids[0]);
      }
    } catch (err) {
      if (destroyed) return;
      statusBanner.className = "notice error";
      statusBanner.textContent = `Bulk ${action} failed: ${err.message}`;
      showToast(`Bulk ${action} failed: ${err.message}`, "err");
    }
  }

  function openBulkMigrateModal(selectedRows) {
    const nodes = getNodes();
    openSchemaModal({
      title: `Bulk Migrate (${selectedRows.length} guests)`,
      subtitle: "Migrate all selected VMs & containers to a target cluster node",
      submitLabel: "Start Bulk Migrate",
      width: 520,
      schema: [
        {
          name: "target_node",
          label: "Target Node",
          type: "select",
          required: true,
          options: nodes.map((n) => ({ value: n.node, label: `${n.node} (${n.status || "online"})` })),
        },
        {
          name: "online",
          label: "Online / Restart Migration",
          type: "checkbox",
          checkboxLabel: "Use online migration for QEMU / restart mode for LXC",
          default: true,
        },
        {
          name: "with_local_disks",
          label: "Include Local Disks",
          type: "checkbox",
          checkboxLabel: "Migrate local storage disks (with-local-disks)",
          default: true,
        },
      ],
      initialValues: {
        target_node: nodes[nodes.length - 1]?.node || nodes[0]?.node || "pve-02",
        online: true,
        with_local_disks: true,
      },
      onSubmit: async (vals) => {
        await runBulk("migrate", selectedRows, {
          target_node: vals.target_node,
          online: Boolean(vals.online),
          with_local_disks: Boolean(vals.with_local_disks),
        });
      },
    });
  }

  function openBulkSnapshotModal(selectedRows) {
    openSchemaModal({
      title: `Bulk Snapshot (${selectedRows.length} guests)`,
      subtitle: "Create a consistent named snapshot across all selected guests",
      submitLabel: "Take Snapshots",
      width: 520,
      schema: [
        {
          name: "snapname",
          label: "Snapshot Name",
          type: "text",
          required: true,
          placeholder: "pre-maintenance",
        },
        {
          name: "description",
          label: "Description",
          type: "text",
          placeholder: "Scheduled cluster maintenance snapshot",
        },
        {
          name: "vmstate",
          label: "Include RAM State (QEMU)",
          type: "checkbox",
          checkboxLabel: "Save VM RAM state (vmstate)",
          default: false,
        },
      ],
      initialValues: {
        snapname: "bulk-snap",
        description: "",
        vmstate: false,
      },
      onSubmit: async (vals) => {
        await runBulk("snapshot", selectedRows, {
          snapname: vals.snapname.trim(),
          description: vals.description.trim() || undefined,
          vmstate: Boolean(vals.vmstate),
        });
      },
    });
  }

  function openBulkBackupModal(selectedRows) {
    const backupStorages = Array.from(
      new Set(
        getStorages()
          .filter((s) => String(s.content || "").includes("backup"))
          .map((s) => s.storage)
      )
    );
    openSchemaModal({
      title: `Bulk Backup (${selectedRows.length} guests)`,
      subtitle: "Trigger immediate vzdump archives for all selected guests",
      submitLabel: "Run Bulk Backup",
      width: 540,
      schema: [
        {
          name: "storage",
          label: "Backup Storage",
          type: "select",
          required: true,
          options: (backupStorages.length ? backupStorages : ["pbs-backup", "local"]).map((s) => ({
            value: s,
            label: s,
          })),
        },
        {
          name: "mode",
          label: "Mode",
          type: "select",
          default: "snapshot",
          options: ["snapshot", "suspend", "stop"],
        },
        {
          name: "compress",
          label: "Compression",
          type: "select",
          default: "zstd",
          options: ["zstd", "lzo", "gzip", "0"],
        },
        {
          name: "notes_template",
          label: "Notes Template",
          type: "text",
          placeholder: "{{guestname}} bulk backup",
        },
        {
          name: "protected",
          label: "Protect Archives",
          type: "checkbox",
          checkboxLabel: "Mark generated backups as protected",
          default: false,
        },
      ],
      initialValues: {
        storage: backupStorages[0] || "pbs-backup",
        mode: "snapshot",
        compress: "zstd",
        notes_template: "{{guestname}} bulk backup",
        protected: false,
      },
      onSubmit: async (vals) => {
        await runBulk("backup", selectedRows, {
          storage: vals.storage,
          mode: vals.mode,
          compress: vals.compress,
          notes_template: vals.notes_template.trim() || undefined,
          protected: Boolean(vals.protected),
        });
      },
    });
  }

  function openBulkTagsModal(selectedRows) {
    openSchemaModal({
      title: `Bulk Tag Assignment (${selectedRows.length} guests)`,
      subtitle: "Add, remove, or replace tags across all selected guests",
      submitLabel: "Apply Tags",
      width: 500,
      schema: [
        {
          name: "tag_mode",
          label: "Operation",
          type: "select",
          required: true,
          default: "add",
          options: [
            { value: "add", label: "Add tags (merge with existing)" },
            { value: "remove", label: "Remove specified tags" },
            { value: "set", label: "Replace all tags (set exact list)" },
          ],
        },
        {
          name: "tags",
          label: "Tags (semicolon or comma separated)",
          type: "text",
          placeholder: "prod;critical;tier1",
          help: "Lowercase alphanumeric, '-', '_' or '.' characters.",
        },
      ],
      initialValues: { tag_mode: "add", tags: "" },
      onSubmit: async (vals) => {
        await runBulk("tags", selectedRows, {
          tag_mode: vals.tag_mode,
          tags: vals.tags,
        });
      },
    });
  }

  tableApi = createDataTable({
    rows: getGuests(),
    rowKey: (r) => r.id,
    selectable: true,
    selectedKeys: initialState.checkedIds,
    onSelectionChange: (keys) => setCheckedResources(keys),
    searchPlaceholder: "Search guests by VMID, name, node, tag, pool...",
    defaultSort: { key: "vmid", dir: "asc" },
    filterPills: [
      { id: "all", label: "All", predicate: () => true },
      { id: "running", label: "Running", predicate: (r) => r.status === "running" },
      { id: "stopped", label: "Stopped", predicate: (r) => r.status === "stopped" && !r.template },
      { id: "qemu", label: "QEMU VMs", predicate: (r) => r.type === "qemu" },
      { id: "lxc", label: "LXC", predicate: (r) => r.type === "lxc" },
    ],
    toolbarActions: [
      {
        label: "Start",
        variant: "primary",
        requiresSelection: true,
        onClick: (sel) => runBulk("start", sel),
      },
      {
        label: "Shutdown",
        variant: "secondary",
        requiresSelection: true,
        onClick: async (sel) => {
          const ok = await confirmModal({
            title: `Bulk Shutdown ${sel.length} Guest(s)`,
            message: `Send graceful shutdown to ${sel.length} selected guest(s)?`,
            confirmLabel: "Shutdown",
          });
          if (ok) await runBulk("shutdown", sel);
        },
      },
      {
        label: "Stop",
        variant: "danger",
        requiresSelection: true,
        onClick: async (sel) => {
          const ok = await confirmModal({
            title: `Bulk Stop ${sel.length} Guest(s)`,
            message: `Force-stop ${sel.length} selected guest(s) immediately?`,
            confirmLabel: "Force Stop",
            danger: true,
          });
          if (ok) await runBulk("stop", sel);
        },
      },
      {
        label: "Migrate...",
        variant: "secondary",
        requiresSelection: true,
        onClick: (sel) => openBulkMigrateModal(sel),
      },
      {
        label: "Snapshot...",
        variant: "secondary",
        requiresSelection: true,
        onClick: (sel) => openBulkSnapshotModal(sel),
      },
      {
        label: "Backup...",
        variant: "secondary",
        requiresSelection: true,
        onClick: (sel) => openBulkBackupModal(sel),
      },
      {
        label: "Tags...",
        variant: "secondary",
        requiresSelection: true,
        onClick: (sel) => openBulkTagsModal(sel),
      },
    ],
    onRowClick: (row) => selectResource(row.id),
    columns: [
      { key: "vmid", label: "VMID", mono: true },
      { key: "type", label: "Type", render: (r) => badge(r.type.toUpperCase()) },
      { key: "name", label: "Name" },
      { key: "node", label: "Node", mono: true },
      {
        key: "status",
        label: "Status",
        render: (r) =>
          badge(r.template ? "template" : r.status || "unknown", r.status === "running" ? "ok" : ""),
      },
      {
        key: "cpu",
        label: "CPU",
        mono: true,
        sortValue: (r) => Number(r.cpu) || 0,
        render: (r) => (r.status === "running" ? formatPct(r.cpu) : "—"),
      },
      {
        key: "mem",
        label: "Memory",
        mono: true,
        sortValue: (r) => Number(r.mem) || 0,
        render: (r) => `${formatBytes(r.mem)} / ${formatBytes(r.maxmem)}`,
      },
      { key: "tags", label: "Tags", render: (r) => r.tags || "—" },
      { key: "pool", label: "Pool", render: (r) => r.pool || "—" },
    ],
  });

  clear(container);
  container.append(statusBanner, tableApi.element);

  return {
    update(nextState) {
      if (destroyed || !tableApi) return;
      tableApi.setRows(getGuests());
      tableApi.setSelectedKeys(nextState.checkedIds);
    },
    destroy() {
      destroyed = true;
    },
  };
}

// =============================================================================
// 3. Storage Plugin CRUD (PVE >= 9 hides glusterfs)
// =============================================================================

function mountStoragePluginsTab(container) {
  let destroyed = false;
  let plugins = [];
  let supportedTypes = [
    "dir",
    "lvm",
    "lvmthin",
    "zfspool",
    "nfs",
    "cifs",
    "pbs",
    "rbd",
    "cephfs",
    "iscsi",
  ];
  let supportsGlusterfs = Boolean(getState().meta?.capabilities?.supports_glusterfs);

  const pluginSlot = el("div");
  const usageSlot = el("div");
  clear(container);
  container.append(pluginSlot, usageSlot);

  function buildStorageSchema(isEdit, fixedType = null) {
    const typeOptions = supportedTypes
      .filter((t) => supportsGlusterfs || t !== "glusterfs")
      .map((t) => ({ value: t, label: t.toUpperCase() }));
    const isType = (t) => (vals) => (fixedType || vals.type) === t;
    const isAnyType = (list) => (vals) => list.includes(fixedType || vals.type);

    const fields = [];
    if (!isEdit) {
      fields.push(
        { name: "storage", label: "Storage ID", type: "text", required: true, placeholder: "nas-backups" },
        {
          name: "type",
          label: "Storage Plugin Type",
          type: "select",
          required: true,
          default: "dir",
          options: typeOptions,
        }
      );
    }
    fields.push(
      {
        name: "content",
        label: "Content Types",
        type: "text",
        default: "images,rootdir,iso,vztmpl,backup",
        placeholder: "images,rootdir,iso,vztmpl,backup,snippets",
      },
      {
        name: "nodes",
        label: "Node Restriction (blank = all)",
        type: "text",
        placeholder: "pve-01,pve-02",
      },
      { name: "path", label: "Directory Path", type: "text", required: !isEdit, placeholder: "/mnt/pve/data", visibleWhen: isType("dir") },
      { name: "vgname", label: "Volume Group", type: "text", required: !isEdit, placeholder: "vg-data", visibleWhen: isAnyType(["lvm", "lvmthin"]) },
      { name: "thinpool", label: "Thin Pool", type: "text", required: !isEdit, placeholder: "data", visibleWhen: isType("lvmthin") },
      { name: "pool", label: "Pool Name", type: "text", required: !isEdit, placeholder: "rpool/data or rbd-vms", visibleWhen: isAnyType(["zfspool", "rbd"]) },
      { name: "server", label: "Server / Host", type: "text", required: !isEdit, placeholder: "192.168.10.25", visibleWhen: isAnyType(["nfs", "cifs", "pbs", "glusterfs"]) },
      { name: "export", label: "NFS Export", type: "text", required: !isEdit, placeholder: "/exports/pve", visibleWhen: isType("nfs") },
      { name: "share", label: "SMB / CIFS Share", type: "text", required: !isEdit, placeholder: "proxmox", visibleWhen: isType("cifs") },
      { name: "datastore", label: "PBS Datastore", type: "text", required: !isEdit, placeholder: "prod-backups", visibleWhen: isType("pbs") },
      { name: "username", label: "Username", type: "text", required: !isEdit, placeholder: "backup@pbs or smbuser", visibleWhen: isAnyType(["pbs", "cifs"]) },
      { name: "password", label: "Password (write-only)", type: "password", placeholder: "Never displayed after save", visibleWhen: isAnyType(["pbs", "cifs"]) },
      { name: "fingerprint", label: "PBS TLS Fingerprint", type: "text", placeholder: "AA:BB:CC:...", advanced: true, visibleWhen: isType("pbs") },
      { name: "namespace", label: "PBS Namespace", type: "text", placeholder: "dc-01", advanced: true, visibleWhen: isType("pbs") },
      { name: "monhost", label: "Ceph Monitor Hosts", type: "text", placeholder: "192.168.10.11,192.168.10.12", visibleWhen: isAnyType(["rbd", "cephfs"]) },
      { name: "portal", label: "iSCSI Portal", type: "text", required: !isEdit, placeholder: "192.168.10.40:3260", visibleWhen: isType("iscsi") },
      { name: "target", label: "iSCSI Target IQN", type: "text", required: !isEdit, placeholder: "iqn.2026-01.local:san.lun0", visibleWhen: isType("iscsi") },
      { name: "volume", label: "GlusterFS Volume", type: "text", required: !isEdit, placeholder: "gv0", visibleWhen: isType("glusterfs") },
      {
        name: "prune-backups",
        label: "Backup Retention (prune-backups)",
        type: "text",
        placeholder: "keep-daily=7,keep-weekly=4,keep-monthly=3",
        advanced: true,
      },
      { name: "shared", label: "Shared Storage", type: "checkbox", checkboxLabel: "Storage is shared across cluster nodes", default: false },
      { name: "disable", label: "Disable Storage", type: "checkbox", checkboxLabel: "Disable this storage definition", default: false }
    );
    return fields;
  }

  function openCreateStorageModal() {
    openSchemaModal({
      title: "Add Cluster Storage Plugin",
      subtitle: supportsGlusterfs
        ? "Configure a new datacenter storage definition"
        : "Configure a new storage definition (glusterfs removed in PVE 9+)",
      submitLabel: "Add Storage",
      width: 680,
      schema: buildStorageSchema(false),
      initialValues: {
        type: "dir",
        content: "images,rootdir,iso,vztmpl,backup",
        shared: false,
        disable: false,
      },
      onSubmit: async (vals) => {
        const body = { ...vals };
        for (const k of Object.keys(body)) {
          if (body[k] === "" || body[k] === undefined) delete body[k];
        }
        await apiPost("/api/cluster/storage", body);
        showToast(`Storage '${vals.storage}' created`, "ok");
        await refresh();
      },
    });
  }

  function openEditStorageModal(row) {
    openSchemaModal({
      title: `Edit Storage: ${row.storage}`,
      subtitle: `Plugin type: ${row.type} · SHA1 digest optimistic lock`,
      submitLabel: "Save Storage",
      width: 660,
      schema: buildStorageSchema(true, row.type),
      initialValues: {
        ...row,
        shared: isTruthy(row.shared),
        disable: isTruthy(row.disable),
        password: "",
      },
      onSubmit: async (vals) => {
        const body = {
          content: vals.content,
          nodes: vals.nodes ?? "",
          shared: Boolean(vals.shared),
          disable: Boolean(vals.disable),
          "prune-backups": vals["prune-backups"] ?? "",
          digest: row.digest,
        };
        for (const extraKey of [
          "path",
          "vgname",
          "thinpool",
          "pool",
          "server",
          "export",
          "share",
          "datastore",
          "username",
          "password",
          "fingerprint",
          "namespace",
          "monhost",
          "portal",
          "target",
          "volume",
        ]) {
          if (vals[extraKey] !== undefined && String(vals[extraKey]).trim() !== "") {
            body[extraKey] = vals[extraKey];
          }
        }
        await apiPut(`/api/cluster/storage/${enc(row.storage)}`, body);
        showToast(`Storage '${row.storage}' updated`, "ok");
        await refresh();
      },
    });
  }

  function renderTables() {
    clear(pluginSlot);
    pluginSlot.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: "Cluster Storage Definitions (/cluster/storage)" }),
          !supportsGlusterfs ? badge("PVE 9+: glusterfs hidden", "info") : null
        ),
        createDataTable({
          rows: plugins,
          rowKey: (s) => s.storage,
          selectable: true,
          searchPlaceholder: "Search storage plugins...",
          defaultSort: { key: "storage", dir: "asc" },
          toolbarActions: [
            { label: "+ Add Storage", variant: "primary", onClick: () => openCreateStorageModal() },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openEditStorageModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0].storage === "local",
              onClick: async (sel) => {
                const target = sel[0];
                if (!target) return;
                const ok = await confirmModal({
                  title: `Remove Storage '${target.storage}'`,
                  message: `Remove storage definition '${target.storage}' (${target.type}) from cluster configuration? Existing underlying data on disk/NAS is not wiped.`,
                  confirmLabel: "Remove Storage",
                  danger: true,
                });
                if (!ok) return;
                try {
                  await apiDelete(`/api/cluster/storage/${enc(target.storage)}`);
                  showToast(`Storage '${target.storage}' removed`, "ok");
                  await refresh();
                } catch (err) {
                  showToast(err.message, "err");
                }
              },
            },
          ],
          columns: [
            { key: "storage", label: "ID", mono: true },
            { key: "type", label: "Plugin", render: (s) => badge(s.type || "dir", "info") },
            { key: "content", label: "Content", mono: true },
            {
              key: "target",
              label: "Path / Target",
              mono: true,
              render: (s) =>
                s.path ||
                s.pool ||
                (s.server ? `${s.server}${s.export || (s.datastore ? `:${s.datastore}` : s.share ? `/${s.share}` : "")}` : "") ||
                s.vgname ||
                s.portal ||
                "—",
            },
            { key: "nodes", label: "Nodes", render: (s) => s.nodes || "All" },
            {
              key: "shared",
              label: "Shared",
              render: (s) => (isTruthy(s.shared) ? badge("Shared", "ok") : badge("Local")),
            },
            {
              key: "disable",
              label: "Enabled",
              render: (s) => (isTruthy(s.disable) ? badge("Disabled", "warn") : badge("Enabled", "ok")),
            },
          ],
        }).element
      )
    );

    clear(usageSlot);
    usageTableApi = createDataTable({
      rows: getStorages(),
      rowKey: (s) => s.id,
      searchPlaceholder: "Filter per-node storage...",
      onRowClick: (row) => selectResource(row.id, "content"),
      columns: [
        { key: "storage", label: "Storage", mono: true },
        { key: "node", label: "Node", mono: true },
        { key: "plugintype", label: "Type", render: (s) => badge(s.plugintype || "dir") },
        {
          key: "disk",
          label: "Usage",
          mono: true,
          render: (s) =>
            `${formatBytes(s.disk)} / ${formatBytes(s.maxdisk)} (${formatPct(s.maxdisk ? s.disk / s.maxdisk : 0)})`,
        },
        {
          key: "status",
          label: "Status",
          render: (s) => statusBadge(s.status || "available"),
        },
      ],
    });
    usageSlot.appendChild(
      el(
        "div",
        { className: "card", style: { marginTop: "12px" } },
        el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "Per-Node Storage Usage" })),
        usageTableApi.element
      )
    );
  }

  let usageTableApi = null;
  let abortCtrl = null;

  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (plugins.length === 0 && !peekApiCache("/api/cluster/storage").hit) {
      clear(pluginSlot);
      pluginSlot.appendChild(skeletonTable({ rows: 5, cols: 6 }));
    }
    try {
      const res = await apiGetSwr("/api/cluster/storage", {
        freshMs: 4000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          plugins = fresh.data || [];
          if (Array.isArray(fresh.supported_types)) supportedTypes = fresh.supported_types;
          if (typeof fresh.supports_glusterfs === "boolean") supportsGlusterfs = fresh.supports_glusterfs;
          renderTables();
        },
      });
      if (destroyed) return;
      plugins = res.data || [];
      if (Array.isArray(res.supported_types)) supportedTypes = res.supported_types;
      if (typeof res.supports_glusterfs === "boolean") supportsGlusterfs = res.supports_glusterfs;
      renderTables();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(pluginSlot);
      pluginSlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {
      if (!destroyed && usageTableApi) {
        usageTableApi.setRows(getStorages());
      }
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 4. Backup Jobs & ZFS Replication Schedules + Run Now
// =============================================================================

function mountBackupReplicationTab(container) {
  let destroyed = false;
  let subTab = "backup";
  let backupJobs = [];
  let replJobs = [];
  let auditData = null;

  const auditStrip = el("div", { className: "pill-row", dataset: { pbsAuditStrip: "1" }, style: { marginBottom: "8px" } });
  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(auditStrip, subTabsSlot, bodySlot);

  function openBackupJobModal(existing = null) {
    const backupStorages = Array.from(
      new Set(
        getStorages()
          .filter((s) => String(s.content || "").includes("backup"))
          .map((s) => s.storage)
      )
    );
    openSchemaModal({
      title: existing ? `Edit Backup Job: ${existing.id}` : "Create Scheduled Backup Job",
      subtitle: "Configure vzdump schedule, guest selection, and retention (keep-*)",
      submitLabel: existing ? "Save Backup Job" : "Create Backup Job",
      width: 660,
      schema: [
        ...(existing
          ? []
          : [{ name: "id", label: "Job ID (optional)", type: "text", placeholder: "backup-nightly-prod" }]),
        { name: "schedule", label: "Schedule (systemd calendar)", type: "text", required: true, default: "02:00", placeholder: "02:00 or Sun 03:00 or daily" },
        {
          name: "storage",
          label: "Target Storage",
          type: "select",
          required: true,
          options: (backupStorages.length ? backupStorages : ["pbs-backup", "local"]).map((s) => ({
            value: s,
            label: s,
          })),
        },
        { name: "node", label: "Node Filter (blank = all)", type: "text", placeholder: "pve-01" },
        { name: "all", label: "All Guests", type: "checkbox", checkboxLabel: "Include all non-template guests", default: false },
        { name: "vmid", label: "VMIDs (comma-separated)", type: "text", placeholder: "100,101,200" },
        { name: "pool", label: "Pool Filter", type: "text", placeholder: "production" },
        { name: "mode", label: "Backup Mode", type: "select", default: "snapshot", options: ["snapshot", "suspend", "stop"] },
        { name: "compress", label: "Compression", type: "select", default: "zstd", options: ["zstd", "lzo", "gzip", "0"] },
        { name: "prune-backups", label: "Retention (keep-*)", type: "text", default: "keep-last=3,keep-daily=7,keep-weekly=4", placeholder: "keep-last=3,keep-daily=7,keep-weekly=4,keep-monthly=3" },
        { name: "notes-template", label: "Notes Template", type: "text", placeholder: "{{guestname}} scheduled backup", advanced: true },
        { name: "comment", label: "Comment", type: "text", placeholder: "Nightly backup schedule" },
        { name: "enabled", label: "Enabled", type: "checkbox", checkboxLabel: "Schedule is enabled", default: true },
      ],
      initialValues: existing
        ? {
            ...existing,
            all: isTruthy(existing.all) || existing.selection_mode === "all",
            enabled: isTruthy(existing.enabled),
          }
        : {
            schedule: "02:00",
            storage: backupStorages[0] || "pbs-backup",
            mode: "snapshot",
            compress: "zstd",
            "prune-backups": "keep-last=3,keep-daily=7,keep-weekly=4",
            enabled: true,
          },
      onSubmit: async (vals) => {
        const body = {
          id: vals.id?.trim() || undefined,
          schedule: vals.schedule.trim(),
          storage: vals.storage,
          node: vals.node ?? "",
          all: Boolean(vals.all),
          vmid: vals.vmid ?? "",
          pool: vals.pool ?? "",
          mode: vals.mode,
          compress: vals.compress,
          "prune-backups": vals["prune-backups"]?.trim() || undefined,
          "notes-template": vals["notes-template"]?.trim() || undefined,
          comment: vals.comment ?? "",
          enabled: Boolean(vals.enabled),
        };
        if (existing) {
          await apiPut(`/api/cluster/backup/${enc(existing.id)}`, {
            ...body,
            digest: existing.digest,
          });
          showToast(`Backup job '${existing.id}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/backup", body);
          showToast("Backup job created", "ok");
        }
        await refresh();
      },
    });
  }

  function openReplicationModal(existing = null) {
    const nodes = getNodes();
    openSchemaModal({
      title: existing ? `Edit Replication Job: ${existing.id}` : "Create ZFS Replication Job",
      subtitle: "Schedule incremental ZFS snapshot replication between cluster nodes",
      submitLabel: existing ? "Save Replication Job" : "Create Replication Job",
      width: 560,
      schema: [
        ...(existing
          ? []
          : [
              { name: "id", label: "Job ID (<vmid>-<jobnum>)", type: "text", required: true, placeholder: "101-0" },
              {
                name: "target",
                label: "Target Node",
                type: "select",
                required: true,
                options: nodes.map((n) => ({ value: n.node, label: n.node })),
              },
            ]),
        { name: "schedule", label: "Schedule", type: "text", required: true, default: "*/15", placeholder: "*/15 or */30 or 02:00" },
        { name: "rate", label: "Rate Limit (MB/s, optional)", type: "number", min: 1, max: 10000 },
        { name: "comment", label: "Comment", type: "text", placeholder: "Async DR replication" },
        { name: "disable", label: "Disable", type: "checkbox", checkboxLabel: "Disable this replication job", default: false },
      ],
      initialValues: existing
        ? {
            schedule: existing.schedule,
            rate: existing.rate ?? "",
            comment: existing.comment || "",
            disable: isTruthy(existing.disable),
          }
        : {
            id: "101-0",
            target: nodes[nodes.length - 1]?.node || "pve-02",
            schedule: "*/15",
            rate: "",
            comment: "",
            disable: false,
          },
      onSubmit: async (vals) => {
        const body = {
          id: vals.id?.trim() || undefined,
          target: vals.target || undefined,
          schedule: vals.schedule.trim(),
          rate: vals.rate === "" || vals.rate === undefined ? undefined : Number(vals.rate),
          comment: vals.comment ?? "",
          disable: Boolean(vals.disable),
        };
        if (existing) {
          await apiPut(`/api/cluster/replication/${enc(existing.id)}`, {
            ...body,
            digest: existing.digest,
          });
          showToast(`Replication job '${existing.id}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/replication", body);
          showToast(`Replication job '${vals.id}' created`, "ok");
        }
        await refresh();
      },
    });
  }

  function render() {
    clear(auditStrip);
    if (auditData?.summary) {
      const s = auditData.summary;
      auditStrip.append(
        badge(`✓ ${t("pbs.verified")}: ${s.verified ?? 0}`, "ok"),
        badge(`⚠ ${t("pbs.unverified")}: ${s.unverified ?? 0}`, "warn"),
        badge(`⏱ ${t("pbs.stale")}: ${s.stale ?? 0}`, "warn"),
        badge(`✕ ${t("pbs.unprotected")}: ${s.unprotected ?? 0}`, s.unprotected > 0 ? "err" : "ok")
      );
    }

    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "backup", label: `Backup Jobs (${backupJobs.length})` },
          { id: "audit", label: `${t("pbs.auditTab")} (${(auditData?.guests || []).length})` },
          { id: "replication", label: `ZFS Replication (${replJobs.length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);
    if (subTab === "audit") {
      const pbsStorages = auditData?.pbs_storages || [];
      const firstPbs = pbsStorages[0] || null;
      bodySlot.appendChild(
        createDataTable({
          rows: auditData?.guests || [],
          rowKey: (g) => g.id,
          searchPlaceholder: "Filter guests by VMID, name, node, or PBS state...",
          toolbarActions: [
            {
              label: t("common.refresh"),
              variant: "secondary",
              onClick: () => refresh(true),
            },
            ...(firstPbs
              ? [
                  {
                    label: `${t("pbs.verifyBtn")} (${firstPbs.storage})`,
                    variant: "primary",
                    onClick: async () => {
                      try {
                        const res = await apiPost(
                          `/api/nodes/${enc(firstPbs.node)}/storage/${enc(firstPbs.storage)}/verify`,
                          {}
                        );
                        maybeOpenUpid(res?.upid || res?.data, `PBS verification started on ${firstPbs.storage}`);
                        await refresh(true);
                      } catch (err) {
                        showToast(`PBS verify failed: ${err.message}`, "err");
                      }
                    },
                  },
                ]
              : []),
          ],
          columns: [
            { key: "vmid", label: "VMID", mono: true },
            { key: "name", label: "Guest" },
            { key: "node", label: "Node", mono: true },
            {
              key: "state",
              label: "Protection",
              render: (g) => renderPbsProtectionBadge(g.state, { jobCovered: g.job_covered }),
            },
            {
              key: "newest_ctime",
              label: "Latest Backup",
              mono: true,
              render: (g) => (g.newest_ctime ? formatTimestamp(g.newest_ctime) : "—"),
            },
            {
              key: "newest_storage",
              label: "Storage",
              mono: true,
              render: (g) => g.newest_storage || "—",
            },
            {
              key: "actions",
              label: t("common.actions"),
              sortable: false,
              render: (g) => {
                const row = el("div", { className: "actions-row" });
                if (g.newest_storage && g.newest_volid) {
                  row.appendChild(
                    el("button", {
                      type: "button",
                      className: "btn btn-sm btn-secondary",
                      text: t("pbs.verifyArchive"),
                      onClick: async () => {
                        try {
                          const res = await apiPost(
                            `/api/nodes/${enc(g.node)}/storage/${enc(g.newest_storage)}/verify`,
                            { volid: g.newest_volid }
                          );
                          maybeOpenUpid(res?.upid || res?.data, `Verified ${g.newest_volid}`);
                          await refresh(true);
                        } catch (err) {
                          showToast(`Verify failed: ${err.message}`, "err");
                        }
                      },
                    })
                  );
                }
                row.appendChild(
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "Open Guest",
                    onClick: () => selectResource(g.id, "backup"),
                  })
                );
                return row;
              },
            },
          ],
        }).element
      );
      return;
    }
    if (subTab === "backup") {
      bodySlot.appendChild(
        createDataTable({
          rows: backupJobs,
          rowKey: (j) => j.id,
          selectable: true,
          searchPlaceholder: "Filter backup schedules...",
          toolbarActions: [
            { label: "+ Add Backup Job", variant: "primary", onClick: () => openBackupJobModal(null) },
            {
              label: "Run Now",
              variant: "primary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const job = sel[0];
                if (!job) return;
                try {
                  const res = await apiPost(`/api/cluster/backup/${enc(job.id)}/run`, {});
                  maybeOpenUpid(res.data?.upid, `Backup job '${job.id}' started (${(res.data?.upids || []).length} task(s))`);
                } catch (err) {
                  showToast(err.message, "err");
                }
              },
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openBackupJobModal(sel[0]),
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
                  title: `Delete Backup Job '${job.id}'`,
                  message: `Remove scheduled backup job '${job.id}'?`,
                  confirmLabel: "Delete",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/backup/${enc(job.id)}`);
                showToast(`Backup job '${job.id}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "id", label: "Job ID", mono: true },
            { key: "enabled", label: "State", render: (j) => (isTruthy(j.enabled) ? badge("Enabled", "ok") : badge("Disabled", "warn")) },
            { key: "schedule", label: "Schedule", mono: true },
            { key: "storage", label: "Storage", mono: true },
            {
              key: "selection",
              label: "Selection",
              render: (j) =>
                j.selection_mode === "all"
                  ? "All Guests"
                  : j.pool
                    ? `Pool: ${j.pool}`
                    : j.vmid || "All",
            },
            { key: "mode", label: "Mode", render: (j) => badge(`${j.mode || "snapshot"} / ${j.compress || "zstd"}`) },
            { key: "prune-backups", label: "Retention", mono: true },
            { key: "comment", label: "Comment", render: (j) => j.comment || "—" },
          ],
        }).element
      );
    } else {
      bodySlot.appendChild(
        createDataTable({
          rows: replJobs,
          rowKey: (j) => j.id,
          selectable: true,
          searchPlaceholder: "Filter ZFS replication jobs...",
          toolbarActions: [
            { label: "+ Add Replication", variant: "primary", onClick: () => openReplicationModal(null) },
            {
              label: "Run Now",
              variant: "primary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const job = sel[0];
                if (!job) return;
                try {
                  const res = await apiPost(`/api/cluster/replication/${enc(job.id)}/run`, {});
                  maybeOpenUpid(res.data?.upid, `ZFS replication '${job.id}' triggered`);
                  await refresh();
                } catch (err) {
                  showToast(err.message, "err");
                }
              },
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openReplicationModal(sel[0]),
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
                await apiDelete(`/api/cluster/replication/${enc(job.id)}`);
                showToast(`Replication job '${job.id}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "id", label: "Job ID", mono: true },
            { key: "guest", label: "Guest", mono: true, render: (j) => `${String(j.vmtype || "vm").toUpperCase()} ${j.guest}` },
            { key: "source", label: "Source", mono: true },
            { key: "target", label: "Target", mono: true },
            { key: "schedule", label: "Schedule", mono: true },
            { key: "rate", label: "Rate Limit", mono: true, render: (j) => (j.rate ? `${j.rate} MB/s` : "Unlimited") },
            { key: "last_sync", label: "Last Sync", mono: true, render: (j) => formatTimestamp(j.last_sync) },
            { key: "disable", label: "Status", render: (j) => (isTruthy(j.disable) ? badge("Disabled", "warn") : badge("Active", "ok")) },
          ],
        }).element
      );
    }
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (backupJobs.length === 0 && replJobs.length === 0 && !peekApiCache("/api/cluster/backup").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 4, cols: 6 }));
    }
    try {
      const [bRes, rRes, aRes] = await Promise.all([
        apiGetSwr("/api/cluster/backup", { freshMs: 4000, force, signal: abortCtrl.signal }),
        apiGetSwr("/api/cluster/replication", { freshMs: 4000, force, signal: abortCtrl.signal }),
        apiGetSwr("/api/cluster/backup/audit", { freshMs: 4000, force, signal: abortCtrl.signal }).catch(() => ({ data: null })),
      ]);
      if (destroyed) return;
      backupJobs = bRes.data || [];
      replJobs = rRes.data || [];
      auditData = aRes?.data || null;
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 5. High Availability (Status, Resources, Groups, Rules + PVE 9.3 Maintenance)
// =============================================================================

function mountHaTab(container) {
  let destroyed = false;
  let subTab = "status";
  let haData = null;

  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(subTabsSlot, bodySlot);

  function openResourceModal(existing = null) {
    const groups = (haData?.groups || []).map((g) => ({ value: g.group, label: g.group }));
    openSchemaModal({
      title: existing ? `Edit HA Resource: ${existing.sid}` : "Add HA Managed Resource",
      subtitle: "Register a VM or LXC container with Proxmox HA Manager",
      submitLabel: existing ? "Save Resource" : "Add Resource",
      width: 540,
      schema: [
        ...(existing
          ? []
          : [{ name: "sid", label: "Resource ID (vm:<id> or ct:<id>)", type: "text", required: true, placeholder: "vm:102 or ct:200" }]),
        { name: "state", label: "Request State", type: "select", default: "started", options: ["started", "stopped", "ignored", "disabled"] },
        { name: "group", label: "HA Group", type: "select", placeholder: "None (any node)", options: groups },
        { name: "max_restart", label: "Max Restart", type: "number", min: 0, max: 10, default: 1 },
        { name: "max_relocate", label: "Max Relocate", type: "number", min: 0, max: 10, default: 1 },
        { name: "comment", label: "Comment", type: "text" },
      ],
      initialValues: existing || { state: "started", max_restart: 1, max_relocate: 1 },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/ha/resources/${enc(existing.sid)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`HA resource '${existing.sid}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/ha/resources", vals);
          showToast(`HA resource '${vals.sid}' added`, "ok");
        }
        await refresh();
      },
    });
  }

  function openGroupModal(existing = null) {
    openSchemaModal({
      title: existing ? `Edit HA Group: ${existing.group}` : "Create HA Group",
      subtitle: "Define node failover priorities (e.g. pve-01:2,pve-02:1)",
      submitLabel: existing ? "Save Group" : "Create Group",
      width: 540,
      schema: [
        ...(existing ? [] : [{ name: "group", label: "Group Name", type: "text", required: true, placeholder: "prefer-pve02" }]),
        { name: "nodes", label: "Nodes & Priorities", type: "text", required: true, placeholder: "pve-01:2,pve-02:1" },
        { name: "restricted", label: "Restricted", type: "checkbox", checkboxLabel: "Restrict resources strictly to listed nodes", default: false },
        { name: "nofailback", label: "No Failback", type: "checkbox", checkboxLabel: "Do not automatically migrate back when higher-priority node recovers", default: false },
        { name: "comment", label: "Comment", type: "text" },
      ],
      initialValues: existing
        ? { ...existing, restricted: isTruthy(existing.restricted), nofailback: isTruthy(existing.nofailback) }
        : { nodes: "pve-01:2,pve-02:1", restricted: false, nofailback: false },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/ha/groups/${enc(existing.group)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`HA group '${existing.group}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/ha/groups", vals);
          showToast(`HA group '${vals.group}' created`, "ok");
        }
        await refresh();
      },
    });
  }

  function openRuleModal(existing = null) {
    openSchemaModal({
      title: existing ? `Edit HA Rule: ${existing.rule}` : "Create HA Affinity Rule",
      subtitle: "Configure positive/negative node or resource affinity rules",
      submitLabel: existing ? "Save Rule" : "Create Rule",
      width: 560,
      schema: [
        ...(existing ? [] : [{ name: "rule", label: "Rule ID", type: "text", required: true, placeholder: "web-spread" }]),
        {
          name: "type",
          label: "Rule Type",
          type: "select",
          default: "resource-affinity",
          options: ["resource-affinity", "node-affinity"],
        },
        { name: "resources", label: "Resources (comma-separated)", type: "text", required: true, placeholder: "vm:100,vm:101" },
        { name: "nodes", label: "Nodes (for node-affinity)", type: "text", placeholder: "pve-01:2,pve-02:1" },
        { name: "affinity", label: "Affinity", type: "select", default: "negative", options: ["positive", "negative"] },
        { name: "strict", label: "Strict Enforcement", type: "checkbox", checkboxLabel: "Strictly enforce rule", default: false },
        { name: "disable", label: "Disable Rule", type: "checkbox", checkboxLabel: "Disable this HA rule", default: false },
        { name: "comment", label: "Comment", type: "text" },
      ],
      initialValues: existing
        ? { ...existing, strict: isTruthy(existing.strict), disable: isTruthy(existing.disable) }
        : { type: "resource-affinity", affinity: "negative", strict: false, disable: false },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/ha/rules/${enc(existing.rule)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`HA rule '${existing.rule}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/ha/rules", vals);
          showToast(`HA rule '${vals.rule}' created`, "ok");
        }
        await refresh();
      },
    });
  }

  function render() {
    if (!haData) return;
    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "status", label: "Status & Maintenance" },
          { id: "resources", label: `Resources (${(haData.resources || []).length})` },
          { id: "groups", label: `Groups (${(haData.groups || []).length})` },
          { id: "rules", label: `Rules (${(haData.rules || []).length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);
    if (subTab === "status") {
      const lrmRows = (haData.status || []).filter((s) => s.type === "lrm");
      const maintBanner = el(
        "div",
        { className: "card", style: { marginBottom: "12px" } },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: "HA Node Maintenance Mode" }),
          haData.supports_node_maintenance
            ? badge("Supported (PVE 9.3+)", "ok")
            : badge(`Requires PVE 9.3+ (current ${haData.pve_version || "8.x"})`, "info")
        ),
        haData.supports_node_maintenance
          ? el(
              "div",
              { className: "actions-row" },
              ...lrmRows.map((lrm) => {
                const inMaint = isTruthy(lrm.maintenance);
                return el("button", {
                  type: "button",
                  className: `btn btn-sm ${inMaint ? "btn-primary" : "btn-secondary"}`,
                  text: inMaint
                    ? `Exit Maintenance: ${lrm.node}`
                    : `Enter Maintenance: ${lrm.node}`,
                  onClick: async () => {
                    if (!inMaint) {
                      const ok = await confirmModal({
                        title: `Enter HA Maintenance: ${lrm.node}`,
                        message: `Put node '${lrm.node}' into HA maintenance mode? Managed guests will be migrated off this node.`,
                        confirmLabel: "Enter Maintenance",
                        danger: true,
                      });
                      if (!ok) return;
                    }
                    try {
                      const res = await apiPost(
                        `/api/cluster/ha/nodes/${enc(lrm.node)}/maintenance`,
                        { enable: !inMaint }
                      );
                      maybeOpenUpid(
                        res.data?.upid,
                        `${lrm.node} maintenance mode ${!inMaint ? "enabled" : "disabled"}`
                      );
                      await refresh();
                    } catch (err) {
                      showToast(err.message, "err");
                    }
                  },
                });
              })
            )
          : el("div", {
              className: "muted",
              text: "HA LRM Node Maintenance Mode is available starting with Proxmox VE 9.3. On older clusters, use Node -> Summary -> Evacuate All Guests.",
            })
      );

      bodySlot.append(
        maintBanner,
        createDataTable({
          rows: haData.status || [],
          rowKey: (s) => s.id,
          searchPlaceholder: "Filter HA status...",
          columns: [
            { key: "type", label: "Type", render: (s) => badge(s.type || "info") },
            { key: "node", label: "Node", mono: true },
            { key: "status", label: "Status" },
            {
              key: "state",
              label: "State",
              render: (s) =>
                s.maintenance
                  ? badge("maintenance", "warn")
                  : badge(s.state || s.lrm_state || s.crm_state || (s.quorate ? "quorate" : "ok"), "ok"),
            },
          ],
        }).element
      );
      return;
    }

    if (subTab === "resources") {
      bodySlot.appendChild(
        createDataTable({
          rows: haData.resources || [],
          rowKey: (r) => r.sid,
          selectable: true,
          searchPlaceholder: "Filter HA resources...",
          toolbarActions: [
            { label: "+ Add Resource", variant: "primary", onClick: () => openResourceModal(null) },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openResourceModal(sel[0]),
            },
            {
              label: "Remove",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const r = sel[0];
                if (!r) return;
                const ok = await confirmModal({
                  title: `Remove HA Resource '${r.sid}'`,
                  message: `Remove '${r.sid}' from HA management? The guest itself will not be deleted.`,
                  confirmLabel: "Remove",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/ha/resources/${enc(r.sid)}`);
                showToast(`HA resource '${r.sid}' removed`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "sid", label: "Resource", mono: true },
            { key: "state", label: "Requested State", render: (r) => badge(r.state, r.state === "started" ? "ok" : "warn") },
            { key: "group", label: "Group", render: (r) => r.group || "—" },
            { key: "max_restart", label: "Max Restart", mono: true },
            { key: "max_relocate", label: "Max Relocate", mono: true },
            { key: "comment", label: "Comment", render: (r) => r.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "groups") {
      bodySlot.appendChild(
        createDataTable({
          rows: haData.groups || [],
          rowKey: (g) => g.group,
          selectable: true,
          searchPlaceholder: "Filter HA groups...",
          toolbarActions: [
            { label: "+ Create Group", variant: "primary", onClick: () => openGroupModal(null) },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openGroupModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const g = sel[0];
                if (!g) return;
                const ok = await confirmModal({
                  title: `Delete HA Group '${g.group}'`,
                  message: `Delete HA group '${g.group}'?`,
                  confirmLabel: "Delete",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/ha/groups/${enc(g.group)}`);
                showToast(`HA group '${g.group}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "group", label: "Group", mono: true },
            { key: "nodes", label: "Nodes (priority)", mono: true },
            { key: "restricted", label: "Restricted", render: (g) => (isTruthy(g.restricted) ? badge("Yes", "warn") : "No") },
            { key: "nofailback", label: "No Failback", render: (g) => (isTruthy(g.nofailback) ? badge("Yes") : "No") },
            { key: "comment", label: "Comment", render: (g) => g.comment || "—" },
          ],
        }).element
      );
      return;
    }

    bodySlot.appendChild(
      createDataTable({
        rows: haData.rules || [],
        rowKey: (r) => r.rule,
        selectable: true,
        searchPlaceholder: "Filter HA affinity rules...",
        toolbarActions: [
          { label: "+ Create Rule", variant: "primary", onClick: () => openRuleModal(null) },
          {
            label: "Edit",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => sel[0] && openRuleModal(sel[0]),
          },
          {
            label: "Delete",
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              const r = sel[0];
              if (!r) return;
              const ok = await confirmModal({
                title: `Delete HA Rule '${r.rule}'`,
                message: `Remove HA affinity rule '${r.rule}'?`,
                confirmLabel: "Delete",
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/cluster/ha/rules/${enc(r.rule)}`);
              showToast(`HA rule '${r.rule}' deleted`, "ok");
              await refresh();
            },
          },
        ],
        columns: [
          { key: "rule", label: "Rule ID", mono: true },
          { key: "type", label: "Type", render: (r) => badge(r.type || "resource-affinity", "info") },
          { key: "resources", label: "Resources", mono: true },
          { key: "affinity", label: "Affinity", render: (r) => badge(r.affinity || "positive", r.affinity === "negative" ? "warn" : "ok") },
          { key: "nodes", label: "Nodes", mono: true, render: (r) => r.nodes || "—" },
          { key: "disable", label: "State", render: (r) => (isTruthy(r.disable) ? badge("Disabled", "warn") : badge("Active", "ok")) },
        ],
      }).element
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (!haData && !peekApiCache("/api/cluster/ha/status").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 4, cols: 5 }));
    }
    try {
      const res = await apiGetSwr("/api/cluster/ha/status", {
        freshMs: 4000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          haData = fresh.data;
          render();
        },
      });
      if (destroyed) return;
      haData = res.data;
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 6. SDN (Zones, VNets, Subnets/IPAM, Controllers + Pending Apply/Revert)
// =============================================================================

function mountSdnTab(container) {
  let destroyed = false;
  let subTab = "zones";
  let sdnData = null;

  const pendingBanner = el("div", { className: "notice warn dc-pending-banner", hidden: true });
  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(pendingBanner, subTabsSlot, bodySlot);

  function stateBadge(st) {
    if (!st || st === "ok") return badge("applied", "ok");
    if (st === "deleted") return badge("pending delete", "err");
    return badge(`pending ${st}`, "warn");
  }

  function openZoneModal(existing = null) {
    openSchemaModal({
      title: existing ? `Edit SDN Zone: ${existing.zone}` : "Create SDN Zone",
      subtitle: "Changes are staged until you click Apply SDN Configuration",
      submitLabel: existing ? "Stage Changes" : "Create Zone",
      width: 560,
      schema: [
        ...(existing
          ? []
          : [
              { name: "zone", label: "Zone ID", type: "text", required: true, placeholder: "vxlanzone" },
              {
                name: "type",
                label: "Zone Type",
                type: "select",
                required: true,
                default: "vlan",
                options: ["simple", "vlan", "qinq", "vxlan", "evpn"],
              },
            ]),
        { name: "bridge", label: "Bridge (vlan/qinq)", type: "text", placeholder: "vmbr0" },
        { name: "peers", label: "Peer IPs (vxlan)", type: "text", placeholder: "192.168.10.11,192.168.10.12" },
        { name: "controller", label: "EVPN Controller", type: "text", placeholder: "evpn-ctl1" },
        { name: "mtu", label: "MTU", type: "number", min: 1280, max: 9000, default: 1500 },
        { name: "ipam", label: "IPAM Plugin", type: "text", default: "pve" },
        { name: "nodes", label: "Nodes (blank = all)", type: "text", placeholder: "pve-01,pve-02" },
      ],
      initialValues: existing || { type: "vlan", bridge: "vmbr0", mtu: 1500, ipam: "pve" },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/sdn/zones/${enc(existing.zone)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`SDN zone '${existing.zone}' staged`, "ok");
        } else {
          await apiPost("/api/cluster/sdn/zones", vals);
          showToast(`SDN zone '${vals.zone}' staged`, "ok");
        }
        await refresh();
      },
    });
  }

  function openVnetModal(existing = null) {
    const zones = (sdnData?.zones || [])
      .filter((z) => z.state !== "deleted")
      .map((z) => ({ value: z.zone, label: `${z.zone} (${z.type})` }));
    openSchemaModal({
      title: existing ? `Edit VNet: ${existing.vnet}` : "Create SDN VNet",
      subtitle: "Virtual network attached to an SDN Zone",
      submitLabel: existing ? "Stage Changes" : "Create VNet",
      width: 520,
      schema: [
        ...(existing ? [] : [{ name: "vnet", label: "VNet ID", type: "text", required: true, placeholder: "appnet" }]),
        { name: "zone", label: "SDN Zone", type: "select", required: true, options: zones },
        { name: "tag", label: "VLAN / VXLAN Tag", type: "number", min: 1, max: 16777215, placeholder: "40" },
        { name: "alias", label: "Alias / Description", type: "text", placeholder: "Application Tier" },
        { name: "vlanaware", label: "VLAN Aware", type: "checkbox", checkboxLabel: "Enable VLAN-aware bridge on VNet", default: false },
      ],
      initialValues: existing
        ? { ...existing, vlanaware: isTruthy(existing.vlanaware) }
        : { zone: zones[0]?.value || "", tag: 40, vlanaware: false },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/sdn/vnets/${enc(existing.vnet)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`VNet '${existing.vnet}' staged`, "ok");
        } else {
          await apiPost("/api/cluster/sdn/vnets", vals);
          showToast(`VNet '${vals.vnet}' staged`, "ok");
        }
        await refresh();
      },
    });
  }

  function openSubnetModal(existing = null) {
    const vnets = (sdnData?.vnets || [])
      .filter((v) => v.state !== "deleted")
      .map((v) => ({ value: v.vnet, label: `${v.vnet} (${v.zone})` }));
    openSchemaModal({
      title: existing ? `Edit Subnet: ${existing.cidr}` : "Create SDN Subnet",
      subtitle: "Attach an IPv4/IPv6 CIDR subnet with gateway & SNAT to a VNet",
      submitLabel: existing ? "Stage Changes" : "Create Subnet",
      width: 540,
      schema: [
        ...(existing
          ? []
          : [
              { name: "vnet", label: "VNet", type: "select", required: true, options: vnets },
              { name: "subnet", label: "Subnet CIDR", type: "cidr", allowDhcp: false, required: true, placeholder: "10.30.0.0/24" },
            ]),
        { name: "gateway", label: "Gateway IP", type: "text", placeholder: "10.30.0.1" },
        { name: "snat", label: "SNAT", type: "checkbox", checkboxLabel: "Enable outbound SNAT", default: true },
        { name: "dhcp-range", label: "DHCP Range", type: "text", placeholder: "start-address=10.30.0.50,end-address=10.30.0.200" },
        { name: "dnszoneprefix", label: "DNS Zone Prefix", type: "text", placeholder: "app" },
      ],
      initialValues: existing
        ? { ...existing, snat: isTruthy(existing.snat) }
        : { vnet: vnets[0]?.value || "", snat: true },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(
            `/api/cluster/sdn/vnets/${enc(existing.vnet)}/subnets/${enc(existing.subnet)}`,
            { ...vals, digest: existing.digest }
          );
          showToast(`Subnet '${existing.cidr}' staged`, "ok");
        } else {
          await apiPost(`/api/cluster/sdn/vnets/${enc(vals.vnet)}/subnets`, vals);
          showToast(`Subnet '${vals.subnet}' staged`, "ok");
        }
        await refresh();
      },
    });
  }

  function openControllerModal(existing = null) {
    openSchemaModal({
      title: existing ? `Edit Controller: ${existing.controller}` : "Create SDN Controller",
      subtitle: "Configure EVPN, BGP, IS-IS, or Faucet control plane",
      submitLabel: existing ? "Stage Changes" : "Create Controller",
      width: 540,
      schema: [
        ...(existing
          ? []
          : [
              { name: "controller", label: "Controller ID", type: "text", required: true, placeholder: "bgp-ctl2" },
              { name: "type", label: "Type", type: "select", required: true, default: "evpn", options: ["evpn", "bgp", "isis", "faucet"] },
            ]),
        { name: "asn", label: "ASN", type: "number", min: 1, max: 4294967295, default: 65000 },
        { name: "peers", label: "Peer IPs", type: "text", placeholder: "192.168.10.11,192.168.10.12" },
        { name: "node", label: "Node (for BGP/IS-IS)", type: "text", placeholder: "pve-01" },
        { name: "ebgp", label: "eBGP", type: "checkbox", checkboxLabel: "Enable eBGP", default: false },
      ],
      initialValues: existing
        ? { ...existing, ebgp: isTruthy(existing.ebgp) }
        : { type: "evpn", asn: 65000, ebgp: false },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`/api/cluster/sdn/controllers/${enc(existing.controller)}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`Controller '${existing.controller}' staged`, "ok");
        } else {
          await apiPost("/api/cluster/sdn/controllers", vals);
          showToast(`Controller '${vals.controller}' staged`, "ok");
        }
        await refresh();
      },
    });
  }

  function openIpamModal(existing = null) {
    openSchemaModal({
      title: existing ? `Edit IPAM Plugin: ${existing.ipam}` : "Add SDN IPAM Plugin",
      subtitle: "Configure built-in PVE, phpIPAM, or NetBox IPAM integration",
      submitLabel: existing ? "Save IPAM" : "Add IPAM",
      width: 540,
      schema: [
        ...(existing
          ? []
          : [
              { name: "ipam", label: "IPAM ID", type: "text", required: true, placeholder: "netbox-prod" },
              {
                name: "type",
                label: "Type",
                type: "select",
                required: true,
                default: "netbox",
                options: ["netbox", "phpipam", "pve"],
              },
            ]),
        { name: "url", label: "API URL", type: "text", placeholder: "https://netbox.example.com/api" },
        { name: "token", label: "API Token (write-only)", type: "password", placeholder: existing ? "Leave blank to keep existing" : "" },
        { name: "section", label: "Section ID (phpIPAM)", type: "text", placeholder: "1", advanced: true },
      ],
      initialValues: existing
        ? { url: existing.url || "", section: existing.section || "", token: "" }
        : { type: "netbox", url: "", token: "", section: "" },
      onSubmit: async (vals) => {
        const body = { ...vals };
        if (existing && !body.token) delete body.token;
        if (existing) {
          await apiPut(`/api/cluster/sdn/ipams/${enc(existing.ipam)}`, {
            ...body,
            digest: existing.digest,
          });
          showToast(`IPAM '${existing.ipam}' updated`, "ok");
        } else {
          await apiPost("/api/cluster/sdn/ipams", body);
          showToast(`IPAM '${vals.ipam}' staged`, "ok");
        }
        await refresh();
      },
    });
  }

  function render() {
    if (!sdnData) return;

    if (sdnData.has_pending) {
      pendingBanner.hidden = false;
      clear(pendingBanner);
      pendingBanner.append(
        el(
          "div",
          {},
          el("strong", { text: `Pending SDN Configuration (${sdnData.pending_count || 1} staged change(s))` }),
          el("div", {
            className: "muted",
            text: "Click Apply SDN to push staged Zones, VNets, Subnets, and Controllers across all cluster nodes.",
          })
        ),
        el(
          "div",
          { className: "actions-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Apply SDN",
            onClick: async () => {
              const ok = await confirmModal({
                title: "Apply SDN Configuration",
                message: `Apply ${sdnData.pending_count || 1} staged SDN change(s) across all cluster nodes now?`,
                confirmLabel: "Apply SDN",
              });
              if (!ok) return;
              try {
                const res = await apiPut("/api/cluster/sdn", {});
                maybeOpenUpid(res.data?.upid, "SDN configuration applied across cluster");
                await refresh();
              } catch (err) {
                showToast(err.message, "err");
              }
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Revert Pending",
            onClick: async () => {
              const ok = await confirmModal({
                title: "Revert Pending SDN Changes",
                message: "Discard all staged SDN Zones, VNets, Subnets, and Controllers?",
                confirmLabel: "Revert Pending",
                danger: true,
              });
              if (!ok) return;
              await apiDelete("/api/cluster/sdn");
              showToast("Pending SDN changes reverted", "ok");
              await refresh();
            },
          })
        )
      );
    } else {
      pendingBanner.hidden = true;
    }

    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "zones", label: `Zones (${(sdnData.zones || []).length})` },
          { id: "vnets", label: `VNets (${(sdnData.vnets || []).length})` },
          { id: "subnets", label: `Subnets & IPAM (${(sdnData.subnets || []).length})` },
          { id: "controllers", label: `Controllers (${(sdnData.controllers || []).length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);
    if (subTab === "zones") {
      bodySlot.appendChild(
        createDataTable({
          rows: sdnData.zones || [],
          rowKey: (z) => z.zone,
          selectable: true,
          toolbarActions: [
            { label: "+ Create Zone", variant: "primary", onClick: () => openZoneModal(null) },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openZoneModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const z = sel[0];
                if (!z) return;
                const ok = await confirmModal({
                  title: `Delete SDN Zone '${z.zone}'`,
                  message: `Stage deletion of SDN zone '${z.zone}'?`,
                  confirmLabel: "Delete Zone",
                  danger: true,
                });
                if (!ok) return;
                try {
                  await apiDelete(`/api/cluster/sdn/zones/${enc(z.zone)}`);
                  showToast(`SDN zone '${z.zone}' marked for deletion`, "ok");
                  await refresh();
                } catch (err) {
                  showToast(err.message, "err");
                }
              },
            },
          ],
          columns: [
            { key: "zone", label: "Zone", mono: true },
            { key: "type", label: "Type", render: (z) => badge(z.type, "info") },
            { key: "bridge", label: "Bridge / Peers", mono: true, render: (z) => z.bridge || z.peers || "—" },
            { key: "mtu", label: "MTU", mono: true, render: (z) => z.mtu || "—" },
            { key: "ipam", label: "IPAM", mono: true, render: (z) => z.ipam || "pve" },
            { key: "state", label: "State", render: (z) => stateBadge(z.state) },
          ],
        }).element
      );
      return;
    }

    if (subTab === "vnets") {
      bodySlot.appendChild(
        createDataTable({
          rows: sdnData.vnets || [],
          rowKey: (v) => v.vnet,
          selectable: true,
          toolbarActions: [
            { label: "+ Create VNet", variant: "primary", onClick: () => openVnetModal(null) },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openVnetModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const v = sel[0];
                if (!v) return;
                const ok = await confirmModal({
                  title: `Delete VNet '${v.vnet}'`,
                  message: `Stage deletion of SDN VNet '${v.vnet}'?`,
                  confirmLabel: "Delete VNet",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/sdn/vnets/${enc(v.vnet)}`);
                showToast(`VNet '${v.vnet}' marked for deletion`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "vnet", label: "VNet", mono: true },
            { key: "zone", label: "Zone", mono: true },
            { key: "tag", label: "Tag", mono: true, render: (v) => v.tag ?? "—" },
            { key: "alias", label: "Alias", render: (v) => v.alias || "—" },
            { key: "vlanaware", label: "VLAN Aware", render: (v) => (isTruthy(v.vlanaware) ? badge("Yes", "ok") : "No") },
            { key: "state", label: "State", render: (v) => stateBadge(v.state) },
          ],
        }).element
      );
      return;
    }

    if (subTab === "subnets") {
      bodySlot.append(
        createDataTable({
          rows: sdnData.subnets || [],
          rowKey: (s) => s.subnet,
          selectable: true,
          toolbarActions: [
            { label: "+ Create Subnet", variant: "primary", onClick: () => openSubnetModal(null) },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openSubnetModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const s = sel[0];
                if (!s) return;
                const ok = await confirmModal({
                  title: `Delete Subnet '${s.cidr}'`,
                  message: `Stage deletion of subnet '${s.cidr}' from VNet '${s.vnet}'?`,
                  confirmLabel: "Delete Subnet",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/sdn/vnets/${enc(s.vnet)}/subnets/${enc(s.subnet)}`);
                showToast(`Subnet '${s.cidr}' marked for deletion`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "cidr", label: "CIDR", mono: true },
            { key: "vnet", label: "VNet", mono: true },
            { key: "zone", label: "Zone", mono: true },
            { key: "gateway", label: "Gateway", mono: true, render: (s) => s.gateway || "—" },
            { key: "snat", label: "SNAT", render: (s) => (isTruthy(s.snat) ? badge("SNAT", "ok") : "Off") },
            { key: "state", label: "State", render: (s) => stateBadge(s.state) },
          ],
        }).element,
        el(
          "div",
          { className: "card", style: { marginTop: "12px" } },
          el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "IPAM Plugins" })),
          createDataTable({
            rows: sdnData.ipams || [],
            rowKey: (i) => i.ipam,
            selectable: true,
            toolbarActions: [
              { label: "+ Add IPAM", variant: "primary", onClick: () => openIpamModal(null) },
              {
                label: "Edit",
                variant: "secondary",
                requiresSelection: true,
                isDisabled: (sel) => sel.length !== 1 || sel[0].ipam === "pve",
                onClick: (sel) => sel[0] && openIpamModal(sel[0]),
              },
              {
                label: "Delete",
                variant: "danger",
                requiresSelection: true,
                isDisabled: (sel) => sel.length !== 1 || sel[0].ipam === "pve",
                onClick: async (sel) => {
                  const ipam = sel[0];
                  if (!ipam) return;
                  const ok = await confirmModal({
                    title: `Delete IPAM '${ipam.ipam}'`,
                    message: `Remove SDN IPAM plugin '${ipam.ipam}'?`,
                    confirmLabel: "Delete IPAM",
                    danger: true,
                  });
                  if (!ok) return;
                  await apiDelete(`/api/cluster/sdn/ipams/${enc(ipam.ipam)}`);
                  showToast(`IPAM '${ipam.ipam}' marked for deletion`, "ok");
                  await refresh();
                },
              },
            ],
            columns: [
              { key: "ipam", label: "IPAM ID", mono: true },
              { key: "type", label: "Type", render: (i) => badge(i.type || "pve", "info") },
              { key: "url", label: "URL", mono: true, render: (i) => i.url || "Built-in PVE IPAM" },
              { key: "state", label: "State", render: (i) => stateBadge(i.state) },
            ],
          }).element
        )
      );
      return;
    }

    bodySlot.appendChild(
      createDataTable({
        rows: sdnData.controllers || [],
        rowKey: (c) => c.controller,
        selectable: true,
        toolbarActions: [
          { label: "+ Create Controller", variant: "primary", onClick: () => openControllerModal(null) },
          {
            label: "Edit",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => sel[0] && openControllerModal(sel[0]),
          },
          {
            label: "Delete",
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              const c = sel[0];
              if (!c) return;
              const ok = await confirmModal({
                title: `Delete Controller '${c.controller}'`,
                message: `Stage deletion of SDN controller '${c.controller}'?`,
                confirmLabel: "Delete Controller",
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/cluster/sdn/controllers/${enc(c.controller)}`);
              showToast(`Controller '${c.controller}' marked for deletion`, "ok");
              await refresh();
            },
          },
        ],
        columns: [
          { key: "controller", label: "Controller", mono: true },
          { key: "type", label: "Type", render: (c) => badge(c.type, "info") },
          { key: "asn", label: "ASN", mono: true, render: (c) => c.asn ?? "—" },
          { key: "peers", label: "Peers", mono: true, render: (c) => c.peers || "—" },
          { key: "state", label: "State", render: (c) => stateBadge(c.state) },
        ],
      }).element
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (!sdnData && !peekApiCache("/api/cluster/sdn").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 4, cols: 5 }));
    }
    try {
      const res = await apiGetSwr("/api/cluster/sdn", {
        freshMs: 4000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          sdnData = fresh.data;
          render();
        },
      });
      if (destroyed) return;
      sdnData = res.data;
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 7. Firewall & Anti-Lockout Guard (Cluster + Scoped Node/Guest Reuse)
// =============================================================================

function formatManagementPortsCsv(meta = getState()?.meta) {
  const fromMeta = Array.isArray(meta?.management_ports)
    ? meta.management_ports.filter((p) => Number.isInteger(Number(p)) && Number(p) > 0)
    : [];
  if (fromMeta.length > 0) {
    return fromMeta.join(",");
  }
  const ports = [];
  for (const p of [meta?.pve_port, meta?.listen?.port, 22]) {
    const n = Number(p);
    if (Number.isInteger(n) && n > 0 && !ports.includes(n)) {
      ports.push(n);
    }
  }
  return ports.join(",") || "22,443";
}

function openAntiLockoutGuardModal({ err, pendingPayload, optionsUrl, addRuleUrl, onSuccess }) {
  const details = err.details || {};
  const clientIp = details.client_ip || "your current IP";
  const suggested = details.suggested_rule || {
    type: "in",
    action: "ACCEPT",
    source: `${clientIp}/32`,
    proto: "tcp",
    dport: formatManagementPortsCsv(),
    enable: true,
    comment: "Allow management access (Anti-Lockout)",
  };

  openModal({
    title: "Anti-Lockout Guard — Firewall Enable Blocked",
    subtitle: `Detected management lockout risk for ${clientIp}`,
    width: 580,
    renderBody: (bodyEl) => {
      bodyEl.append(
        el("div", { className: "notice error", text: err.message }),
        el(
          "div",
          { className: "card" },
          el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "Recommended Safe Action" })),
          el("p", {
            className: "muted",
            style: { margin: "0 0 8px" },
            text: `Add an active IN ACCEPT rule for ${suggested.source} on management ports (${suggested.dport}) before enabling the firewall:`,
          }),
          el("pre", {
            className: "md-code-block",
            text: `IN ACCEPT  source=${suggested.source}  proto=${suggested.proto}  dport=${suggested.dport}`,
          })
        )
      );
    },
    actions: [
      { label: "Cancel", variant: "secondary", onClick: (m) => m.close() },
      {
        label: "Override & Enable Anyway",
        variant: "danger",
        onClick: async (m, btn) => {
          btn.disabled = true;
          try {
            await apiPut(optionsUrl, { ...pendingPayload, force_override: true });
            showToast("Firewall enabled using explicit Anti-Lockout override", "warn");
            m.close();
            if (typeof onSuccess === "function") await onSuccess();
          } catch (e) {
            showToast(e.message, "err");
          } finally {
            btn.disabled = false;
          }
        },
      },
      {
        label: `Add Allow Rule (${clientIp}) & Enable`,
        variant: "primary",
        onClick: async (m, btn) => {
          btn.disabled = true;
          try {
            await apiPost(addRuleUrl, suggested);
            // Fetch fresh options digest before enabling cleanly without override
            const fresh = await apiGet(optionsUrl);
            const nextPayload = {
              ...pendingPayload,
              digest: fresh.data?.digest || pendingPayload.digest,
              force_override: false,
            };
            await apiPut(optionsUrl, nextPayload);
            showToast(`Added allow rule for ${clientIp} and enabled firewall safely`, "ok");
            m.close();
            if (typeof onSuccess === "function") await onSuccess();
          } catch (e) {
            showToast(e.message, "err");
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

function buildFirewallRuleSchema(existing = null) {
  return [
    { name: "type", label: "Direction / Type", type: "select", required: true, default: "in", options: ["in", "out", "group", "forward"] },
    { name: "action", label: "Action (or Security Group)", type: "text", required: true, default: "ACCEPT", placeholder: "ACCEPT, DROP, REJECT, or group name" },
    { name: "source", label: "Source (IP/CIDR/Alias/+ipset)", type: "text", placeholder: "192.168.10.0/24 or +mgmt-admins" },
    { name: "dest", label: "Destination", type: "text", placeholder: "Optional destination IP/CIDR" },
    { name: "proto", label: "Protocol", type: "select", placeholder: "Any", options: ["tcp", "udp", "icmp", "icmpv6"] },
    { name: "dport", label: "Dest. Port(s)", type: "text", placeholder: `${formatManagementPortsCsv()} or 8000:8010` },
    { name: "macro", label: "Macro", type: "select", placeholder: "None", options: ["SSH", "HTTPS", "HTTP", "Ping", "DNS", "NTP", "SMB"] },
    { name: "log", label: "Log Level", type: "select", default: "nolog", options: ["nolog", "info", "warning", "err"] },
    { name: "comment", label: "Comment", type: "text" },
    { name: "enable", label: "Enabled", type: "checkbox", checkboxLabel: "Rule is active", default: existing ? isTruthy(existing.enable) : true },
  ];
}

function mountFirewallTab(container) {
  let destroyed = false;
  let subTab = "options";
  let options = {};
  let lockout = null;
  let rules = [];
  let groups = [];
  let aliases = [];
  let ipsets = [];
  let activeRulesTable = null;
  let pendingHighlightPos = null;

  const initialHl = consumeFirewallRuleHighlight();
  if (initialHl && initialHl.scope === "datacenter" && Number.isInteger(initialHl.pos)) {
    subTab = "rules";
    pendingHighlightPos = initialHl.pos;
  }

  const lockoutBanner = el("div", { className: "notice" });
  const tracerSlot = el("div", { className: "fwsim-slot" });
  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(lockoutBanner, tracerSlot, subTabsSlot, bodySlot);

  const tracer = createFirewallPacketTracer({
    scope: "datacenter",
    onJumpToRule: ({ scope: winScope, pos }) => {
      if (winScope !== "datacenter") return false;
      pendingHighlightPos = pos;
      if (subTab !== "rules") {
        subTab = "rules";
        render();
      } else if (activeRulesTable) {
        activeRulesTable.highlightRow(pos, { scroll: true });
      }
      return true;
    },
    onQuickCreateAllowRule: (initialValues, { target, rerun }) => {
      let postUrl = "/api/cluster/firewall/rules";
      let modalTitle = "Quick-Create Allow Rule (Datacenter)";
      if (target?.scope === "guest" && target.node && target.guest_type && target.vmid) {
        postUrl = `/api/nodes/${enc(target.node)}/guests/${enc(target.guest_type)}/${target.vmid}/firewall/rules`;
        modalTitle = `Quick-Create Allow Rule (${String(target.guest_type).toUpperCase()} ${target.vmid})`;
      } else if (target?.scope === "node" && target.node) {
        postUrl = `/api/nodes/${enc(target.node)}/firewall/rules`;
        modalTitle = `Quick-Create Allow Rule (Node ${target.node})`;
      }
      openSchemaModal({
        title: modalTitle,
        submitLabel: "Create Allow Rule",
        width: 600,
        schema: buildFirewallRuleSchema(null),
        initialValues,
        onSubmit: async (vals) => {
          await apiPost(postUrl, vals);
          showToast("Quick allow rule created", "ok");
          await refresh(true);
          if (typeof rerun === "function") {
            await rerun();
          }
        },
      });
    },
  });
  tracerSlot.appendChild(tracer.element);

  function openRuleModal(existing = null, postUrl = "/api/cluster/firewall/rules", putBase = "/api/cluster/firewall/rules", onDone = refresh) {
    openSchemaModal({
      title: existing ? `Edit Firewall Rule #${existing.pos}` : "Add Firewall Rule",
      submitLabel: existing ? "Save Rule" : "Add Rule",
      width: 600,
      schema: buildFirewallRuleSchema(existing),
      initialValues: existing
        ? { ...existing, enable: isTruthy(existing.enable) }
        : { type: "in", action: "ACCEPT", proto: "tcp", log: "nolog", enable: true },
      onSubmit: async (vals) => {
        if (existing) {
          await apiPut(`${putBase}/${existing.pos}`, {
            ...vals,
            digest: existing.digest,
          });
          showToast(`Firewall rule #${existing.pos} updated`, "ok");
        } else {
          await apiPost(postUrl, vals);
          showToast("Firewall rule added", "ok");
        }
        await onDone();
      },
    });
  }

  function openGroupRulesModal(groupRow) {
    openModal({
      title: `Security Group Rules: ${groupRow.group}`,
      subtitle: groupRow.comment || "Manage reusable rules inside this Security Group",
      width: 780,
      renderBody: (bodyEl) => {
        const slot = el("div", { text: "Loading group rules..." });
        bodyEl.appendChild(slot);
        const load = async () => {
          const res = await apiGet(`/api/cluster/firewall/groups/${enc(groupRow.group)}`);
          clear(slot);
          slot.appendChild(
            createDataTable({
              rows: res.data || [],
              rowKey: (r) => r.pos,
              selectable: true,
              toolbarActions: [
                {
                  label: "+ Add Group Rule",
                  variant: "primary",
                  onClick: () =>
                    openRuleModal(
                      null,
                      `/api/cluster/firewall/groups/${enc(groupRow.group)}/rules`,
                      `/api/cluster/firewall/groups/${enc(groupRow.group)}/rules`,
                      async () => {
                        await load();
                        await refresh();
                      }
                    ),
                },
                {
                  label: "Edit",
                  variant: "secondary",
                  requiresSelection: true,
                  isDisabled: (sel) => sel.length !== 1,
                  onClick: (sel) =>
                    sel[0] &&
                    openRuleModal(
                      sel[0],
                      `/api/cluster/firewall/groups/${enc(groupRow.group)}/rules`,
                      `/api/cluster/firewall/groups/${enc(groupRow.group)}/rules`,
                      async () => {
                        await load();
                        await refresh();
                      }
                    ),
                },
                {
                  label: "Delete",
                  variant: "danger",
                  requiresSelection: true,
                  isDisabled: (sel) => sel.length !== 1,
                  onClick: async (sel) => {
                    if (!sel[0]) return;
                    const ok = await confirmModal({
                      title: `Delete Group Rule #${sel[0].pos}`,
                      message: `Remove rule #${sel[0].pos} from security group '${groupRow.group}'?`,
                      confirmLabel: "Delete",
                      danger: true,
                    });
                    if (!ok) return;
                    await apiDelete(`/api/cluster/firewall/groups/${enc(groupRow.group)}/rules/${sel[0].pos}`);
                    await load();
                    await refresh();
                  },
                },
              ],
              columns: [
                { key: "pos", label: "#", mono: true },
                { key: "enable", label: "On", render: (r) => (isTruthy(r.enable) ? badge("On", "ok") : badge("Off")) },
                { key: "type", label: "Dir", mono: true },
                { key: "action", label: "Action", render: (r) => badge(r.action, r.action === "ACCEPT" ? "ok" : "warn") },
                { key: "source", label: "Source", mono: true, render: (r) => r.source || "any" },
                { key: "proto", label: "Proto", mono: true, render: (r) => r.proto || r.macro || "any" },
                { key: "dport", label: "DPort", mono: true, render: (r) => r.dport || "any" },
                { key: "comment", label: "Comment", render: (r) => r.comment || "—" },
              ],
            }).element
          );
        };
        load().catch((e) => {
          slot.textContent = e.message;
        });
      },
      actions: [{ label: "Close", variant: "secondary" }],
    });
  }

  function openIpsetEntriesModal(ipsetRow) {
    openModal({
      title: `IPSet Entries: +${ipsetRow.name}`,
      subtitle: ipsetRow.comment || "Manage IP/CIDR entries inside this IPSet",
      width: 680,
      renderBody: (bodyEl) => {
        const slot = el("div", { text: "Loading IPSet entries..." });
        bodyEl.appendChild(slot);
        const load = async () => {
          const res = await apiGet(`/api/cluster/firewall/ipset/${enc(ipsetRow.name)}/entries`);
          clear(slot);
          slot.appendChild(
            createDataTable({
              rows: res.data || [],
              rowKey: (e) => e.cidr,
              selectable: true,
              toolbarActions: [
                {
                  label: "+ Add CIDR",
                  variant: "primary",
                  onClick: () =>
                    openSchemaModal({
                      title: `Add Entry to +${ipsetRow.name}`,
                      submitLabel: "Add Entry",
                      width: 480,
                      schema: [
                        { name: "cidr", label: "IP / CIDR or Alias", type: "text", required: true, placeholder: "192.0.2.10/32 or 10.10.0.0/24" },
                        { name: "nomatch", label: "Exclude (nomatch)", type: "checkbox", checkboxLabel: "Negate / exclude this CIDR", default: false },
                        { name: "comment", label: "Comment", type: "text" },
                      ],
                      onSubmit: async (vals) => {
                        await apiPost(`/api/cluster/firewall/ipset/${enc(ipsetRow.name)}/entries`, vals);
                        showToast(`Added '${vals.cidr}' to +${ipsetRow.name}`, "ok");
                        await load();
                        await refresh();
                      },
                    }),
                },
                {
                  label: "Edit",
                  variant: "secondary",
                  requiresSelection: true,
                  isDisabled: (sel) => sel.length !== 1,
                  onClick: (sel) =>
                    sel[0] &&
                    openSchemaModal({
                      title: `Edit IPSet Entry: ${sel[0].cidr}`,
                      submitLabel: "Save Entry",
                      width: 480,
                      schema: [
                        { name: "nomatch", label: "Exclude (nomatch)", type: "checkbox", checkboxLabel: "Negate / exclude this CIDR" },
                        { name: "comment", label: "Comment", type: "text" },
                      ],
                      initialValues: {
                        nomatch: isTruthy(sel[0].nomatch),
                        comment: sel[0].comment || "",
                      },
                      onSubmit: async (vals) => {
                        await apiPut(
                          `/api/cluster/firewall/ipset/${enc(ipsetRow.name)}/entries/${enc(sel[0].cidr)}`,
                          {
                            comment: vals.comment ?? "",
                            nomatch: Boolean(vals.nomatch),
                            digest: sel[0].digest,
                          }
                        );
                        showToast(`Updated '${sel[0].cidr}' in +${ipsetRow.name}`, "ok");
                        await load();
                        await refresh();
                      },
                    }),
                },
                {
                  label: "Remove",
                  variant: "danger",
                  requiresSelection: true,
                  isDisabled: (sel) => sel.length !== 1,
                  onClick: async (sel) => {
                    if (!sel[0]) return;
                    const ok = await confirmModal({
                      title: `Remove IPSet Entry '${sel[0].cidr}'`,
                      message: `Remove '${sel[0].cidr}' from IPSet '+${ipsetRow.name}'?`,
                      confirmLabel: "Remove",
                      danger: true,
                    });
                    if (!ok) return;
                    await apiDelete(`/api/cluster/firewall/ipset/${enc(ipsetRow.name)}/entries/${enc(sel[0].cidr)}`);
                    showToast(`Removed '${sel[0].cidr}'`, "ok");
                    await load();
                    await refresh();
                  },
                },
              ],
              columns: [
                { key: "cidr", label: "IP / CIDR", mono: true },
                { key: "nomatch", label: "Mode", render: (e) => (isTruthy(e.nomatch) ? badge("Exclude", "warn") : badge("Include", "ok")) },
                { key: "comment", label: "Comment", render: (e) => e.comment || "—" },
              ],
            }).element
          );
        };
        load().catch((e) => {
          slot.textContent = e.message;
        });
      },
      actions: [{ label: "Close", variant: "secondary" }],
    });
  }

  function render() {
    clear(lockoutBanner);
    if (lockout) {
      lockoutBanner.className = lockout.permitted ? "notice" : "notice warn";
      lockoutBanner.append(
        badge(lockout.permitted ? "Anti-Lockout: Safe" : "Anti-Lockout: Guard Active", lockout.permitted ? "ok" : "warn"),
        el("span", {
          style: { marginLeft: "8px" },
          text: `Client IP ${lockout.client_ip} · Policy IN: ${lockout.policy_in} — ${lockout.reason}`,
        })
      );
    } else {
      lockoutBanner.textContent = "Evaluating Anti-Lockout Guard status...";
    }

    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "options", label: "Options" },
          { id: "rules", label: `Rules (${rules.length})` },
          { id: "groups", label: `Security Groups (${groups.length})` },
          { id: "aliases", label: `Aliases (${aliases.length})` },
          { id: "ipsets", label: `IPSets (${ipsets.length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);
    if (subTab === "options") {
      const enableCb = el("input", { type: "checkbox", checked: isTruthy(options.enable) });
      const ebtablesCb = el("input", { type: "checkbox", checked: isTruthy(options.ebtables) });
      const policyInSel = el(
        "select",
        {},
        ...["DROP", "REJECT", "ACCEPT"].map((p) =>
          el("option", { value: p, text: p, selected: (options.policy_in || "DROP") === p })
        )
      );
      const policyOutSel = el(
        "select",
        {},
        ...["ACCEPT", "DROP", "REJECT"].map((p) =>
          el("option", { value: p, text: p, selected: (options.policy_out || "ACCEPT") === p })
        )
      );
      const policyFwdSel = el(
        "select",
        {},
        ...["ACCEPT", "DROP"].map((p) =>
          el("option", { value: p, text: p, selected: (options.policy_forward || "ACCEPT") === p })
        )
      );
      const rateInput = el("input", {
        type: "text",
        value: options.log_ratelimit || "",
        placeholder: "enable=1,rate=1/second,burst=5",
      });

      const saveBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Save Firewall Options",
        onClick: async () => {
          const payload = {
            enable: enableCb.checked,
            ebtables: ebtablesCb.checked,
            policy_in: policyInSel.value,
            policy_out: policyOutSel.value,
            policy_forward: policyFwdSel.value,
            log_ratelimit: rateInput.value.trim(),
            digest: options.digest,
          };
          saveBtn.disabled = true;
          try {
            await apiPut("/api/cluster/firewall/options", payload);
            showToast(
              payload.enable ? "Cluster firewall enabled" : "Cluster firewall options saved",
              "ok"
            );
            await refresh();
          } catch (err) {
            if (err.code === "FIREWALL_LOCKOUT_RISK") {
              openAntiLockoutGuardModal({
                err,
                pendingPayload: payload,
                optionsUrl: "/api/cluster/firewall/options",
                addRuleUrl: "/api/cluster/firewall/rules",
                onSuccess: refresh,
              });
            } else {
              showToast(err.message, "err");
            }
          } finally {
            saveBtn.disabled = false;
          }
        },
      });

      bodySlot.appendChild(
        el(
          "div",
          { className: "card" },
          el(
            "div",
            { className: "card-header" },
            el("h3", { className: "card-title", text: "Datacenter Firewall Options" }),
            badge(isTruthy(options.enable) ? "Firewall Enabled" : "Firewall Disabled", isTruthy(options.enable) ? "ok" : "warn")
          ),
          el(
            "div",
            { className: "sf-grid" },
            el("label", { className: "sf-checkbox-row" }, enableCb, el("span", { text: "Enable Datacenter Firewall" })),
            el("label", { className: "sf-checkbox-row" }, ebtablesCb, el("span", { text: "Enable ebtables" })),
            el("div", { className: "field" }, el("label", { text: "Input Policy" }), policyInSel),
            el("div", { className: "field" }, el("label", { text: "Output Policy" }), policyOutSel),
            el("div", { className: "field" }, el("label", { text: "Forward Policy" }), policyFwdSel),
            el("div", { className: "field" }, el("label", { text: "Log Ratelimit" }), rateInput)
          ),
          el("div", { className: "actions-row", style: { marginTop: "14px" } }, saveBtn)
        )
      );
      return;
    }

    if (subTab === "rules") {
      activeRulesTable = createDataTable({
        rows: rules,
        rowKey: (r) => r.pos,
        rowDataset: (r) => ({ fwRulePos: String(r.pos), fwRuleScope: "datacenter" }),
        selectable: true,
        toolbarActions: [
          { label: "+ Add Rule", variant: "primary", onClick: () => openRuleModal(null) },
          {
            label: "Edit",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => sel[0] && openRuleModal(sel[0]),
          },
          {
            label: "Delete",
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              if (!sel[0]) return;
              const ok = await confirmModal({
                title: `Delete Firewall Rule #${sel[0].pos}`,
                message: `Remove cluster firewall rule #${sel[0].pos} (${sel[0].action})?`,
                confirmLabel: "Delete",
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/cluster/firewall/rules/${sel[0].pos}`);
              showToast(`Rule #${sel[0].pos} deleted`, "ok");
              await refresh();
            },
          },
          {
            label: "⏱ Time-Machine",
            variant: "secondary",
            onClick: () =>
              openTimeMachineModal({
                scope: "firewall",
                resourceId: "cluster",
                resourceLabel: "Datacenter Firewall Rules",
                onRestored: () => refresh(true),
              }),
          },
        ],
        columns: [
          { key: "pos", label: "#", mono: true },
          { key: "enable", label: "On", render: (r) => (isTruthy(r.enable) ? badge("On", "ok") : badge("Off")) },
          { key: "type", label: "Dir", mono: true },
          { key: "action", label: "Action", render: (r) => badge(r.action, r.action === "ACCEPT" ? "ok" : "warn") },
          { key: "source", label: "Source", mono: true, render: (r) => r.source || "any" },
          { key: "dest", label: "Dest", mono: true, render: (r) => r.dest || "any" },
          { key: "proto", label: "Proto/Macro", mono: true, render: (r) => r.macro || r.proto || "any" },
          { key: "dport", label: "DPort", mono: true, render: (r) => r.dport || "any" },
          { key: "comment", label: "Comment", render: (r) => r.comment || "—" },
        ],
      });
      bodySlot.appendChild(activeRulesTable.element);
      if (pendingHighlightPos !== null) {
        activeRulesTable.highlightRow(pendingHighlightPos, { scroll: true });
      }
      return;
    }
    activeRulesTable = null;

    if (subTab === "groups") {
      bodySlot.appendChild(
        createDataTable({
          rows: groups,
          rowKey: (g) => g.group,
          selectable: true,
          onRowClick: (g) => openGroupRulesModal(g),
          toolbarActions: [
            {
              label: "+ Create Group",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Firewall Security Group",
                  submitLabel: "Create Group",
                  width: 480,
                  schema: [
                    { name: "group", label: "Group Name", type: "text", required: true, placeholder: "db-tier" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/cluster/firewall/groups", vals);
                    showToast(`Security group '${vals.group}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Security Group: ${sel[0].group}`,
                  submitLabel: "Save Group",
                  width: 480,
                  schema: [{ name: "comment", label: "Comment", type: "text" }],
                  initialValues: { comment: sel[0].comment || "" },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/cluster/firewall/groups/${enc(sel[0].group)}`, {
                      comment: vals.comment ?? "",
                      digest: sel[0].digest,
                    });
                    showToast(`Security group '${sel[0].group}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Manage Rules",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openGroupRulesModal(sel[0]),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Security Group '${sel[0].group}'`,
                  message: `Permanently delete security group '${sel[0].group}' and all its rules?`,
                  confirmLabel: "Delete Group",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/firewall/groups/${enc(sel[0].group)}`);
                showToast(`Security group '${sel[0].group}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "group", label: "Security Group", mono: true },
            { key: "rule_count", label: "Rules", mono: true },
            { key: "comment", label: "Comment", render: (g) => g.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "aliases") {
      bodySlot.appendChild(
        createDataTable({
          rows: aliases,
          rowKey: (a) => a.name,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Add Alias",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Firewall Alias",
                  submitLabel: "Add Alias",
                  width: 480,
                  schema: [
                    { name: "name", label: "Alias Name", type: "text", required: true, placeholder: "office_vpn" },
                    { name: "cidr", label: "IP / CIDR", type: "text", required: true, placeholder: "10.50.0.0/24" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/cluster/firewall/aliases", vals);
                    showToast(`Alias '${vals.name}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Alias: ${sel[0].name}`,
                  submitLabel: "Save",
                  width: 480,
                  schema: [
                    { name: "cidr", label: "IP / CIDR", type: "text", required: true },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  initialValues: sel[0],
                  onSubmit: async (vals) => {
                    await apiPut(`/api/cluster/firewall/aliases/${enc(sel[0].name)}`, {
                      ...vals,
                      digest: sel[0].digest,
                    });
                    showToast(`Alias '${sel[0].name}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Alias '${sel[0].name}'`,
                  message: `Remove firewall alias '${sel[0].name}' (${sel[0].cidr})?`,
                  confirmLabel: "Delete Alias",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/firewall/aliases/${enc(sel[0].name)}`);
                showToast(`Alias '${sel[0].name}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "name", label: "Alias", mono: true },
            { key: "cidr", label: "IP / CIDR", mono: true },
            { key: "comment", label: "Comment", render: (a) => a.comment || "—" },
          ],
        }).element
      );
      return;
    }

    bodySlot.appendChild(
      createDataTable({
        rows: ipsets,
        rowKey: (s) => s.name,
        selectable: true,
        onRowClick: (s) => openIpsetEntriesModal(s),
        toolbarActions: [
          {
            label: "+ Create IPSet",
            variant: "primary",
            onClick: () =>
              openSchemaModal({
                title: "Create Firewall IPSet",
                submitLabel: "Create IPSet",
                width: 480,
                schema: [
                  { name: "name", label: "IPSet Name", type: "text", required: true, placeholder: "k8s-nodes" },
                  { name: "comment", label: "Comment", type: "text" },
                ],
                onSubmit: async (vals) => {
                  await apiPost("/api/cluster/firewall/ipset", vals);
                  showToast(`IPSet '+${vals.name}' created`, "ok");
                  await refresh();
                },
              }),
          },
          {
            label: "Manage Entries",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => sel[0] && openIpsetEntriesModal(sel[0]),
          },
          {
            label: "Delete",
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              if (!sel[0]) return;
              const ok = await confirmModal({
                title: `Delete IPSet '+${sel[0].name}'`,
                message: `Permanently delete IPSet '+${sel[0].name}' and all its entries?`,
                confirmLabel: "Delete IPSet",
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/cluster/firewall/ipset/${enc(sel[0].name)}`);
              showToast(`IPSet '+${sel[0].name}' deleted`, "ok");
              await refresh();
            },
          },
        ],
        columns: [
          { key: "name", label: "IPSet Name", mono: true, render: (s) => `+${s.name}` },
          { key: "entry_count", label: "Entries", mono: true },
          { key: "comment", label: "Comment", render: (s) => s.comment || "—" },
        ],
      }).element
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (rules.length === 0 && !peekApiCache("/api/cluster/firewall/options").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 5, cols: 7 }));
    }
    try {
      const swr = { freshMs: 4000, force, signal: abortCtrl.signal };
      const [oRes, lRes, rRes, gRes, aRes, iRes] = await Promise.all([
        apiGetSwr("/api/cluster/firewall/options", swr),
        apiGetSwr("/api/cluster/firewall/lockout-check", swr),
        apiGetSwr("/api/cluster/firewall/rules", swr),
        apiGetSwr("/api/cluster/firewall/groups", swr),
        apiGetSwr("/api/cluster/firewall/aliases", swr),
        apiGetSwr("/api/cluster/firewall/ipset", swr),
      ]);
      if (destroyed) return;
      options = oRes.data || {};
      lockout = lRes.data || null;
      rules = rRes.data || [];
      groups = gRes.data || [];
      aliases = aRes.data || [];
      ipsets = iRes.data || [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {
      tracer.refreshTargets();
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
      tracer.destroy();
    },
  };
}

/**
 * Reusable scoped Firewall panel for Node (with Anti-Lockout Guard) & Guest contexts.
 */
export function mountScopedFirewallView(container, { scope, node, guestType, vmid }) {
  let destroyed = false;
  let options = {};
  let rules = [];
  let rulesTable = null;
  let pendingHighlightPos = null;

  const initialHl = consumeFirewallRuleHighlight();
  if (initialHl && initialHl.scope === scope && Number.isInteger(initialHl.pos)) {
    pendingHighlightPos = initialHl.pos;
  }

  const baseUrl =
    scope === "node"
      ? `/api/nodes/${enc(node)}/firewall`
      : `/api/nodes/${enc(node)}/guests/${enc(guestType)}/${vmid}/firewall`;
  const titleLabel =
    scope === "node"
      ? `Node ${node} Firewall`
      : `${String(guestType).toUpperCase()} ${vmid} Firewall`;

  const optSlot = el("div");
  const tracerSlot = el("div", { className: "fwsim-slot" });
  const ruleSlot = el("div");
  clear(container);
  container.append(optSlot, tracerSlot, ruleSlot);

  const tracer = createFirewallPacketTracer({
    scope,
    node,
    guestType,
    vmid,
    onJumpToRule: ({ scope: winScope, pos }) => {
      if (winScope !== scope) return false;
      pendingHighlightPos = pos;
      if (rulesTable) {
        rulesTable.highlightRow(pos, { scroll: true });
      }
      return true;
    },
    onQuickCreateAllowRule: (initialValues, { target, rerun }) => {
      let postUrl = `${baseUrl}/rules`;
      let modalTitle = `Quick-Create Allow Rule (${titleLabel})`;
      if (
        scope === "node" &&
        target?.scope === "guest" &&
        target.node &&
        target.guest_type &&
        target.vmid
      ) {
        postUrl = `/api/nodes/${enc(target.node)}/guests/${enc(target.guest_type)}/${target.vmid}/firewall/rules`;
        modalTitle = `Quick-Create Allow Rule (${String(target.guest_type).toUpperCase()} ${target.vmid})`;
      }
      openSchemaModal({
        title: modalTitle,
        submitLabel: "Create Allow Rule",
        width: 580,
        schema: buildFirewallRuleSchema(null),
        initialValues,
        onSubmit: async (vals) => {
          await apiPost(postUrl, vals);
          showToast("Quick allow rule created", "ok");
          await refresh(true);
          if (typeof rerun === "function") {
            await rerun();
          }
        },
      });
    },
  });
  tracerSlot.appendChild(tracer.element);

  function render() {
    clear(optSlot);
    const enableCb = el("input", { type: "checkbox", checked: isTruthy(options.enable) });
    const policyInSel = el(
      "select",
      {},
      ...["DROP", "REJECT", "ACCEPT"].map((p) =>
        el("option", { value: p, text: p, selected: (options.policy_in || "DROP") === p })
      )
    );
    const policyOutSel = el(
      "select",
      {},
      ...["ACCEPT", "DROP", "REJECT"].map((p) =>
        el("option", { value: p, text: p, selected: (options.policy_out || "ACCEPT") === p })
      )
    );
    const saveBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      text: "Save Options",
      onClick: async () => {
        const payload =
          scope === "node"
            ? {
                enable: enableCb.checked,
                digest: options.digest,
              }
            : {
                enable: enableCb.checked,
                policy_in: policyInSel.value,
                policy_out: policyOutSel.value,
                digest: options.digest,
              };
        try {
          await apiPut(`${baseUrl}/options`, payload);
          showToast(`${titleLabel} options saved`, "ok");
          await refresh();
        } catch (err) {
          if (err.code === "FIREWALL_LOCKOUT_RISK") {
            openAntiLockoutGuardModal({
              err,
              pendingPayload: payload,
              optionsUrl: `${baseUrl}/options`,
              addRuleUrl: `${baseUrl}/rules`,
              onSuccess: refresh,
            });
          } else {
            showToast(err.message, "err");
          }
        }
      },
    });

    const optionFields = [
      el("label", { className: "sf-checkbox-row" }, enableCb, el("span", { text: "Enable Firewall" })),
    ];
    if (scope !== "node") {
      optionFields.push(
        el("div", { className: "field" }, el("label", { text: "Input Policy" }), policyInSel),
        el("div", { className: "field" }, el("label", { text: "Output Policy" }), policyOutSel)
      );
    }

    optSlot.appendChild(
      el(
        "div",
        { className: "card", style: { marginBottom: "12px" } },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: `${titleLabel} Options` }),
          badge(isTruthy(options.enable) ? "Enabled" : "Disabled", isTruthy(options.enable) ? "ok" : "warn")
        ),
        el("div", { className: "sf-grid" }, ...optionFields),
        el("div", { className: "actions-row", style: { marginTop: "10px" } }, saveBtn)
      )
    );

    clear(ruleSlot);
    rulesTable = createDataTable({
      rows: rules,
      rowKey: (r) => r.pos,
      rowDataset: (r) => ({ fwRulePos: String(r.pos), fwRuleScope: scope }),
      selectable: true,
      toolbarActions: [
        {
          label: "+ Add Rule",
          variant: "primary",
          onClick: () =>
            openSchemaModal({
              title: `Add Rule (${titleLabel})`,
              submitLabel: "Add Rule",
              width: 580,
              schema: buildFirewallRuleSchema(null),
              initialValues: { type: "in", action: "ACCEPT", proto: "tcp", log: "nolog", enable: true },
              onSubmit: async (vals) => {
                await apiPost(`${baseUrl}/rules`, vals);
                showToast("Firewall rule added", "ok");
                await refresh();
              },
            }),
        },
        {
          label: "Edit",
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) =>
            sel[0] &&
            openSchemaModal({
              title: `Edit Rule #${sel[0].pos} (${titleLabel})`,
              submitLabel: "Save Rule",
              width: 580,
              schema: buildFirewallRuleSchema(sel[0]),
              initialValues: { ...sel[0], enable: isTruthy(sel[0].enable) },
              onSubmit: async (vals) => {
                await apiPut(`${baseUrl}/rules/${sel[0].pos}`, {
                  ...vals,
                  digest: sel[0].digest,
                });
                showToast(`Rule #${sel[0].pos} updated`, "ok");
                await refresh();
              },
            }),
        },
        {
          label: "Delete",
          variant: "danger",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: async (sel) => {
            if (!sel[0]) return;
            const ok = await confirmModal({
              title: `Delete Rule #${sel[0].pos}`,
              message: `Remove firewall rule #${sel[0].pos} from ${titleLabel}?`,
              confirmLabel: "Delete",
              danger: true,
            });
            if (!ok) return;
            await apiDelete(`${baseUrl}/rules/${sel[0].pos}`);
            showToast(`Rule #${sel[0].pos} deleted`, "ok");
            await refresh();
          },
        },
        {
          label: "⏱ Time-Machine",
          variant: "secondary",
          onClick: () =>
            openTimeMachineModal({
              scope: "firewall",
              resourceId: scope === "node" ? `node:${node}` : `guest:${vmid}`,
              resourceLabel: `${titleLabel} Rules`,
              onRestored: () => refresh(true),
            }),
        },
      ],
      columns: [
        { key: "pos", label: "#", mono: true },
        { key: "enable", label: "On", render: (r) => (isTruthy(r.enable) ? badge("On", "ok") : badge("Off")) },
        { key: "type", label: "Dir", mono: true },
        { key: "action", label: "Action", render: (r) => badge(r.action, r.action === "ACCEPT" ? "ok" : "warn") },
        { key: "source", label: "Source", mono: true, render: (r) => r.source || "any" },
        { key: "proto", label: "Proto", mono: true, render: (r) => r.macro || r.proto || "any" },
        { key: "dport", label: "DPort", mono: true, render: (r) => r.dport || "any" },
        { key: "comment", label: "Comment", render: (r) => r.comment || "—" },
      ],
    });
    ruleSlot.appendChild(rulesTable.element);
    if (pendingHighlightPos !== null) {
      rulesTable.highlightRow(pendingHighlightPos, { scroll: true });
    }
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (rules.length === 0 && !peekApiCache(`${baseUrl}/options`).hit) {
      clear(ruleSlot);
      ruleSlot.appendChild(skeletonTable({ rows: 4, cols: 7 }));
    }
    try {
      const swr = { freshMs: 4000, force, signal: abortCtrl.signal };
      const [oRes, rRes] = await Promise.all([
        apiGetSwr(`${baseUrl}/options`, swr),
        apiGetSwr(`${baseUrl}/rules`, swr),
      ]);
      if (destroyed) return;
      options = oRes.data || {};
      rules = rRes.data || [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(optSlot);
      optSlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {
      tracer.refreshTargets();
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
      tracer.destroy();
    },
  };
}

// =============================================================================
// 8. Access Control (Users, API Tokens 1-Time Secret, Groups, Pools, Roles, ACL, Realms, 2FA)
// =============================================================================

function openOneTimeTokenSecretModal(tokenData) {
  let fullHeaderBox = null;
  let secretBox = null;
  const fullHeader = `PVEAPIToken=${tokenData.full_tokenid}=${tokenData.value}`;

  openModal({
    title: "API Token Created — Copy Secret Now",
    subtitle: `Token ID: ${tokenData.full_tokenid}`,
    width: 600,
    closeOnBackdrop: false,
    onClose: () => {
      // Scrub one-time secret from DOM immediately on close
      if (fullHeaderBox) fullHeaderBox.textContent = "";
      if (secretBox) secretBox.textContent = "";
    },
    renderBody: (bodyEl) => {
      secretBox = el("div", { className: "secret-copy-box mono", text: tokenData.value || "" });
      fullHeaderBox = el("div", { className: "secret-copy-box mono", text: fullHeader });
      bodyEl.append(
        el("div", {
          className: "notice warn",
          text: "IMPORTANT: This API token secret is displayed ONLY ONCE and will never be shown again. Store it securely now.",
        }),
        el(
          "div",
          { className: "field", style: { marginBottom: "10px" } },
          el("label", { text: "One-Time Token Secret (UUID)" }),
          secretBox
        ),
        el(
          "div",
          { className: "field" },
          el("label", { text: "Authorization Header Value" }),
          fullHeaderBox
        )
      );
    },
    actions: [
      {
        label: "Copy Secret",
        variant: "secondary",
        onClick: async () => {
          const ok = await copyTextToClipboard(tokenData.value || "");
          showToast(ok ? "Token secret copied to clipboard" : "Copy failed — select manually", ok ? "ok" : "warn");
        },
      },
      {
        label: "Copy Full PVEAPIToken",
        variant: "primary",
        onClick: async () => {
          const ok = await copyTextToClipboard(fullHeader);
          showToast(ok ? "PVEAPIToken copied to clipboard" : "Copy failed — select manually", ok ? "ok" : "warn");
        },
      },
      {
        label: "I Have Saved It",
        variant: "secondary",
        onClick: (m) => m.close(),
      },
    ],
  });
}

function mountAccessControlTab(container) {
  let destroyed = false;
  let subTab = "users";
  let users = [];
  let tokens = [];
  let groups = [];
  let pools = [];
  let roles = [];
  let availablePrivs = [];
  let acls = [];
  let realms = [];
  let tfaRows = [];
  let mcpTokens = [];

  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(subTabsSlot, bodySlot);

  function render() {
    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "users", label: `Users (${users.length})` },
          { id: "tokens", label: `API Tokens (${tokens.length})` },
          { id: "groups", label: `Groups (${groups.length})` },
          { id: "pools", label: `Pools (${pools.length})` },
          { id: "roles", label: `Roles (${roles.length})` },
          { id: "acl", label: `Permissions (${acls.length})` },
          { id: "realms", label: `Realms (${realms.length})` },
          { id: "tfa", label: `2FA / TOTP (${tfaRows.length})` },
          { id: "mcp-keys", label: `MCP Keys (${mcpTokens.filter((t) => !t.revoked).length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);

    if (subTab === "users") {
      bodySlot.appendChild(
        createDataTable({
          rows: users,
          rowKey: (u) => u.userid,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Add User",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Proxmox User",
                  submitLabel: "Create User",
                  width: 560,
                  schema: [
                    { name: "userid", label: "User ID (<name>@<realm>)", type: "text", required: true, placeholder: "alice@pve" },
                    { name: "password", label: "Initial Password", type: "password", placeholder: "Required for pve realm" },
                    { name: "firstname", label: "First Name", type: "text" },
                    { name: "lastname", label: "Last Name", type: "text" },
                    { name: "email", label: "Email", type: "text", placeholder: "alice@example.com" },
                    { name: "groups", label: "Groups (comma-separated)", type: "text", placeholder: "developers" },
                    { name: "comment", label: "Comment", type: "text" },
                    { name: "enable", label: "Enabled", type: "checkbox", checkboxLabel: "Account is enabled", default: true },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/access/users", vals);
                    showToast(`User '${vals.userid}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit User: ${sel[0].userid}`,
                  submitLabel: "Save User",
                  width: 540,
                  schema: [
                    { name: "firstname", label: "First Name", type: "text" },
                    { name: "lastname", label: "Last Name", type: "text" },
                    { name: "email", label: "Email", type: "text" },
                    { name: "groups", label: "Groups", type: "text" },
                    { name: "comment", label: "Comment", type: "text" },
                    { name: "enable", label: "Enabled", type: "checkbox", checkboxLabel: "Account is enabled" },
                  ],
                  initialValues: { ...sel[0], enable: isTruthy(sel[0].enable) },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/access/users/${enc(sel[0].userid)}`, vals);
                    showToast(`User '${sel[0].userid}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Set Password",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Set Password: ${sel[0].userid}`,
                  submitLabel: "Update Password",
                  width: 440,
                  schema: [
                    { name: "password", label: "New Password", type: "password", required: true, placeholder: "Minimum 5 characters" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPut(`/api/access/users/${enc(sel[0].userid)}/password`, {
                      password: vals.password,
                    });
                    showToast(`Password updated for ${sel[0].userid}`, "ok");
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0].userid === "root@pam",
              onClick: async (sel) => {
                const u = sel[0];
                if (!u) return;
                const ok = await confirmModal({
                  title: `Delete User '${u.userid}'`,
                  message: `Permanently delete user '${u.userid}' and revoke their API tokens?`,
                  confirmLabel: "Delete User",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/access/users/${enc(u.userid)}`);
                showToast(`User '${u.userid}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "userid", label: "User ID", mono: true },
            { key: "enable", label: "State", render: (u) => (isTruthy(u.enable) ? badge("Enabled", "ok") : badge("Disabled", "warn")) },
            { key: "firstname", label: "Name", render: (u) => `${u.firstname || ""} ${u.lastname || ""}`.trim() || "—" },
            { key: "email", label: "Email", render: (u) => u.email || "—" },
            { key: "groups", label: "Groups", render: (u) => u.groups || "—" },
            { key: "keys", label: "2FA", render: (u) => (u.keys ? badge("TFA Active", "ok") : badge("None")) },
            { key: "comment", label: "Comment", render: (u) => u.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "tokens") {
      bodySlot.appendChild(
        createDataTable({
          rows: tokens,
          rowKey: (t) => t.full_tokenid,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Create API Token",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create API Token",
                  subtitle: "The generated secret UUID will be shown exactly once upon creation",
                  submitLabel: "Generate Token",
                  width: 520,
                  schema: [
                    {
                      name: "userid",
                      label: "User",
                      type: "select",
                      required: true,
                      options: users.map((u) => ({ value: u.userid, label: u.userid })),
                    },
                    { name: "tokenid", label: "Token ID", type: "text", required: true, placeholder: "terraform-ci" },
                    { name: "privsep", label: "Privilege Separation", type: "checkbox", checkboxLabel: "Restrict token via explicit ACLs (recommended)", default: true },
                    { name: "comment", label: "Comment", type: "text", placeholder: "Automation token" },
                  ],
                  initialValues: { userid: users[0]?.userid || "root@pam", privsep: true },
                  onSubmit: async (vals) => {
                    const res = await apiPost(
                      `/api/access/users/${enc(vals.userid)}/tokens/${enc(vals.tokenid.trim())}`,
                      {
                        comment: vals.comment || undefined,
                        privsep: Boolean(vals.privsep),
                      }
                    );
                    await refresh();
                    openOneTimeTokenSecretModal(res.data);
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit API Token: ${sel[0].full_tokenid}`,
                  submitLabel: "Save Token",
                  width: 480,
                  schema: [
                    { name: "privsep", label: "Privilege Separation", type: "checkbox", checkboxLabel: "Restrict token via explicit ACLs" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  initialValues: {
                    privsep: isTruthy(sel[0].privsep),
                    comment: sel[0].comment || "",
                  },
                  onSubmit: async (vals) => {
                    await apiPut(
                      `/api/access/users/${enc(sel[0].userid)}/tokens/${enc(sel[0].tokenid)}`,
                      {
                        comment: vals.comment ?? "",
                        privsep: Boolean(vals.privsep),
                      }
                    );
                    showToast(`Token '${sel[0].full_tokenid}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Revoke",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const t = sel[0];
                if (!t) return;
                const ok = await confirmModal({
                  title: `Revoke API Token '${t.full_tokenid}'`,
                  message: `Immediately revoke token '${t.full_tokenid}'? Any clients using it will lose access.`,
                  confirmLabel: "Revoke Token",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/access/users/${enc(t.userid)}/tokens/${enc(t.tokenid)}`);
                showToast(`Token '${t.full_tokenid}' revoked`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "full_tokenid", label: "Full Token ID", mono: true },
            { key: "privsep", label: "Privilege Separation", render: (t) => (isTruthy(t.privsep) ? badge("Separated", "info") : badge("Full User", "warn")) },
            { key: "expire", label: "Expires", mono: true, render: (t) => (t.expire ? formatTimestamp(t.expire) : "Never") },
            { key: "comment", label: "Comment", render: (t) => t.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "groups") {
      bodySlot.appendChild(
        createDataTable({
          rows: groups,
          rowKey: (g) => g.groupid,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Create Group",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Access Group",
                  submitLabel: "Create Group",
                  width: 480,
                  schema: [
                    { name: "groupid", label: "Group ID", type: "text", required: true, placeholder: "auditors" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/access/groups", vals);
                    showToast(`Group '${vals.groupid}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Access Group: ${sel[0].groupid}`,
                  submitLabel: "Save Group",
                  width: 480,
                  schema: [{ name: "comment", label: "Comment", type: "text" }],
                  initialValues: { comment: sel[0].comment || "" },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/access/groups/${enc(sel[0].groupid)}`, {
                      comment: vals.comment ?? "",
                    });
                    showToast(`Group '${sel[0].groupid}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Group '${sel[0].groupid}'`,
                  message: `Permanently delete access group '${sel[0].groupid}'?`,
                  confirmLabel: "Delete Group",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/access/groups/${enc(sel[0].groupid)}`);
                showToast(`Group '${sel[0].groupid}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "groupid", label: "Group ID", mono: true },
            { key: "users", label: "Members", mono: true, render: (g) => g.users || "—" },
            { key: "comment", label: "Comment", render: (g) => g.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "pools") {
      bodySlot.appendChild(
        createDataTable({
          rows: pools,
          rowKey: (p) => p.poolid,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Create Pool",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Resource Pool",
                  submitLabel: "Create Pool",
                  width: 480,
                  schema: [
                    { name: "poolid", label: "Pool ID", type: "text", required: true, placeholder: "qa-lab" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/pools", vals);
                    showToast(`Pool '${vals.poolid}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Assign VMs",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Update Pool Members: ${sel[0].poolid}`,
                  submitLabel: "Update Pool",
                  width: 500,
                  schema: [
                    { name: "vms", label: "VMIDs (comma-separated)", type: "text", placeholder: "102,103" },
                    { name: "storage", label: "Storages (comma-separated)", type: "text", placeholder: "local-nvme,ceph-rbd" },
                    { name: "comment", label: "Comment", type: "text" },
                    { name: "delete", label: "Remove Listed Members", type: "checkbox", checkboxLabel: "Remove listed VMIDs/storages instead of adding", default: false },
                  ],
                  initialValues: { comment: sel[0].comment || "", storage: "", delete: false },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/pools/${enc(sel[0].poolid)}`, vals);
                    showToast(`Pool '${sel[0].poolid}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Resource Pool '${sel[0].poolid}'`,
                  message: `Remove resource pool '${sel[0].poolid}'? Member guests and storages will not be deleted.`,
                  confirmLabel: "Delete Pool",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/pools/${enc(sel[0].poolid)}`);
                showToast(`Pool '${sel[0].poolid}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "poolid", label: "Pool ID", mono: true },
            {
              key: "members",
              label: "Members",
              mono: true,
              render: (p) => (Array.isArray(p.members) && p.members.length ? p.members.join(", ") : "—"),
            },
            { key: "comment", label: "Comment", render: (p) => p.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "roles") {
      const supportsVmMonitor = getState().meta?.capabilities?.supports_vm_monitor_priv !== false;
      const shownPrivs = availablePrivs.filter((p) => supportsVmMonitor || p !== "VM.Monitor");
      bodySlot.appendChild(
        createDataTable({
          rows: roles,
          rowKey: (r) => r.roleid,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Create Role",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Custom RBAC Role",
                  subtitle: `Available privileges: ${shownPrivs.slice(0, 8).join(", ")}...`,
                  submitLabel: "Create Role",
                  width: 580,
                  schema: [
                    { name: "roleid", label: "Role ID", type: "text", required: true, placeholder: "BackupOperator" },
                    {
                      name: "privs",
                      label: "Privileges (comma-separated)",
                      type: "textarea",
                      required: true,
                      placeholder: "VM.Audit,VM.Backup,Datastore.Audit",
                    },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/access/roles", vals);
                    showToast(`Role '${vals.roleid}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || isTruthy(sel[0].special),
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Custom Role: ${sel[0].roleid}`,
                  subtitle: `Available privileges: ${shownPrivs.slice(0, 8).join(", ")}...`,
                  submitLabel: "Save Role",
                  width: 580,
                  schema: [
                    {
                      name: "privs",
                      label: "Privileges (comma-separated)",
                      type: "textarea",
                      required: true,
                    },
                  ],
                  initialValues: { privs: sel[0].privs || "" },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/access/roles/${enc(sel[0].roleid)}`, {
                      privs: vals.privs,
                    });
                    showToast(`Role '${sel[0].roleid}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || isTruthy(sel[0].special),
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Role '${sel[0].roleid}'`,
                  message: `Permanently delete custom RBAC role '${sel[0].roleid}'?`,
                  confirmLabel: "Delete Role",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/access/roles/${enc(sel[0].roleid)}`);
                showToast(`Role '${sel[0].roleid}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "roleid", label: "Role", mono: true },
            { key: "special", label: "Type", render: (r) => (isTruthy(r.special) ? badge("Built-in") : badge("Custom", "info")) },
            { key: "privs", label: "Privileges", mono: true, render: (r) => r.privs || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "acl") {
      bodySlot.appendChild(
        createDataTable({
          rows: acls,
          rowKey: (a) => `${a.path}|${a.type}|${a.ugid}|${a.roleid}`,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Grant Permission",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Add ACL Permission",
                  submitLabel: "Grant Permission",
                  width: 540,
                  schema: [
                    { name: "path", label: "Object Path", type: "text", required: true, default: "/", placeholder: "/, /vms/100, /pool/production, /storage/local" },
                    { name: "subject_type", label: "Subject Type", type: "select", default: "user", options: ["user", "group", "token"] },
                    { name: "ugid", label: "User / Group / Token ID", type: "text", required: true, placeholder: "ops@pve or developers or root@pam!panel" },
                    {
                      name: "roles",
                      label: "Role",
                      type: "select",
                      required: true,
                      options: roles.map((r) => ({ value: r.roleid, label: r.roleid })),
                    },
                    { name: "propagate", label: "Propagate", type: "checkbox", checkboxLabel: "Propagate permission to child paths", default: true },
                  ],
                  initialValues: { path: "/", subject_type: "user", roles: roles[0]?.roleid || "PVEAuditor", propagate: true },
                  onSubmit: async (vals) => {
                    const body = { path: vals.path.trim(), roles: vals.roles, propagate: Boolean(vals.propagate) };
                    if (vals.subject_type === "group") body.groups = vals.ugid.trim();
                    else if (vals.subject_type === "token") body.tokens = vals.ugid.trim();
                    else body.users = vals.ugid.trim();
                    await apiPut("/api/access/acl", body);
                    showToast(`ACL granted on ${vals.path}`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Revoke",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                const a = sel[0];
                if (!a) return;
                const ok = await confirmModal({
                  title: "Revoke ACL Permission",
                  message: `Revoke role '${a.roleid}' for ${a.type} '${a.ugid}' on '${a.path}'?`,
                  confirmLabel: "Revoke",
                  danger: true,
                });
                if (!ok) return;
                const body = { path: a.path, roles: a.roleid, delete: true };
                if (a.type === "group") body.groups = a.ugid;
                else if (a.type === "token") body.tokens = a.ugid;
                else body.users = a.ugid;
                await apiPut("/api/access/acl", body);
                showToast(`Revoked ${a.roleid} for ${a.ugid} on ${a.path}`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "path", label: "Path", mono: true },
            { key: "type", label: "Type", render: (a) => badge(a.type, "info") },
            { key: "ugid", label: "Principal", mono: true },
            { key: "roleid", label: "Role", render: (a) => badge(a.roleid, "ok") },
            { key: "propagate", label: "Propagate", render: (a) => (isTruthy(a.propagate) ? "Yes" : "No") },
          ],
        }).element
      );
      return;
    }

    if (subTab === "realms") {
      bodySlot.appendChild(
        createDataTable({
          rows: realms,
          rowKey: (r) => r.realm,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Add Realm",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Add Authentication Realm",
                  submitLabel: "Add Realm",
                  width: 560,
                  schema: [
                    { name: "realm", label: "Realm ID", type: "text", required: true, placeholder: "corp-ldap" },
                    { name: "type", label: "Type", type: "select", required: true, default: "openid", options: ["openid", "ldap", "ad"] },
                    { name: "issuer-url", label: "OIDC Issuer URL", type: "text", placeholder: "https://idp.example.com", visibleWhen: (v) => v.type === "openid" },
                    { name: "client-id", label: "OIDC Client ID", type: "text", visibleWhen: (v) => v.type === "openid" },
                    { name: "client-key", label: "OIDC Client Secret (write-only)", type: "password", visibleWhen: (v) => v.type === "openid" },
                    { name: "server1", label: "LDAP / AD Server", type: "text", placeholder: "ldap.example.com", visibleWhen: (v) => v.type !== "openid" },
                    { name: "base_dn", label: "Base DN", type: "text", placeholder: "dc=example,dc=com", visibleWhen: (v) => v.type === "ldap" },
                    { name: "domain", label: "AD Domain", type: "text", placeholder: "corp.example.com", visibleWhen: (v) => v.type === "ad" },
                    { name: "bind_dn", label: "Bind DN", type: "text", placeholder: "cn=bind,dc=example,dc=com", visibleWhen: (v) => v.type !== "openid" },
                    { name: "bind_pw", label: "Bind Password (write-only)", type: "password", visibleWhen: (v) => v.type !== "openid" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/access/domains", vals);
                    showToast(`Realm '${vals.realm}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Realm: ${sel[0].realm} (${sel[0].type})`,
                  submitLabel: "Save Realm",
                  width: 540,
                  schema: [
                    ...(sel[0].type === "openid"
                      ? [
                          { name: "issuer-url", label: "OIDC Issuer URL", type: "text" },
                          { name: "client-id", label: "OIDC Client ID", type: "text" },
                          { name: "client-key", label: "OIDC Client Secret (write-only)", type: "password", placeholder: "Leave blank to keep existing" },
                        ]
                      : sel[0].type === "ldap" || sel[0].type === "ad"
                        ? [
                            { name: "server1", label: "LDAP / AD Server", type: "text" },
                            { name: "bind_dn", label: "Bind DN", type: "text" },
                            { name: "bind_pw", label: "Bind Password (write-only)", type: "password", placeholder: "Leave blank to keep existing" },
                          ]
                        : []),
                    { name: "default", label: "Default Realm", type: "checkbox", checkboxLabel: "Use as default login realm" },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  initialValues: {
                    ...sel[0],
                    default: isTruthy(sel[0].default),
                    "client-key": "",
                    bind_pw: "",
                  },
                  onSubmit: async (vals) => {
                    const body = { ...vals };
                    if (!body["client-key"]) delete body["client-key"];
                    if (!body.bind_pw) delete body.bind_pw;
                    await apiPut(`/api/access/domains/${enc(sel[0].realm)}`, body);
                    showToast(`Realm '${sel[0].realm}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0].realm === "pam" || sel[0].realm === "pve",
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Realm '${sel[0].realm}'`,
                  message: `Permanently delete authentication realm '${sel[0].realm}'?`,
                  confirmLabel: "Delete Realm",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/access/domains/${enc(sel[0].realm)}`);
                showToast(`Realm '${sel[0].realm}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "realm", label: "Realm", mono: true },
            { key: "type", label: "Type", render: (r) => badge(r.type, "info") },
            { key: "default", label: "Default", render: (r) => (isTruthy(r.default) ? badge("Default", "ok") : "—") },
            { key: "tfa", label: "TFA Policy", render: (r) => r.tfa || "—" },
            { key: "comment", label: "Comment", render: (r) => r.comment || "—" },
          ],
        }).element
      );
      return;
    }

    if (subTab === "mcp-keys") {
      bodySlot.appendChild(renderMcpTokensTable(mcpTokens, { onRefresh: refresh }));
      return;
    }

    bodySlot.appendChild(
      createDataTable({
        rows: tfaRows,
        rowKey: (t) => `${t.userid}|${t.id}`,
        selectable: true,
        toolbarActions: [
          {
            label: "+ Add TOTP 2FA",
            variant: "primary",
            onClick: () =>
              openSchemaModal({
                title: "Register TOTP 2FA Factor",
                submitLabel: "Generate TOTP",
                width: 480,
                schema: [
                  { name: "userid", label: "User", type: "select", required: true, options: users.map((u) => ({ value: u.userid, label: u.userid })) },
                  { name: "description", label: "Device Description", type: "text", required: true, placeholder: "YubiKey / Authenticator App" },
                ],
                initialValues: { userid: users[0]?.userid || "root@pam", description: "Authenticator App" },
                onSubmit: async (vals) => {
                  const res = await apiPost(`/api/access/tfa/${enc(vals.userid)}`, {
                    type: "totp",
                    description: vals.description,
                  });
                  await refresh();
                  const d = res.data || {};
                  let uriBox = null;
                  openModal({
                    title: "TOTP Factor Created (One-Time Setup)",
                    subtitle: `User: ${vals.userid}`,
                    width: 560,
                    closeOnBackdrop: false,
                    onClose: () => {
                      if (uriBox) uriBox.textContent = "";
                      d.totp_uri = "";
                      d.secret = "";
                    },
                    renderBody: (b) => {
                      uriBox = el("div", { className: "secret-copy-box mono", text: d.totp_uri || "" });
                      b.append(
                        el("div", {
                          className: "notice warn",
                          text: "Scan or import this TOTP URI into your authenticator app now. The secret is not stored in plaintext for future viewing.",
                        }),
                        el("div", { className: "field" }, el("label", { text: "TOTP Setup URI" }), uriBox)
                      );
                    },
                    actions: [
                      {
                        label: "Copy URI",
                        variant: "secondary",
                        onClick: async () => {
                          const ok = await copyTextToClipboard(d.totp_uri || "");
                          showToast(
                            ok ? "TOTP setup URI copied" : "Copy failed — select manually",
                            ok ? "ok" : "warn"
                          );
                        },
                      },
                      { label: "Done", variant: "primary", onClick: (m) => m.close() },
                    ],
                  });
                },
              }),
          },
          {
            label: "Edit",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) =>
              sel[0] &&
              openSchemaModal({
                title: `Edit 2FA Factor: ${sel[0].userid}`,
                submitLabel: "Save 2FA Factor",
                width: 480,
                schema: [
                  { name: "description", label: "Device Description", type: "text", required: true },
                  { name: "enable", label: "Enabled", type: "checkbox", checkboxLabel: "Factor is active" },
                ],
                initialValues: {
                  description: sel[0].description || "",
                  enable: isTruthy(sel[0].enable),
                },
                onSubmit: async (vals) => {
                  await apiPut(`/api/access/tfa/${enc(sel[0].userid)}/${enc(sel[0].id)}`, {
                    description: vals.description,
                    enable: Boolean(vals.enable),
                  });
                  showToast(`Updated 2FA factor for ${sel[0].userid}`, "ok");
                  await refresh();
                },
              }),
          },
          {
            label: "Remove",
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              const t = sel[0];
              if (!t) return;
              const ok = await confirmModal({
                title: `Remove 2FA Factor for ${t.userid}`,
                message: `Remove 2FA factor '${t.description || t.id}' from '${t.userid}'?`,
                confirmLabel: "Remove Factor",
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/access/tfa/${enc(t.userid)}/${enc(t.id)}`);
              showToast(`2FA factor removed for ${t.userid}`, "ok");
              await refresh();
            },
          },
        ],
        columns: [
          { key: "userid", label: "User", mono: true },
          { key: "type", label: "Type", render: (t) => badge(t.type || "totp", "info") },
          { key: "description", label: "Description" },
          { key: "created", label: "Created", mono: true, render: (t) => formatTimestamp(t.created) },
          { key: "enable", label: "Status", render: (t) => (isTruthy(t.enable) ? badge("Active", "ok") : badge("Disabled", "warn")) },
        ],
      }).element
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (users.length === 0 && !peekApiCache("/api/access/users").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 5, cols: 6 }));
    }
    try {
      const swr = { freshMs: 4000, force, signal: abortCtrl.signal };
      const [uRes, tRes, gRes, pRes, rRes, aRes, dRes, tfaRes, mcpRes] = await Promise.all([
        apiGetSwr("/api/access/users", swr),
        apiGetSwr("/api/access/tokens", swr),
        apiGetSwr("/api/access/groups", swr),
        apiGetSwr("/api/pools", swr),
        apiGetSwr("/api/access/roles", swr),
        apiGetSwr("/api/access/acl", swr),
        apiGetSwr("/api/access/domains", swr),
        apiGetSwr("/api/access/tfa", swr),
        apiGetSwr("/api/mcp/tokens", swr),
      ]);
      if (destroyed) return;
      users = uRes.data || [];
      tokens = tRes.data || [];
      groups = gRes.data || [];
      pools = pRes.data || [];
      roles = rRes.data || [];
      availablePrivs = rRes.available_privileges || [];
      acls = aRes.data || [];
      realms = dRes.data || [];
      mcpTokens = mcpRes.data || [];
      tfaRows = [];
      for (const userGroup of tfaRes.data || []) {
        for (const entry of userGroup.entries || []) {
          tfaRows.push({ ...entry, userid: userGroup.userid });
        }
      }
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 9. Notifications (PVE 8.1+ Capability-Gated) & Datacenter ACME
// =============================================================================

function mountNotificationsAcmeTab(container) {
  let destroyed = false;
  let subTab = "endpoints";
  let notifData = null;
  let acmeData = null;

  const subTabsSlot = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(subTabsSlot, bodySlot);

  function openEndpointModal(kind, existing = null) {
    const isEdit = Boolean(existing);
    const schemas = {
      smtp: [
        ...(isEdit ? [] : [{ name: "name", label: "Endpoint Name", type: "text", required: true, placeholder: "alert-smtp" }]),
        { name: "server", label: "SMTP Server", type: "text", required: true, placeholder: "smtp.example.com" },
        { name: "port", label: "Port", type: "number", default: 587 },
        { name: "mode", label: "TLS Mode", type: "select", default: "starttls", options: ["starttls", "tls", "insecure"] },
        { name: "from-address", label: "From Address", type: "text", required: true, placeholder: "pve@example.com" },
        { name: "mailto", label: "Recipient Email(s)", type: "text", placeholder: "ops@example.com" },
        { name: "username", label: "SMTP Username", type: "text" },
        { name: "password", label: "SMTP Password (write-only)", type: "password", placeholder: isEdit ? "Leave blank to keep existing" : "" },
        { name: "disable", label: "Disable", type: "checkbox", checkboxLabel: "Disable this endpoint", default: false },
        { name: "comment", label: "Comment", type: "text" },
      ],
      gotify: [
        ...(isEdit ? [] : [{ name: "name", label: "Endpoint Name", type: "text", required: true, placeholder: "mobile-gotify" }]),
        { name: "server", label: "Gotify Server URL", type: "text", required: true, placeholder: "https://gotify.example.com" },
        { name: "token", label: "App Token (write-only)", type: "password", required: !isEdit, placeholder: isEdit ? "Leave blank to keep existing" : "" },
        { name: "disable", label: "Disable", type: "checkbox", checkboxLabel: "Disable this endpoint", default: false },
        { name: "comment", label: "Comment", type: "text" },
      ],
      webhook: [
        ...(isEdit ? [] : [{ name: "name", label: "Endpoint Name", type: "text", required: true, placeholder: "slack-webhook" }]),
        { name: "url", label: "Webhook URL", type: "text", required: true, placeholder: "https://hooks.example.com/pve" },
        { name: "method", label: "HTTP Method", type: "select", default: "post", options: ["post", "put", "get"] },
        { name: "secret", label: "Webhook Secret (write-only)", type: "password", placeholder: isEdit ? "Leave blank to keep existing" : "" },
        { name: "disable", label: "Disable", type: "checkbox", checkboxLabel: "Disable this endpoint", default: false },
        { name: "comment", label: "Comment", type: "text" },
      ],
    };

    openSchemaModal({
      title: isEdit
        ? `Edit ${kind.toUpperCase()} Endpoint: ${existing.name}`
        : `Add ${kind.toUpperCase()} Notification Endpoint`,
      submitLabel: isEdit ? "Save Endpoint" : "Create Endpoint",
      width: 560,
      schema: schemas[kind],
      initialValues: isEdit
        ? {
            ...existing,
            disable: isTruthy(existing.disable),
            password: "",
            token: "",
            secret: "",
          }
        : {},
      onSubmit: async (vals) => {
        const body = { ...vals };
        if (isEdit) {
          if (!body.password) delete body.password;
          if (!body.token) delete body.token;
          if (!body.secret) delete body.secret;
          await apiPut(`/api/cluster/notifications/endpoints/${kind}/${enc(existing.name)}`, {
            ...body,
            digest: existing.digest,
          });
          showToast(`${kind.toUpperCase()} endpoint '${existing.name}' updated`, "ok");
        } else {
          await apiPost(`/api/cluster/notifications/endpoints/${kind}`, body);
          showToast(`${kind.toUpperCase()} endpoint '${vals.name}' created`, "ok");
        }
        await refresh();
      },
    });
  }

  function render() {
    clear(subTabsSlot);
    subTabsSlot.appendChild(
      buildSubTabs(
        [
          { id: "endpoints", label: "Notification Endpoints (8.1+)" },
          { id: "matchers", label: `Matchers (${(notifData?.matchers || []).length})` },
          { id: "acme", label: `Datacenter ACME (${(acmeData?.accounts || []).length})` },
        ],
        subTab,
        (next) => {
          subTab = next;
          render();
        }
      )
    );

    clear(bodySlot);
    if (subTab === "endpoints" || subTab === "matchers") {
      if (!notifData?.supported) {
        bodySlot.appendChild(
          el("div", {
            className: "notice warn",
            text: `Proxmox Notification System requires Proxmox VE 8.1 or newer (detected ${notifData?.pve_version || "older"}).`,
          })
        );
        return;
      }

      if (subTab === "endpoints") {
        const merged = [
          ...(notifData.smtp || []).map((e) => ({ ...e, kind: "smtp", target_detail: `${e.server || ""}:${e.port || 587}` })),
          ...(notifData.gotify || []).map((e) => ({ ...e, kind: "gotify", target_detail: e.server || "—" })),
          ...(notifData.webhook || []).map((e) => ({ ...e, kind: "webhook", target_detail: e.url || "—" })),
        ];
        bodySlot.appendChild(
          createDataTable({
            rows: merged,
            rowKey: (e) => `${e.kind}|${e.name}`,
            selectable: true,
            toolbarActions: [
              { label: "+ SMTP", variant: "primary", onClick: () => openEndpointModal("smtp") },
              { label: "+ Gotify", variant: "secondary", onClick: () => openEndpointModal("gotify") },
              { label: "+ Webhook", variant: "secondary", onClick: () => openEndpointModal("webhook") },
              {
                label: "Edit",
                variant: "secondary",
                requiresSelection: true,
                isDisabled: (sel) => sel.length !== 1,
                onClick: (sel) => sel[0] && openEndpointModal(sel[0].kind, sel[0]),
              },
              {
                label: "Test",
                variant: "secondary",
                requiresSelection: true,
                isDisabled: (sel) => sel.length !== 1,
                onClick: async (sel) => {
                  if (!sel[0]) return;
                  await apiPost(`/api/cluster/notifications/targets/${enc(sel[0].name)}/test`, {});
                  showToast(`Test notification sent to '${sel[0].name}'`, "ok");
                },
              },
              {
                label: "Delete",
                variant: "danger",
                requiresSelection: true,
                isDisabled: (sel) => sel.length !== 1,
                onClick: async (sel) => {
                  if (!sel[0]) return;
                  const ok = await confirmModal({
                    title: `Delete Endpoint '${sel[0].name}'`,
                    message: `Remove ${sel[0].kind.toUpperCase()} notification endpoint '${sel[0].name}'?`,
                    confirmLabel: "Delete Endpoint",
                    danger: true,
                  });
                  if (!ok) return;
                  await apiDelete(`/api/cluster/notifications/endpoints/${sel[0].kind}/${enc(sel[0].name)}`);
                  showToast(`Endpoint '${sel[0].name}' deleted`, "ok");
                  await refresh();
                },
              },
            ],
            columns: [
              { key: "name", label: "Name", mono: true },
              { key: "kind", label: "Type", render: (e) => badge(e.kind.toUpperCase(), "info") },
              { key: "target_detail", label: "Server / URL", mono: true },
              { key: "disable", label: "Status", render: (e) => (isTruthy(e.disable) ? badge("Disabled", "warn") : badge("Enabled", "ok")) },
              { key: "comment", label: "Comment", render: (e) => e.comment || "—" },
            ],
          }).element
        );
        return;
      }

      bodySlot.appendChild(
        createDataTable({
          rows: notifData.matchers || [],
          rowKey: (m) => m.name,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Add Matcher",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Create Notification Matcher",
                  submitLabel: "Create Matcher",
                  width: 520,
                  schema: [
                    { name: "name", label: "Matcher Name", type: "text", required: true, placeholder: "critical-only" },
                    { name: "target", label: "Targets (comma-separated)", type: "text", required: true, placeholder: "ops-mail,ops-gotify" },
                    { name: "match-severity", label: "Match Severity", type: "text", placeholder: "warning,error" },
                    { name: "mode", label: "Mode", type: "select", default: "all", options: ["all", "any"] },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  onSubmit: async (vals) => {
                    await apiPost("/api/cluster/notifications/matchers", vals);
                    showToast(`Matcher '${vals.name}' created`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit Notification Matcher: ${sel[0].name}`,
                  submitLabel: "Save Matcher",
                  width: 520,
                  schema: [
                    { name: "target", label: "Targets (comma-separated)", type: "text", required: true },
                    { name: "match-severity", label: "Match Severity", type: "text" },
                    { name: "mode", label: "Mode", type: "select", options: ["all", "any"] },
                    { name: "comment", label: "Comment", type: "text" },
                  ],
                  initialValues: {
                    target: Array.isArray(sel[0].target) ? sel[0].target.join(",") : sel[0].target || "",
                    "match-severity": sel[0]["match-severity"] || "",
                    mode: sel[0].mode || "all",
                    comment: sel[0].comment || "",
                  },
                  onSubmit: async (vals) => {
                    await apiPut(`/api/cluster/notifications/matchers/${enc(sel[0].name)}`, {
                      ...vals,
                      digest: sel[0].digest,
                    });
                    showToast(`Matcher '${sel[0].name}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete Matcher '${sel[0].name}'`,
                  message: `Remove notification matcher '${sel[0].name}'?`,
                  confirmLabel: "Delete Matcher",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/notifications/matchers/${enc(sel[0].name)}`);
                showToast(`Matcher '${sel[0].name}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "name", label: "Matcher", mono: true },
            { key: "target", label: "Targets", mono: true, render: (m) => (Array.isArray(m.target) ? m.target.join(", ") : m.target || "—") },
            { key: "match-severity", label: "Severity", mono: true, render: (m) => m["match-severity"] || "all" },
            { key: "mode", label: "Mode", render: (m) => badge(m.mode || "all") },
            { key: "comment", label: "Comment", render: (m) => m.comment || "—" },
          ],
        }).element
      );
      return;
    }

    // Datacenter ACME Accounts & Challenge Plugins
    bodySlot.append(
      el(
        "div",
        { className: "card", style: { marginBottom: "12px" } },
        el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "ACME Accounts" })),
        createDataTable({
          rows: acmeData?.accounts || [],
          rowKey: (a) => a.name,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Register Account",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Register Datacenter ACME Account",
                  submitLabel: "Register",
                  width: 520,
                  schema: [
                    { name: "name", label: "Account Name", type: "text", required: true, default: "staging", placeholder: "default or staging" },
                    { name: "contact", label: "Contact Email", type: "text", required: true, placeholder: "admin@example.com" },
                    {
                      name: "directory",
                      label: "ACME Directory",
                      type: "select",
                      default: "https://acme-v02.api.letsencrypt.org/directory",
                      options: [
                        { value: "https://acme-v02.api.letsencrypt.org/directory", label: "Let's Encrypt V2 (Production)" },
                        { value: "https://acme-staging-v02.api.letsencrypt.org/directory", label: "Let's Encrypt V2 (Staging)" },
                      ],
                    },
                  ],
                  onSubmit: async (vals) => {
                    const res = await apiPost("/api/cluster/acme/accounts", vals);
                    maybeOpenUpid(res.data?.upid, `ACME account '${vals.name}' registered`);
                    await refresh();
                  },
                }),
            },
            {
              label: "Deactivate",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Deactivate ACME Account '${sel[0].name}'`,
                  message: `Deactivate datacenter ACME account '${sel[0].name}'? Automatic certificate renewals using this account will stop.`,
                  confirmLabel: "Deactivate Account",
                  danger: true,
                });
                if (!ok) return;
                const res = await apiDelete(`/api/cluster/acme/accounts/${enc(sel[0].name)}`);
                maybeOpenUpid(res.data?.upid, `ACME account '${sel[0].name}' deactivated`);
                await refresh();
              },
            },
          ],
          columns: [
            { key: "name", label: "Account", mono: true },
            { key: "contact", label: "Contact" },
            { key: "directory", label: "Directory", mono: true },
            { key: "status", label: "Status", render: (a) => badge(a.status || "valid", "ok") },
          ],
        }).element
      ),
      el(
        "div",
        { className: "card" },
        el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "ACME Challenge Plugins" })),
        createDataTable({
          rows: acmeData?.plugins || [],
          rowKey: (p) => p.plugin,
          selectable: true,
          toolbarActions: [
            {
              label: "+ Add DNS Plugin",
              variant: "primary",
              onClick: () =>
                openSchemaModal({
                  title: "Add ACME DNS Challenge Plugin",
                  submitLabel: "Add Plugin",
                  width: 500,
                  schema: [
                    { name: "id", label: "Plugin ID", type: "text", required: true, placeholder: "route53-prod" },
                    { name: "api", label: "DNS API Provider", type: "text", required: true, placeholder: "cf, aws, ovh, digitalocean" },
                    { name: "validation-delay", label: "Validation Delay (sec)", type: "number", default: 30, min: 0, max: 172800 },
                    {
                      name: "data",
                      label: "API Credentials / Key=Value Data (write-only, never re-displayed)",
                      type: "textarea",
                      rows: 3,
                      placeholder: "CF_Token=...",
                    },
                  ],
                  onSubmit: async (vals) => {
                    const body = { ...vals, type: "dns" };
                    if (!body.data) delete body.data;
                    await apiPost("/api/cluster/acme/plugins", body);
                    showToast(`ACME plugin '${vals.id}' added`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Edit",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0].plugin === "standalone",
              onClick: (sel) =>
                sel[0] &&
                openSchemaModal({
                  title: `Edit ACME Plugin: ${sel[0].plugin}`,
                  submitLabel: "Save Plugin",
                  width: 520,
                  schema: [
                    { name: "api", label: "DNS API Provider", type: "text", required: true },
                    { name: "validation-delay", label: "Validation Delay (sec)", type: "number", min: 0, max: 172800 },
                    {
                      name: "data",
                      label: "API Credentials / Key=Value Data (write-only, leave blank to keep existing)",
                      type: "textarea",
                      rows: 3,
                    },
                  ],
                  initialValues: {
                    api: sel[0].api || "",
                    "validation-delay": sel[0]["validation-delay"] ?? 30,
                    data: "",
                  },
                  onSubmit: async (vals) => {
                    const body = { ...vals, digest: sel[0].digest };
                    if (!body.data) delete body.data;
                    await apiPut(`/api/cluster/acme/plugins/${enc(sel[0].plugin)}`, body);
                    showToast(`ACME plugin '${sel[0].plugin}' updated`, "ok");
                    await refresh();
                  },
                }),
            },
            {
              label: "Delete",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0].plugin === "standalone",
              onClick: async (sel) => {
                if (!sel[0]) return;
                const ok = await confirmModal({
                  title: `Delete ACME Plugin '${sel[0].plugin}'`,
                  message: `Permanently delete ACME DNS challenge plugin '${sel[0].plugin}'?`,
                  confirmLabel: "Delete Plugin",
                  danger: true,
                });
                if (!ok) return;
                await apiDelete(`/api/cluster/acme/plugins/${enc(sel[0].plugin)}`);
                showToast(`ACME plugin '${sel[0].plugin}' deleted`, "ok");
                await refresh();
              },
            },
          ],
          columns: [
            { key: "plugin", label: "Plugin ID", mono: true },
            { key: "type", label: "Type", render: (p) => badge(p.type || "dns", "info") },
            { key: "api", label: "API", mono: true, render: (p) => p.api || "—" },
            { key: "validation-delay", label: "Delay (s)", mono: true },
          ],
        }).element
      )
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (!notifData && !peekApiCache("/api/cluster/notifications").hit) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 4, cols: 5 }));
    }
    try {
      const swr = { freshMs: 4000, force, signal: abortCtrl.signal };
      const [nRes, aRes] = await Promise.all([
        apiGetSwr("/api/cluster/notifications", swr),
        apiGetSwr("/api/cluster/acme", swr),
      ]);
      if (destroyed) return;
      notifData = nRes.data;
      acmeData = aRes.data;
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 10. Cluster PCI / USB Hardware Resource Mappings (PVE 8.0+)
// =============================================================================

function mountResourceMappingsTab(container) {
  let destroyed = false;
  let kind = "pci";
  let pciRows = [];
  let usbRows = [];
  let supported = true;
  let abortCtrl = null;

  const subBar = el("div");
  const bodySlot = el("div");
  clear(container);
  container.append(subBar, bodySlot);

  function openMappingModal(targetKind, existing = null) {
    const isPci = targetKind === "pci";
    const defaultNode = getNodes()[0]?.node || "pve-01";
    const defaultMapLine = isPci
      ? `node=${defaultNode},path=0000:41:00.0,id=10de:26b9`
      : `node=${defaultNode},id=10c4:ea60,path=1-4`;
    openSchemaModal({
      title: existing
        ? `Edit ${targetKind.toUpperCase()} Mapping: ${existing.id}`
        : `Add ${targetKind.toUpperCase()} Resource Mapping`,
      subtitle: "Cluster-wide hardware mapping entries (one node=... property string per line)",
      submitLabel: existing ? t("common.save") : t("common.create"),
      width: 580,
      schema: [
        ...(existing
          ? []
          : [
              {
                name: "id",
                label: "Mapping ID",
                type: "text",
                required: true,
                placeholder: isPci ? "gpu-pool-01" : "zigbee-dongle",
              },
            ]),
        {
          name: "description",
          label: "Description",
          type: "text",
          placeholder: isPci ? "Compute GPU Pool" : "Zigbee USB Coordinator",
        },
        {
          name: "map_lines",
          label: "Node Mapping Entries (one per line)",
          type: "textarea",
          rows: 4,
          required: true,
          placeholder: defaultMapLine,
        },
        ...(isPci
          ? [
              {
                name: "mdev",
                label: "Mediated Devices (mdev / vGPU)",
                type: "checkbox",
                checkboxLabel: "Use with mediated devices (mdev)",
                default: false,
              },
              {
                name: "live_migration_capable",
                label: "Live Migration Capable",
                type: "checkbox",
                checkboxLabel: "Mark PCI mapping as live-migration capable",
                default: false,
              },
            ]
          : []),
      ],
      initialValues: existing
        ? {
            description: existing.description || "",
            map_lines: (existing.map || []).join("\n"),
            mdev: isTruthy(existing.mdev),
            live_migration_capable: isTruthy(existing["live-migration-capable"]),
          }
        : {
            description: "",
            map_lines: defaultMapLine,
            mdev: false,
            live_migration_capable: false,
          },
      onSubmit: async (vals) => {
        const entries = String(vals.map_lines || "")
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
        if (entries.length === 0) {
          throw new Error("Enter at least one node=... mapping entry.");
        }
        if (existing) {
          await apiPut(`/api/cluster/mapping/${targetKind}/${enc(existing.id)}`, {
            description: vals.description ?? "",
            map: entries,
            mdev: isPci ? Boolean(vals.mdev) : undefined,
            "live-migration-capable": isPci ? Boolean(vals.live_migration_capable) : undefined,
            digest: existing.digest,
          });
          showToast(`Updated ${targetKind.toUpperCase()} mapping '${existing.id}'`, "ok");
        } else {
          await apiPost(`/api/cluster/mapping/${targetKind}`, {
            id: vals.id.trim(),
            description: vals.description ?? "",
            map: entries,
            mdev: isPci ? Boolean(vals.mdev) : undefined,
            "live-migration-capable": isPci ? Boolean(vals.live_migration_capable) : undefined,
          });
          showToast(`Created ${targetKind.toUpperCase()} mapping '${vals.id.trim()}'`, "ok");
        }
        await refresh(true);
      },
    });
  }

  function render() {
    clear(subBar);
    clear(bodySlot);
    subBar.appendChild(
      buildSubTabs(
        [
          { id: "pci", label: `${t("mappings.pciTab")} (${pciRows.length})` },
          { id: "usb", label: `${t("mappings.usbTab")} (${usbRows.length})` },
        ],
        kind,
        (next) => {
          kind = next;
          render();
        }
      )
    );

    if (!supported) {
      bodySlot.appendChild(
        el("div", {
          className: "notice warn",
          text: "Cluster PCI/USB Resource Mappings require Proxmox VE 8.0 or newer.",
        })
      );
      return;
    }

    const rows = kind === "pci" ? pciRows : usbRows;
    bodySlot.appendChild(
      createDataTable({
        rows,
        rowKey: (m) => m.id,
        selectable: true,
        searchPlaceholder: `Filter ${kind.toUpperCase()} mappings...`,
        toolbarActions: [
          {
            label: t("mappings.addBtn"),
            variant: "primary",
            onClick: () => openMappingModal(kind, null),
          },
          {
            label: t("common.edit"),
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => sel[0] && openMappingModal(kind, sel[0]),
          },
          {
            label: t("common.delete"),
            variant: "danger",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: async (sel) => {
              const item = sel[0];
              if (!item) return;
              const ok = await confirmModal({
                title: `Delete ${kind.toUpperCase()} Mapping '${item.id}'`,
                message: `Delete cluster ${kind.toUpperCase()} mapping '${item.id}'? Guests referencing it may fail to start.`,
                confirmLabel: t("common.delete"),
                danger: true,
              });
              if (!ok) return;
              await apiDelete(`/api/cluster/mapping/${kind}/${enc(item.id)}`);
              showToast(`Deleted ${kind.toUpperCase()} mapping '${item.id}'`, "ok");
              await refresh(true);
            },
          },
          {
            label: t("common.refresh"),
            variant: "secondary",
            onClick: () => refresh(true),
          },
        ],
        columns: [
          { key: "id", label: "Mapping ID", mono: true },
          {
            key: "description",
            label: "Description",
            render: (m) => m.description || "—",
          },
          {
            key: "map",
            label: "Node / Device Map",
            mono: true,
            render: (m) => {
              const list = Array.isArray(m.map) ? m.map : [];
              const wrap = el("div", { className: "form-stack", style: { gap: "2px" } });
              for (const entry of list) {
                wrap.appendChild(el("div", { className: "mono", text: entry }));
              }
              return wrap;
            },
          },
          ...(kind === "pci"
            ? [
                {
                  key: "mdev",
                  label: "Flags",
                  render: (m) =>
                    el(
                      "div",
                      { className: "pill-row" },
                      isTruthy(m.mdev) ? badge("mdev", "info") : null,
                      isTruthy(m["live-migration-capable"]) ? badge("live-mig", "ok") : null,
                      !isTruthy(m.mdev) && !isTruthy(m["live-migration-capable"]) ? badge("standard") : null
                    ),
                },
              ]
            : []),
        ],
      }).element
    );
  }

  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (pciRows.length === 0 && usbRows.length === 0) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 3, cols: 4 }));
    }
    try {
      const [pRes, uRes] = await Promise.all([
        apiGetSwr("/api/cluster/mapping/pci", { freshMs: 4000, force, signal: abortCtrl.signal }),
        apiGetSwr("/api/cluster/mapping/usb", { freshMs: 4000, force, signal: abortCtrl.signal }),
      ]);
      if (destroyed) return;
      supported = pRes?.supported !== false;
      pciRows = Array.isArray(pRes?.data) ? pRes.data : [];
      usbRows = Array.isArray(uRes?.data) ? uRes.data : [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err.message, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// =============================================================================
// 11. Cluster & PVE 6–9 Compatibility Matrix + Corosync Join/Create Helper
// =============================================================================

function mountCompatTab(container, state) {
  let destroyed = false;
  let revealedTimer = null;
  const meta = state.meta;
  const caps = meta?.capabilities;
  const selfTel = formatSelfTelemetrySummary(meta);
  const rows = [
    ["Panel Version", `${resolveBrandTitle(meta)} v${meta?.panel?.version || "0.2.1"}`],
    ["Auth Mode", `${state.auth.mode}${meta?.mock_pve ? " (--mock-pve simulator)" : ""}`],
    ["Active Upstream", state.snapshot.failover?.active_url || meta?.failover?.active_url || "—"],
    ["Failover Rotations", String(state.snapshot.failover?.failover_count ?? 0)],
    ["Poll Interval", `${meta?.poll_interval_ms || 2500} ms (single-flight SSE)`],
    ["Proxmox VE Version", caps ? `${caps.version.raw_version} (release ${caps.version.release})` : "Pending"],
    [
      "RRD Timeframe Engine",
      caps?.rrd_v2_timeframes
        ? "RRD v2 (PVE 9+ day/month/year/decade)"
        : "RRD v1 (PVE 6-8 hour/day/week/month/year)",
    ],
    ["Default VM CPU", caps?.vm_defaults?.default_cpu_type || "x86-64-v2-AES"],
    [
      "URL Download & OVA / ESXi Import",
      caps?.supports_download_url ? "Supported (PVE 8.2+)" : "Requires PVE 8.2+",
    ],
    [
      "OCI / Docker Registry Pull",
      caps?.supports_oci_registry_pull ? "Supported (PVE 8.4+)" : "Requires PVE 8.4+",
    ],
    [
      "Cluster PCI / USB Mappings",
      caps?.supports_hardware_mappings ? "Supported (PVE 8.0+)" : "Requires PVE 8.0+",
    ],
  ];
  const table = el("table", { className: "kv-table" });
  for (const [k, v] of rows) {
    table.appendChild(el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: v })));
  }
  const pills = el("div", { className: "pill-row", style: { marginTop: "12px" } });
  if (caps) {
    pills.append(
      badge(`SDN: ${caps.has_sdn ? "enabled" : "off"}`, caps.has_sdn ? "ok" : ""),
      badge(`Ceph: ${caps.has_ceph ? "enabled" : "off"}`, caps.has_ceph ? "ok" : ""),
      badge(`HA: ${caps.has_ha ? "enabled" : "off"}`, caps.has_ha ? "ok" : ""),
      badge(`Notifications: ${caps.supports_notifications_api ? "enabled (8.1+)" : "off"}`, caps.supports_notifications_api ? "ok" : ""),
      badge(`OVA/URL Import: ${caps.supports_download_url ? "enabled (8.2+)" : "requires 8.2+"}`, caps.supports_download_url ? "ok" : ""),
      badge(`OCI Pull: ${caps.supports_oci_registry_pull ? "enabled (8.4+)" : "requires 8.4+"}`, caps.supports_oci_registry_pull ? "ok" : ""),
      badge(`HW Mappings: ${caps.supports_hardware_mappings ? "enabled (8.0+)" : "requires 8.0+"}`, caps.supports_hardware_mappings ? "ok" : ""),
      badge(`GlusterFS: ${caps.supports_glusterfs ? "supported" : "removed (PVE 9+)"}`),
      badge(`HA Maintenance: ${caps.supports_ha_node_maintenance ? "yes (9.3+)" : "requires 9.3+"}`)
    );
  }

  // Corosync Ring & Join / Create Helper Card
  const corosyncNodesHost = el("div", { className: "muted", text: "Loading Corosync ring nodes..." });
  const joinSecretBox = el("div", { className: "form-stack", dataset: { corosyncJoinBox: "1" }, hidden: true, style: { marginTop: "10px" } });
  const joinPre = el("pre", { className: "journal-viewer mono" });
  let revealedJoinText = "";

  function scrubJoinSecretDom() {
    if (revealedTimer) {
      clearTimeout(revealedTimer);
      revealedTimer = null;
    }
    revealedJoinText = "";
    joinPre.textContent = "";
    joinSecretBox.hidden = true;
  }

  joinSecretBox.append(
    el(
      "div",
      { className: "actions-row" },
      badge("Sensitive Join Info (auto-scrubbed)", "warn"),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: t("corosync.copyJoin"),
        onClick: async () => {
          if (!revealedJoinText) return;
          const ok = await copyTextToClipboard(revealedJoinText);
          showToast(ok ? t("common.copied") : "Clipboard copy failed", ok ? "ok" : "warn");
        },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { corosyncScrubBtn: "1" },
        text: t("corosync.hideScrub"),
        onClick: () => scrubJoinSecretDom(),
      })
    ),
    joinPre
  );

  async function revealJoinInfo() {
    const ok = await confirmModal({
      title: "Reveal Corosync Join Information",
      message: "Join info contains sensitive cluster authentication material. Reveal temporarily with 1-click copy and auto-scrub?",
      confirmLabel: t("corosync.revealJoin"),
    });
    if (!ok || destroyed) return;
    try {
      const headers = new Headers();
      const csrf = getCsrfToken();
      if (csrf) headers.set("X-Panel-CSRF", csrf);
      const cid = getActiveClusterId();
      if (cid) headers.set("X-Cluster-Id", cid);
      const resp = await fetch("/api/cluster/config/join?reveal=1", {
        method: "GET",
        headers,
        credentials: "same-origin",
      });
      const json = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(json?.error?.message || `Failed to reveal join info (HTTP ${resp.status})`);
      }
      if (destroyed) return;
      const d = json?.data || {};
      revealedJoinText = d.serialized_join_info || JSON.stringify(d, null, 2);
      joinPre.textContent = `Peer IP: ${d.ring0_addr || "—"}\nFingerprint: ${d.fingerprint || "—"}\nEncoded Join Info: ${revealedJoinText}`;
      joinSecretBox.hidden = false;
      if (revealedTimer) clearTimeout(revealedTimer);
      revealedTimer = setTimeout(() => scrubJoinSecretDom(), 30000);
    } catch (err) {
      showToast(`Reveal join info failed: ${err.message}`, "err");
    }
  }

  function openCreateClusterModal() {
    openSchemaModal({
      title: "Create Corosync Cluster",
      subtitle: "Initialize a new Proxmox VE Corosync cluster configuration",
      submitLabel: "Create Cluster",
      width: 500,
      schema: [
        { name: "clustername", label: "Cluster Name (<= 15 chars)", type: "text", required: true, placeholder: "prod-dc-01" },
        { name: "link0", label: "Link 0 (Ring 0 IP)", type: "text", placeholder: "192.168.10.11" },
        { name: "link1", label: "Link 1 (Optional Failover IP)", type: "text", placeholder: "10.254.0.11" },
      ],
      onSubmit: async (vals) => {
        const res = await apiPost("/api/cluster/config", {
          clustername: vals.clustername.trim(),
          link0: vals.link0?.trim() || undefined,
          link1: vals.link1?.trim() || undefined,
        });
        maybeOpenUpid(res?.data?.upid, `Created Corosync cluster '${vals.clustername.trim()}'`);
        loadCorosync();
      },
    });
  }

  function openJoinClusterModal() {
    openSchemaModal({
      title: "Join Existing Corosync Cluster",
      subtitle: "Join this node to a peer cluster using its IP address and TLS fingerprint",
      submitLabel: "Join Cluster",
      width: 540,
      schema: [
        { name: "hostname", label: "Peer Node IP / Hostname", type: "text", required: true, placeholder: "192.168.10.11" },
        { name: "fingerprint", label: "Peer TLS Fingerprint", type: "text", required: true, placeholder: "AA:BB:CC:..." },
        { name: "password", label: "Peer root@pam Password", type: "password", autocomplete: "current-password" },
        { name: "link0", label: "Local Link 0 IP", type: "text", placeholder: "192.168.10.13" },
      ],
      onSubmit: async (vals) => {
        const pw = vals.password || "";
        vals.password = "";
        const res = await apiPost("/api/cluster/config/join", {
          hostname: vals.hostname.trim(),
          fingerprint: vals.fingerprint.trim(),
          password: pw || undefined,
          link0: vals.link0?.trim() || undefined,
        });
        maybeOpenUpid(res?.data?.upid, `Joined Corosync cluster peer '${vals.hostname.trim()}'`);
        loadCorosync();
      },
    });
  }

  async function loadCorosync() {
    try {
      const res = await apiGet("/api/cluster/config/nodes");
      if (destroyed) return;
      const list = Array.isArray(res?.data) ? res.data : [];
      clear(corosyncNodesHost);
      corosyncNodesHost.appendChild(
        createDataTable({
          rows: list,
          rowKey: (n) => n.name || String(n.nodeid),
          searchPlaceholder: "Filter Corosync nodes...",
          columns: [
            { key: "name", label: "Node", mono: true },
            { key: "nodeid", label: "Node ID", mono: true },
            { key: "quorum_votes", label: "Votes", mono: true },
            { key: "ring0_addr", label: "Ring 0 (Link 0)", mono: true },
            { key: "ring1_addr", label: "Ring 1 (Link 1)", mono: true, render: (n) => n.ring1_addr || "—" },
            {
              key: "online",
              label: "Status",
              render: (n) => (isTruthy(n.online) ? badge("Online", "ok") : badge("Offline", "err")),
            },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) {
        clear(corosyncNodesHost);
        corosyncNodesHost.appendChild(errorBanner(err.message, () => loadCorosync()));
      }
    }
  }

  const corosyncCard = el(
    "div",
    { className: "card", dataset: { corosyncPanel: "1" }, style: { marginTop: "12px" } },
    el(
      "div",
      { className: "card-header" },
      el("h3", { className: "card-title", text: t("corosync.title") }),
      el(
        "div",
        { className: "actions-row" },
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: t("corosync.createCluster"),
          onClick: () => openCreateClusterModal(),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: t("corosync.joinCluster"),
          onClick: () => openJoinClusterModal(),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          dataset: { corosyncRevealBtn: "1" },
          text: t("corosync.revealJoin"),
          onClick: () => revealJoinInfo(),
        })
      )
    ),
    corosyncNodesHost,
    joinSecretBox
  );

  const selfTelTable = el("table", { className: "kv-table" });
  for (const [k, v, ds] of [
    [t("settings.runtimeMode"), selfTel.runtimeMode, { compatSelfRuntime: selfTel.runtimeMode }],
    [t("settings.rssMemory"), selfTel.rssText, { compatSelfRss: selfTel.rssText }],
    [t("settings.processPid"), selfTel.pidText, { compatSelfPid: selfTel.pidText }],
    [t("settings.panelUptime"), selfTel.uptimeText, { compatSelfUptime: selfTel.uptimeText }],
  ]) {
    selfTelTable.appendChild(
      el("tr", {}, el("th", { text: k }), el("td", { className: "mono", dataset: ds, text: v }))
    );
  }
  const selfTelemetryCard = el(
    "div",
    { className: "card", dataset: { compatSelfTelemetry: "1" } },
    el(
      "div",
      { className: "card-header" },
      el("h3", { className: "card-title", text: t("settings.selfTelemetry") }),
      badge(selfTel.runtimeMode, selfTel.runtimeVariant)
    ),
    selfTelTable
  );

  clear(container);
  container.append(
    selfTelemetryCard,
    el(
      "div",
      { className: "card" },
      el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "Cluster & PVE 6–9 Compatibility Matrix" })),
      table,
      pills
    ),
    corosyncCard
  );
  loadCorosync();
  return {
    update() {},
    destroy() {
      destroyed = true;
      scrubJoinSecretDom();
    },
  };
}

// =============================================================================
// Public Mount Dispatcher
// =============================================================================

export function mountDatacenterView(container, tab, state) {
  switch (tab) {
    case "summary":
      return mountOverviewTab(container);
    case "galaxy":
      return mountFleetGalaxyView(container);
    case "matrix":
    case "3d": {
      clear(container);
      const matrixView = createPrism3dView({ scope: "cluster", overlayToolbar: true });
      container.appendChild(matrixView.element);
      return {
        update() {
          matrixView.update();
        },
        destroy() {
          matrixView.destroy();
        },
      };
    }
    case "advisor": {
      clear(container);
      const advisorFull = createAdvisorInsightsCard({ scope: "cluster", compact: false });
      container.appendChild(advisorFull.element);
      return {
        update() {},
        destroy() {
          advisorFull.destroy();
        },
      };
    }
    case "blueprints":
      return mountBlueprintsStudio(container);
    case "bulk":
    case "resources":
      return mountBulkOpsTab(container, state);
    case "storage":
      return mountStoragePluginsTab(container);
    case "backup":
      return mountBackupReplicationTab(container);
    case "ha":
      return mountHaTab(container);
    case "sdn":
      return mountSdnTab(container);
    case "topology": {
      clear(container);
      const topo = createTopologyMapView({ mode: "cluster" });
      container.appendChild(topo.element);
      return {
        update() {},
        destroy() {
          topo.destroy();
        },
      };
    }
    case "firewall":
      return mountFirewallTab(container);
    case "access":
      return mountAccessControlTab(container);
    case "mappings":
      return mountResourceMappingsTab(container);
    case "notifications":
      return mountNotificationsAcmeTab(container);
    case "compat":
      return mountCompatTab(container, state);
    default:
      return mountOverviewTab(container);
  }
}

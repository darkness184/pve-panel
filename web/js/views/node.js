/**
 * Phase 6: Node Administration Views
 * - Summary (Live KPIs, RRD Telemetry, Reboot/Shutdown/WoL, Bulk Start/Stop/Evacuate All Guests)
 * - System (Services Start/Restart/Stop, Journal/Syslog Live Viewer, DNS/Time/Hostname, /etc/hosts)
 * - Network CRUD (vmbr/bond/vlan/eth + SHA1 digest + Pending /etc/network/interfaces Diff + Apply/Revert)
 * - Disks & Local Storage (Physical Disks + SMART modal + GPT/Wipe, ZFS Create/Status/Scrub, LVM/LVM-Thin/Directory)
 * - Ceph Overview (Health, Monitors, OSDs, Pools)
 * - APT Updates & 1-Click Repo Switcher (Enterprise <-> No-Subscription <-> Ceph, zero subscription nag)
 * - Certificates (Custom PEM upload + ACME Let's Encrypt Account/Domain/Order/Renew)
 *
 * 100% XSS-safe pure DOM builders — ZERO innerHTML usage.
 */

import {
  apiDelete,
  apiGet,
  apiGetSwr,
  apiPost,
  apiPut,
  fetchNodeRrd,
  isAbortError,
  peekApiCache,
} from "../lib/api.js";
import { createAdvisorInsightsCard, refreshAdvisor } from "../lib/advisor.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatPct,
  formatRate,
  formatUptime,
  skeletonBlock,
  skeletonTable,
} from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import {
  consumeNodeNetworkSubTab,
  consumeNodeSummary3dOpen,
  getNodes,
  openTaskInDrawer,
  selectResource,
  setActiveTab,
} from "../lib/store.js";
import { destroyRrdChart, renderRrdChart } from "../ui/charts.js";
import { createDataTable } from "../ui/data-table.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { createPrism3dView } from "../ui/prism-3d.js";
import { createSchemaForm, openSchemaModal } from "../ui/schema-form.js";
import { createTopologyMapView } from "../ui/topology-map.js";
import { createTimeMachinePanel } from "../ui/time-machine.js";
import { openCreateLxcWizard, openCreateVmWizard } from "./wizards.js";

function encNode(node) {
  return encodeURIComponent(node);
}

function formatDate(unixSecs) {
  const n = Number(unixSecs);
  if (!Number.isFinite(n) || n <= 0) return "—";
  return new Date(n * 1000).toLocaleDateString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

function progressVariant(ratio) {
  if (ratio >= 0.85) return "err";
  if (ratio >= 0.7) return "warn";
  return "ok";
}

/**
 * Classifies a host sensor temperature in °C per docs/09 §6.1:
 * <70°C -> "ok", 70-84.9°C -> "warn", >=85°C -> "err".
 */
export function classifySensorTemp(celsius) {
  const n = Number(celsius);
  if (!Number.isFinite(n)) return "muted";
  if (n >= 85) return "err";
  if (n >= 70) return "warn";
  return "ok";
}

/**
 * Strips control characters, collapses whitespace, and caps length for safe textContent display.
 */
export function sanitizeSensorText(raw, maxLen = 64) {
  return String(raw ?? "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

/**
 * Pure presentation model for Node Summary host thermal (°C) & wattage (W) sensor badges.
 */
export function formatNodeSensorsModel(sensors) {
  if (!sensors || typeof sensors !== "object" || !sensors.available) {
    return {
      available: false,
      tempBadge: null,
      powerBadge: null,
      tooltip: "",
      temperatures: [],
      powerComponents: [],
    };
  }

  const temperatures = Array.isArray(sensors.temperatures)
    ? sensors.temperatures
        .map((item) => {
          const c = Number(item?.celsius);
          if (!Number.isFinite(c) || c < -50 || c > 200) return null;
          return {
            label: sanitizeSensorText(item?.label, 64) || "Sensor",
            celsius: c,
            source: sanitizeSensorText(item?.source, 32) || "sysfs",
          };
        })
        .filter(Boolean)
    : [];

  const powerComponents = Array.isArray(sensors.power_components)
    ? sensors.power_components
        .map((item) => {
          const w = Number(item?.watts);
          if (!Number.isFinite(w) || w < 0 || w > 10000) return null;
          return {
            label: sanitizeSensorText(item?.label, 64) || "Power",
            watts: w,
            source: sanitizeSensorText(item?.source, 32) || "sysfs",
          };
        })
        .filter(Boolean)
    : [];

  const rawHottest = Number(sensors.hottest_celsius);
  const hottestCelsius =
    Number.isFinite(rawHottest) && rawHottest >= -50 && rawHottest <= 200
      ? rawHottest
      : temperatures.length > 0
        ? Math.max(...temperatures.map((x) => x.celsius))
        : null;

  const rawPower = Number(sensors.power_watts);
  const powerWatts =
    Number.isFinite(rawPower) && rawPower >= 0 && rawPower <= 10000
      ? rawPower
      : powerComponents.length > 0
        ? powerComponents.reduce((acc, x) => acc + x.watts, 0)
        : null;

  if (hottestCelsius === null && powerWatts === null) {
    return {
      available: false,
      tempBadge: null,
      powerBadge: null,
      tooltip: "",
      temperatures: [],
      powerComponents: [],
    };
  }

  const tempBadge =
    hottestCelsius !== null
      ? {
          text: t("sensors.tempBadge", { temp: hottestCelsius.toFixed(1) }),
          variant: classifySensorTemp(hottestCelsius),
          celsius: hottestCelsius,
        }
      : null;

  const powerBadge =
    powerWatts !== null
      ? {
          text: t("sensors.powerBadge", { watts: powerWatts.toFixed(1) }),
          variant: "info",
          watts: powerWatts,
        }
      : null;

  const tipLines = [];
  if (temperatures.length > 0) {
    tipLines.push(`${t("sensors.temperaturesTitle")}:`);
    for (const item of temperatures) {
      tipLines.push(`• ${item.label}: ${item.celsius.toFixed(1)}°C (${item.source})`);
    }
  }
  if (powerComponents.length > 0) {
    tipLines.push(`${t("sensors.powerTitle")}:`);
    for (const item of powerComponents) {
      tipLines.push(`• ${item.label}: ${item.watts.toFixed(1)} W (${item.source})`);
    }
  }

  return {
    available: true,
    tempBadge,
    powerBadge,
    tooltip: tipLines.join("\n"),
    temperatures,
    powerComponents,
  };
}

function buildLiveKpiCard(label, initialVal, initialSub = "", ratio = null) {
  const valEl = el("div", { className: "kpi-value", text: initialVal });
  const subEl = el("div", { className: "kpi-sub", text: initialSub });
  const card = el(
    "div",
    { className: "kpi-card" },
    el("div", { className: "kpi-label", text: label }),
    valEl,
    subEl
  );
  let fillEl = null;
  if (ratio !== null && ratio !== undefined) {
    const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
    fillEl = el("div", {
      className: `progress-fill ${progressVariant(ratio)}`,
      style: { width: `${pct}%` },
    });
    card.appendChild(el("div", { className: "progress-track" }, fillEl));
  }
  return {
    element: card,
    update(val, sub, nextRatio) {
      valEl.textContent = val;
      if (sub !== undefined) subEl.textContent = sub;
      if (fillEl && nextRatio !== undefined && nextRatio !== null) {
        const pct = Math.max(0, Math.min(100, Math.round(nextRatio * 100)));
        fillEl.style.width = `${pct}%`;
        fillEl.className = `progress-fill ${progressVariant(nextRatio)}`;
      }
    },
  };
}

function maybeOpenUpid(upid, fallbackMsg) {
  if (typeof upid === "string" && upid.startsWith("UPID:")) {
    openTaskInDrawer(upid);
    showToast(fallbackMsg, "ok");
  } else if (fallbackMsg) {
    showToast(fallbackMsg, "ok");
  }
}

async function runNodePowerAction(nodeName, action) {
  if (action === "reboot" || action === "shutdown") {
    const ok = await confirmModal({
      title: action === "reboot" ? `Reboot Node ${nodeName}` : `Shutdown Node ${nodeName}`,
      message:
        action === "reboot"
          ? `Reboot hypervisor node '${nodeName}'? Running guests on this node will be interrupted unless evacuated first.`
          : `Power off hypervisor node '${nodeName}'? Running guests on this node will be stopped.`,
      confirmLabel: action === "reboot" ? "Reboot Node" : "Shutdown Node",
      danger: true,
    });
    if (!ok) return;
  }
  try {
    const res = await apiPost(`/api/nodes/${encNode(nodeName)}/power`, { action });
    if (action === "wakeonlan") {
      showToast(`Wake-on-LAN sent to ${nodeName} (${res?.data?.mac || "configured MAC"})`, "ok");
    } else {
      maybeOpenUpid(res?.data?.upid, `Node ${nodeName} ${action} initiated`);
    }
  } catch (err) {
    showToast(`Node ${action} failed: ${err.message}`, "err");
  }
}

async function runNodeBulkAction(nodeName, action, onDone) {
  if (action === "migrateall") {
    const peerNodes = getNodes().filter((n) => n.node !== nodeName);
    if (peerNodes.length === 0) {
      showToast("No other cluster nodes available to evacuate guests to.", "warn");
      return;
    }
    openSchemaModal({
      title: `Evacuate All Guests from ${nodeName}`,
      subtitle: "Bulk live/offline migration of all non-template VMs & containers on this node",
      submitLabel: "Evacuate Node",
      width: 520,
      schema: [
        {
          name: "target",
          label: "Target Cluster Node",
          type: "select",
          required: true,
          options: peerNodes.map((n) => ({
            value: n.node,
            label: `${n.node} (${n.status || "online"})`,
          })),
        },
        {
          name: "maxworkers",
          label: "Parallel Workers",
          type: "number",
          min: 1,
          max: 16,
          default: 2,
        },
        {
          name: "with_local_disks",
          label: "Migrate Local Disks",
          type: "checkbox",
          checkboxLabel: "Include guests with local storage disks (with-local-disks)",
          default: true,
        },
      ],
      initialValues: {
        target: peerNodes[0].node,
        maxworkers: 2,
        with_local_disks: true,
      },
      onSubmit: async (vals) => {
        const res = await apiPost(`/api/nodes/${encNode(nodeName)}/bulk`, {
          action: "migrateall",
          target: vals.target,
          maxworkers: Number(vals.maxworkers) || 2,
          with_local_disks: Boolean(vals.with_local_disks),
        });
        maybeOpenUpid(
          res?.data?.upid,
          `Evacuating all guests from ${nodeName} -> ${vals.target}`
        );
        if (typeof onDone === "function") onDone();
      },
    });
    return;
  }

  const label = action === "startall" ? "Start All Guests" : "Stop All Guests";
  const ok = await confirmModal({
    title: `${label} on ${nodeName}`,
    message:
      action === "startall"
        ? `Start all stopped non-template VMs and LXC containers on '${nodeName}'?`
        : `Stop all running VMs and LXC containers on '${nodeName}'?`,
    confirmLabel: label,
    danger: action === "stopall",
  });
  if (!ok) return;

  try {
    const res = await apiPost(`/api/nodes/${encNode(nodeName)}/bulk`, {
      action,
      force: action === "stopall",
    });
    maybeOpenUpid(res?.data?.upid, `${label} queued on ${nodeName}`);
    if (typeof onDone === "function") onDone();
  } catch (err) {
    showToast(`${label} failed: ${err.message}`, "err");
  }
}

export function renderNodeHeaderActions(container, nodeItem, activeTab, { onOpenShell } = {}) {
  clear(container);
  const nodeName = nodeItem.node;
  container.append(
    el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      dataset: { wsCreateVm: "1" },
      text: "+ Create VM",
      onClick: () => openCreateVmWizard({ defaultNode: nodeName }),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { wsCreateCt: "1" },
      text: "+ Create CT",
      onClick: () => openCreateLxcWizard({ defaultNode: nodeName }),
    }),
    el("button", {
      type: "button",
      className: `btn btn-sm ${activeTab === "shell" ? "btn-primary" : "btn-secondary"}`,
      text: ">_ Shell",
      onClick: () => (onOpenShell ? onOpenShell() : setActiveTab("shell")),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "WoL",
      title: "Send Wake-on-LAN magic packet",
      onClick: () => runNodePowerAction(nodeName, "wakeonlan"),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Reboot",
      onClick: () => runNodePowerAction(nodeName, "reboot"),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-danger",
      text: "Shutdown",
      onClick: () => runNodePowerAction(nodeName, "shutdown"),
    })
  );
}

// ---------------------------------------------------------------------------
// 1. Node Summary Tab
// ---------------------------------------------------------------------------

function mountNodeSummaryTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let currentTf = "1H";
  let summaryData = null;
  let sensorsData = node?.sensors || null;
  let summaryAbort = null;
  let sensorsAbort = null;
  let rrdAbort = null;
  let rrdRaf = null;

  clear(container);
  const memRatio = node.maxmem ? node.mem / node.maxmem : 0;
  const diskRatio = node.maxdisk ? node.disk / node.maxdisk : 0;

  const cpuKpi = buildLiveKpiCard(
    "CPU Usage",
    formatPct(node.cpu),
    `${node.maxcpu || 0} CPU threads`,
    node.cpu || 0
  );
  const memKpi = buildLiveKpiCard(
    "Memory",
    formatPct(memRatio),
    `${formatBytes(node.mem)} / ${formatBytes(node.maxmem)}`,
    memRatio
  );
  const diskKpi = buildLiveKpiCard(
    "Root Filesystem",
    formatPct(diskRatio),
    `${formatBytes(node.disk)} / ${formatBytes(node.maxdisk)}`,
    diskRatio
  );
  const loadKpi = buildLiveKpiCard("Load Average", "—", "1m / 5m / 15m");
  const uptimeKpi = buildLiveKpiCard(
    "Uptime & Host",
    formatUptime(node.uptime),
    `Status: ${node.status || "online"}`
  );

  const kpiGrid = el(
    "div",
    { className: "kpi-grid" },
    cpuKpi.element,
    memKpi.element,
    diskKpi.element,
    loadKpi.element,
    uptimeKpi.element
  );

  const hostInfoTable = el("table", { className: "kv-table" });
  const guestBadges = el("div", { className: "pill-row" });
  const sensorsSummaryEl = el("summary", { className: "node-sensors-summary" });
  const sensorsBreakdownBody = el("div", { className: "node-sensors-grid" });
  const sensorsDetailsEl = el(
    "details",
    {
      className: "node-sensors-details",
      dataset: { nodeSensorsBreakdown: "1" },
      hidden: true,
    },
    sensorsSummaryEl,
    sensorsBreakdownBody
  );

  const editConfigBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Edit Node Config / WoL",
    onClick: () => {
      const cfg = summaryData?.config || {};
      openSchemaModal({
        title: `Node ${node.node} Configuration`,
        subtitle: "Host notes and Wake-on-LAN MAC address",
        width: 520,
        schema: [
          {
            name: "wakeonlan",
            label: "Wake-on-LAN MAC Address",
            type: "text",
            placeholder: "BC:24:11:00:00:01",
            help: "Used when waking this node remotely from another cluster node.",
          },
          {
            name: "description",
            label: "Host Description / Notes",
            type: "textarea",
            rows: 3,
          },
        ],
        initialValues: {
          wakeonlan: cfg.wakeonlan || "",
          description: cfg.description || "",
        },
        onSubmit: async (vals) => {
          await apiPut(`/api/nodes/${encNode(node.node)}/config`, {
            wakeonlan: vals.wakeonlan,
            description: vals.description,
            digest: cfg.digest || undefined,
          });
          showToast(`Saved node configuration for ${node.node}`, "ok");
          loadSummary();
        },
      });
    },
  });

  const opsCard = el(
    "div",
    { className: "card" },
    el(
      "div",
      { className: "card-header" },
      el("h3", { className: "card-title", text: `Host Details & Bulk Guest Operations (${node.node})` }),
      el(
        "div",
        { className: "actions-row" },
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Start All Guests",
          onClick: () => runNodeBulkAction(node.node, "startall", loadSummary),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Stop All Guests",
          onClick: () => runNodeBulkAction(node.node, "stopall", loadSummary),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Evacuate All Guests...",
          onClick: () => runNodeBulkAction(node.node, "migrateall", loadSummary),
        }),
        editConfigBtn
      )
    ),
    guestBadges,
    sensorsDetailsEl,
    hostInfoTable
  );

  // RRD Telemetry Section (U7: synced crosshair across CPU, Memory, Network I/O & Disk I/O)
  const tfGroup = el("div", { className: "actions-row" });
  const rrdNote = el("span", { className: "muted mono", text: "" });
  const cpuCanvas = el("canvas");
  const memCanvas = el("canvas");
  const netCanvas = el("canvas");
  const diskCanvas = el("canvas");
  const nodeSyncGroup = `node-rrd-${node.node}`;
  const rrdCard = el(
    "div",
    { className: "card" },
    el(
      "div",
      { className: "card-header" },
      el(
        "div",
        { className: "actions-row" },
        el("h3", { className: "card-title", text: `Node ${node.node} RRD Telemetry` }),
        rrdNote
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

  const advisorCard = createAdvisorInsightsCard({
    scope: "node",
    nodeName: node.node,
    compact: true,
    maxItems: 5,
  });

  // W3-1: Node Summary mini-toggle / compact 3D Basalt Node Preview
  let nodePrismView = null;
  let prismExpanded = consumeNodeSummary3dOpen();
  const prismHost = el("div", { className: "node-prism-host", hidden: !prismExpanded });
  const prismToggleBtn = el("button", {
    type: "button",
    className: `btn btn-sm ${prismExpanded ? "btn-primary" : "btn-secondary"}`,
    dataset: { nodePrismToggle: "1" },
    "aria-expanded": String(prismExpanded),
    text: prismExpanded ? "◈ Hide 3D Node Preview" : "◈ Show 3D Node Preview",
    onClick: () => setNodePrismExpanded(!prismExpanded),
  });
  const nodePrismCard = el(
    "div",
    { className: "card node-prism-card" },
    el(
      "div",
      { className: "card-header" },
      el(
        "div",
        { className: "actions-row" },
        el("h3", { className: "card-title", text: `Basalt 3D Node Twin (${node.node})` }),
        badge("W3-1", "info")
      ),
      el(
        "div",
        { className: "actions-row" },
        prismToggleBtn,
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Full Cluster 3D Matrix →",
          onClick: () => selectResource("datacenter", "matrix"),
        })
      )
    ),
    prismHost
  );

  function setNodePrismExpanded(nextOpen) {
    prismExpanded = Boolean(nextOpen);
    prismToggleBtn.setAttribute("aria-expanded", String(prismExpanded));
    prismToggleBtn.className = `btn btn-sm ${prismExpanded ? "btn-primary" : "btn-secondary"}`;
    prismToggleBtn.textContent = prismExpanded
      ? "◈ Hide 3D Node Preview"
      : "◈ Show 3D Node Preview";
    prismHost.hidden = !prismExpanded;

    if (prismExpanded) {
      if (!nodePrismView) {
        clear(prismHost);
        nodePrismView = createPrism3dView({
          scope: "node",
          nodeName: node.node,
          compact: true,
        });
        prismHost.appendChild(nodePrismView.element);
      }
    } else if (nodePrismView) {
      nodePrismView.destroy();
      nodePrismView = null;
      clear(prismHost);
    }
  }

  container.append(kpiGrid, nodePrismCard, advisorCard.element, opsCard, rrdCard);
  if (prismExpanded) {
    setNodePrismExpanded(true);
  }

  async function loadRrd(tf, force = false) {
    currentTf = tf;
    if (rrdAbort) rrdAbort.abort();
    rrdAbort = new AbortController();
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
      rrdNote.textContent = resp?.pve_timeframe ? `(PVE tf=${resp.pve_timeframe})` : "";
      const hasDiskRate = series.some(
        (pt) => pt.diskread !== undefined || pt.diskwrite !== undefined
      );
      if (rrdRaf !== null) {
        cancelAnimationFrame(rrdRaf);
        rrdRaf = null;
      }
      rrdRaf = requestAnimationFrame(() => {
        rrdRaf = null;
        if (destroyed) return;
        renderRrdChart(
          cpuCanvas,
          series,
          [
            { key: "cpu", label: "CPU" },
            { key: "iowait", label: "I/O Wait" },
          ],
          { unit: "pct", syncGroup: nodeSyncGroup }
        );
        renderRrdChart(
          memCanvas,
          series,
          [
            {
              key: "memused",
              label: "Memory Used",
              transform: (pt) => Number(pt.memused ?? pt.mem ?? 0),
            },
          ],
          { unit: "bytes", syncGroup: nodeSyncGroup }
        );
        renderRrdChart(
          netCanvas,
          series,
          [
            { key: "netin", label: "Net In" },
            { key: "netout", label: "Net Out" },
          ],
          { unit: "rate", syncGroup: nodeSyncGroup }
        );
        if (hasDiskRate) {
          renderRrdChart(
            diskCanvas,
            series,
            [
              { key: "diskread", label: "Disk Read" },
              { key: "diskwrite", label: "Disk Write" },
            ],
            { unit: "rate", syncGroup: nodeSyncGroup }
          );
        } else {
          renderRrdChart(
            diskCanvas,
            series,
            [{ key: "rootused", label: "RootFS Used" }],
            { unit: "bytes", syncGroup: nodeSyncGroup }
          );
        }
      });
    };
    try {
      const resp = await fetchNodeRrd(node.node, tf, {
        force,
        signal: rrdAbort.signal,
        onRevalidate: drawSeries,
      });
      drawSeries(resp);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      rrdNote.textContent = `RRD error: ${err.message}`;
    }
  }

  function renderGuestAndSensorBadges() {
    const g = summaryData?.guests || {};
    clear(guestBadges);
    guestBadges.style.marginBottom = "10px";
    guestBadges.append(
      badge(`VMs: ${g.running_vms ?? 0} running / ${g.stopped_vms ?? 0} stopped`, "ok"),
      badge(`LXC: ${g.running_cts ?? 0} running / ${g.stopped_cts ?? 0} stopped`, "info"),
      badge(`Templates: ${g.templates ?? 0}`),
      badge(`PVE ${summaryData?.compat?.pve_version || "—"}`)
    );

    const model = formatNodeSensorsModel(sensorsData);
    if (!model.available) {
      sensorsDetailsEl.hidden = true;
      clear(sensorsBreakdownBody);
      return;
    }

    if (model.tempBadge) {
      guestBadges.appendChild(
        el("span", {
          className: `badge badge-${model.tempBadge.variant} node-sensor-badge`,
          dataset: {
            nodeSensorTemp: "1",
            sensorVariant: model.tempBadge.variant,
          },
          title: model.tooltip,
          text: model.tempBadge.text,
        })
      );
    }
    if (model.powerBadge) {
      guestBadges.appendChild(
        el("span", {
          className: `badge badge-${model.powerBadge.variant} node-sensor-badge`,
          dataset: { nodeSensorPower: "1" },
          title: model.tooltip,
          text: model.powerBadge.text,
        })
      );
    }

    const totalChannels = model.temperatures.length + model.powerComponents.length;
    if (totalChannels > 0) {
      sensorsDetailsEl.hidden = false;
      sensorsSummaryEl.textContent = t("sensors.detailsToggle", { count: totalChannels });
      clear(sensorsBreakdownBody);
      for (const item of model.temperatures) {
        sensorsBreakdownBody.appendChild(
          el("span", {
            className: `badge badge-${classifySensorTemp(item.celsius)} node-sensor-chip`,
            title: `${item.label} (${item.source})`,
            text: `${item.label}: ${item.celsius.toFixed(1)}°C`,
          })
        );
      }
      for (const item of model.powerComponents) {
        sensorsBreakdownBody.appendChild(
          el("span", {
            className: "badge badge-info node-sensor-chip",
            title: `${item.label} (${item.source})`,
            text: `${item.label}: ${item.watts.toFixed(1)} W`,
          })
        );
      }
    } else {
      sensorsDetailsEl.hidden = true;
      clear(sensorsBreakdownBody);
    }
  }

  async function loadSensors(force = false) {
    if (sensorsAbort) sensorsAbort.abort();
    sensorsAbort = new AbortController();
    const applySensors = (res) => {
      if (destroyed) return;
      if (res?.data && typeof res.data === "object") {
        sensorsData = res.data;
        renderGuestAndSensorBadges();
      }
    };
    try {
      const res = await apiGetSwr(`/api/nodes/${encNode(node.node)}/sensors`, {
        freshMs: 4000,
        force,
        signal: sensorsAbort.signal,
        onRevalidate: applySensors,
      });
      applySensors(res);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      // Optional host sensors degrade quietly without toast/console error spam.
    }
  }

  async function loadSummary(force = false) {
    if (summaryAbort) summaryAbort.abort();
    summaryAbort = new AbortController();
    const applySummary = (res) => {
      if (destroyed) return;
      summaryData = res?.data || {};
      if (summaryData.sensors && typeof summaryData.sensors === "object") {
        sensorsData = summaryData.sensors;
      }
      const st = summaryData.status || {};
      const cfg = summaryData.config || {};

      const loadArr = Array.isArray(st.loadavg) ? st.loadavg : [];
      if (loadArr.length >= 3) {
        loadKpi.update(loadArr.join(" / "), "1m / 5m / 15m load average");
      }
      if (st.cpuinfo?.model) {
        cpuKpi.update(
          formatPct(node.cpu),
          `${st.cpuinfo.cpus || node.maxcpu} threads · ${st.cpuinfo.model}`,
          node.cpu
        );
      }

      renderGuestAndSensorBadges();

      clear(hostInfoTable);
      const rows = [
        ["CPU Model", st.cpuinfo?.model || "—"],
        ["Kernel Version", st.kversion || "—"],
        ["PVE Manager", st.pveversion || "—"],
        [
          "Swap",
          st.swap ? `${formatBytes(st.swap.used)} / ${formatBytes(st.swap.total)}` : "—",
        ],
        [
          "Boot Mode",
          st["boot-info"]
            ? `${st["boot-info"].mode || "efi"}${st["boot-info"].secureboot ? " (Secure Boot)" : ""}`
            : "—",
        ],
        ["Wake-on-LAN MAC", cfg.wakeonlan || "Not configured"],
        ["Description", cfg.description || "—"],
      ];
      for (const [k, v] of rows) {
        hostInfoTable.appendChild(
          el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: String(v) }))
        );
      }
    };

    try {
      const res = await apiGetSwr(`/api/nodes/${encNode(node.node)}/summary`, {
        freshMs: 4000,
        force,
        signal: summaryAbort.signal,
        onRevalidate: applySummary,
      });
      applySummary(res);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      showToast(`Failed to load node summary: ${err.message}`, "err");
    }
  }

  loadSummary(false);
  loadSensors(false);
  loadRrd(currentTf, false);

  return {
    update(nextNode) {
      node = nextNode;
      if (nextNode?.sensors && typeof nextNode.sensors === "object") {
        sensorsData = nextNode.sensors;
        renderGuestAndSensorBadges();
      }
      advisorCard.setNode(node.node);
      if (nodePrismView) {
        nodePrismView.setNode(node.node);
      }
      const mRatio = node.maxmem ? node.mem / node.maxmem : 0;
      const dRatio = node.maxdisk ? node.disk / node.maxdisk : 0;
      cpuKpi.update(
        formatPct(node.cpu),
        summaryData?.status?.cpuinfo?.model
          ? `${node.maxcpu} threads · ${summaryData.status.cpuinfo.model}`
          : `${node.maxcpu} CPU threads`,
        node.cpu
      );
      memKpi.update(
        formatPct(mRatio),
        `${formatBytes(node.mem)} / ${formatBytes(node.maxmem)}`,
        mRatio
      );
      diskKpi.update(
        formatPct(dRatio),
        `${formatBytes(node.disk)} / ${formatBytes(node.maxdisk)}`,
        dRatio
      );
      uptimeKpi.update(formatUptime(node.uptime), `Status: ${node.status || "online"}`);
    },
    refresh() {
      loadSummary(true);
      loadSensors(true);
      loadRrd(currentTf, true);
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
      if (nodePrismView) {
        nodePrismView.destroy();
        nodePrismView = null;
      }
      advisorCard.destroy();
      if (summaryAbort) summaryAbort.abort();
      if (sensorsAbort) sensorsAbort.abort();
      if (rrdAbort) rrdAbort.abort();
    },
  };
}

// ---------------------------------------------------------------------------
// 2. System Tab (Services, Journal/Syslog, DNS & Time & Hostname, /etc/hosts)
// ---------------------------------------------------------------------------

function mountNodeSystemTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let subTab = "services";
  let journalTimer = null;

  clear(container);
  const subBar = el("div", { className: "pill-row" });
  const body = el("div", { className: "form-stack" });
  container.append(subBar, body);

  function stopJournalTimer() {
    if (journalTimer) {
      clearInterval(journalTimer);
      journalTimer = null;
    }
  }

  function renderSubNav() {
    clear(subBar);
    const defs = [
      { id: "services", label: "Services" },
      { id: "journal", label: "Journal / Syslog" },
      { id: "dns-time", label: "DNS, Time & Hostname" },
      { id: "hosts", label: "/etc/hosts" },
    ];
    for (const d of defs) {
      subBar.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${subTab === d.id ? "btn-primary" : "btn-secondary"}`,
          text: d.label,
          onClick: () => {
            subTab = d.id;
            renderSubNav();
            renderSubBody();
          },
        })
      );
    }
  }

  async function renderServices(force = false) {
    const url = `/api/nodes/${encNode(node.node)}/services`;
    if (!peekApiCache(url).hit) {
      clear(body);
      body.appendChild(skeletonTable({ rows: 6, cols: 5 }));
    }
    try {
      const res = await apiGetSwr(url, { freshMs: 4000, force });
      if (destroyed || subTab !== "services") return;
      const rows = res?.data || [];

      const runSvcAction = async (svc, act) => {
        if (act === "stop" || act === "restart") {
          const label = act === "stop" ? "Stop" : "Restart";
          const ok = await confirmModal({
            title: `${label} Service ${svc.service}`,
            message: `${label} systemd service '${svc.service}' on ${node.node}?`,
            confirmLabel: `${label} Service`,
            danger: act === "stop",
          });
          if (!ok) return;
        }
        try {
          const out = await apiPost(
            `/api/nodes/${encNode(node.node)}/services/${encodeURIComponent(svc.service)}/${act}`,
            {}
          );
          maybeOpenUpid(out?.data?.upid, `Service ${svc.service}: ${act} queued`);
          renderServices();
        } catch (err) {
          showToast(`Service ${act} failed: ${err.message}`, "err");
        }
      };

      clear(body);
      body.appendChild(
        createDataTable({
          rows,
          rowKey: (r) => r.service,
          searchPlaceholder: "Filter services...",
          defaultSort: { key: "service", dir: "asc" },
          toolbarActions: [
            { label: "Refresh", variant: "secondary", onClick: () => renderServices(true) },
          ],
          columns: [
            { key: "service", label: "Service", mono: true },
            {
              key: "state",
              label: "State",
              render: (r) =>
                badge(r.state || "unknown", r.state === "running" ? "ok" : "warn"),
            },
            {
              key: "unit-state",
              label: "Unit State",
              mono: true,
              render: (r) => r["unit-state"] || "enabled",
            },
            { key: "desc", label: "Description" },
            {
              key: "actions",
              label: "Actions",
              sortable: false,
              render: (r) =>
                el(
                  "div",
                  { className: "actions-row" },
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "Start",
                    disabled: r.state === "running",
                    onClick: () => runSvcAction(r, "start"),
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "Reload",
                    disabled: r.state !== "running",
                    onClick: () => runSvcAction(r, "reload"),
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-primary",
                    text: "Restart",
                    onClick: () => runSvcAction(r, "restart"),
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-danger",
                    text: "Stop",
                    disabled: r.state !== "running",
                    onClick: () => runSvcAction(r, "stop"),
                  })
                ),
            },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) {
        clear(body);
        body.appendChild(errorBanner(`Failed to load services: ${err.message}`, () => renderServices(true)));
      }
    }
  }

  function renderJournal() {
    stopJournalTimer();
    clear(body);

    let serviceFilter = "";
    let textFilter = "";
    let limit = 200;
    let liveEnabled = false;

    const statusBadge = badge("0 lines");
    const logPre = el("pre", { className: "journal-viewer", text: "Loading journal entries..." });

    const fetchLogs = async () => {
      try {
        const params = new URLSearchParams({ limit: String(limit) });
        if (serviceFilter) params.set("service", serviceFilter);
        if (textFilter) params.set("q", textFilter);
        const res = await apiGet(`/api/nodes/${encNode(node.node)}/journal?${params.toString()}`);
        if (destroyed || subTab !== "journal") return;
        const lines = res?.data?.lines || [];
        statusBadge.textContent = `${lines.length} lines`;
        logPre.textContent =
          lines.length > 0
            ? lines.map((l) => l.t || "").join("\n")
            : "(no matching journal/syslog entries)";
        logPre.scrollTop = logPre.scrollHeight;
      } catch (err) {
        if (!destroyed) logPre.textContent = `Failed to fetch journal: ${err.message}`;
      }
    };

    const svcInput = el("input", {
      type: "text",
      className: "dt-search",
      placeholder: "Service (e.g. pveproxy, systemd)...",
      onInput: (ev) => {
        serviceFilter = ev.target.value.trim();
      },
    });
    const qInput = el("input", {
      type: "search",
      className: "dt-search",
      placeholder: "Filter text...",
      onInput: (ev) => {
        textFilter = ev.target.value.trim();
      },
    });
    const limitSel = el(
      "select",
      {
        style: { width: "auto" },
        onChange: (ev) => {
          limit = Number(ev.target.value) || 200;
          fetchLogs();
        },
      },
      el("option", { value: "100", text: "100 lines" }),
      el("option", { value: "200", text: "200 lines", selected: true }),
      el("option", { value: "500", text: "500 lines" })
    );
    const liveCb = el("input", {
      type: "checkbox",
      checked: false,
      onChange: (ev) => {
        liveEnabled = ev.target.checked;
        stopJournalTimer();
        if (liveEnabled) {
          journalTimer = setInterval(fetchLogs, 3000);
        }
      },
    });

    body.appendChild(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el(
            "div",
            { className: "actions-row" },
            el("h3", { className: "card-title", text: `Live Journal / Syslog (${node.node})` }),
            statusBadge
          ),
          el(
            "div",
            { className: "actions-row" },
            svcInput,
            qInput,
            limitSel,
            el(
              "label",
              { className: "sf-checkbox-row", style: { paddingTop: "0" } },
              liveCb,
              el("span", { text: "Live (3s)" })
            ),
            el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              text: "Refresh",
              onClick: () => fetchLogs(),
            })
          )
        ),
        logPre
      )
    );
    fetchLogs();
  }

  async function renderDnsTime() {
    clear(body);
    const notice = el("div", { className: "notice", text: `Loading DNS, Time & Hostname for ${node.node}...` });
    body.appendChild(notice);
    try {
      const [dnsRes, timeRes, hostRes] = await Promise.all([
        apiGet(`/api/nodes/${encNode(node.node)}/dns`),
        apiGet(`/api/nodes/${encNode(node.node)}/time`),
        apiGet(`/api/nodes/${encNode(node.node)}/hostname`),
      ]);
      if (destroyed || subTab !== "dns-time") return;
      clear(body);

      const dnsData = dnsRes?.data || {};
      const dnsForm = createSchemaForm({
        schema: [
          { name: "search", label: "Search Domain", type: "text", required: true, fullWidth: true },
          { name: "dns1", label: "DNS Server 1", type: "text", placeholder: "1.1.1.1" },
          { name: "dns2", label: "DNS Server 2", type: "text", placeholder: "9.9.9.9" },
          { name: "dns3", label: "DNS Server 3", type: "text", placeholder: "Optional" },
        ],
        initialValues: {
          search: dnsData.search || "",
          dns1: dnsData.dns1 || "",
          dns2: dnsData.dns2 || "",
          dns3: dnsData.dns3 || "",
        },
      });
      const saveDnsBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Save DNS",
        onClick: async () => {
          if (!dnsForm.validate()) return;
          saveDnsBtn.disabled = true;
          try {
            await apiPut(`/api/nodes/${encNode(node.node)}/dns`, dnsForm.getValues());
            showToast(`Updated DNS configuration on ${node.node}`, "ok");
          } catch (err) {
            showToast(`DNS update failed: ${err.message}`, "err");
          } finally {
            saveDnsBtn.disabled = false;
          }
        },
      });

      const timeData = timeRes?.data || {};
      const tzOptions = [
        "UTC",
        "Asia/Ho_Chi_Minh",
        "Asia/Tokyo",
        "Asia/Singapore",
        "Europe/Berlin",
        "Europe/London",
        "America/New_York",
        "America/Los_Angeles",
      ];
      const timeForm = createSchemaForm({
        schema: [
          {
            name: "timezone",
            label: "IANA Timezone",
            type: "select",
            required: true,
            options: tzOptions,
            fullWidth: true,
          },
        ],
        initialValues: { timezone: timeData.timezone || "UTC" },
      });
      const saveTimeBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Save Timezone",
        onClick: async () => {
          if (!timeForm.validate()) return;
          saveTimeBtn.disabled = true;
          try {
            await apiPut(`/api/nodes/${encNode(node.node)}/time`, timeForm.getValues());
            showToast(`Updated timezone on ${node.node}`, "ok");
          } catch (err) {
            showToast(`Timezone update failed: ${err.message}`, "err");
          } finally {
            saveTimeBtn.disabled = false;
          }
        },
      });

      const hostData = hostRes?.data || {};
      const hostForm = createSchemaForm({
        schema: [
          {
            name: "hostname",
            label: "Hostname / FQDN",
            type: "text",
            required: true,
            help: "Updates the primary host entry in /etc/hosts cleanly.",
            fullWidth: true,
          },
        ],
        initialValues: { hostname: hostData.fqdn || hostData.hostname || node.node },
      });
      const saveHostBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Save Hostname",
        onClick: async () => {
          if (!hostForm.validate()) return;
          saveHostBtn.disabled = true;
          try {
            await apiPut(`/api/nodes/${encNode(node.node)}/hostname`, {
              hostname: hostForm.getValues().hostname,
              digest: hostData.digest || undefined,
            });
            showToast(`Updated hostname entry on ${node.node}`, "ok");
            renderDnsTime();
          } catch (err) {
            showToast(`Hostname update failed: ${err.message}`, "err");
          } finally {
            saveHostBtn.disabled = false;
          }
        },
      });

      body.append(
        el(
          "div",
          { className: "card" },
          el(
            "div",
            { className: "card-header" },
            el("h3", { className: "card-title", text: "DNS Resolvers (/etc/resolv.conf)" }),
            saveDnsBtn
          ),
          dnsForm.element
        ),
        el(
          "div",
          { className: "guest-summary-grid" },
          el(
            "div",
            { className: "card" },
            el(
              "div",
              { className: "card-header" },
              el("h3", { className: "card-title", text: "Time & Timezone" }),
              saveTimeBtn
            ),
            timeForm.element
          ),
          el(
            "div",
            { className: "card" },
            el(
              "div",
              { className: "card-header" },
              el("h3", { className: "card-title", text: "Hostname / FQDN" }),
              saveHostBtn
            ),
            hostForm.element
          )
        )
      );
    } catch (err) {
      if (!destroyed) notice.textContent = `Failed to load DNS/Time: ${err.message}`;
    }
  }

  async function renderHosts() {
    clear(body);
    const notice = el("div", { className: "notice", text: `Loading /etc/hosts on ${node.node}...` });
    body.appendChild(notice);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/hosts`);
      if (destroyed || subTab !== "hosts") return;
      clear(body);
      let currentDigest = res?.data?.digest || "";
      const digestBadge = badge(currentDigest ? `SHA1 ${currentDigest.slice(0, 10)}` : "no digest");
      const textarea = el("textarea", {
        className: "raw-editor mono",
        value: res?.data?.data || "",
      });
      const saveBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Save /etc/hosts",
        onClick: async () => {
          saveBtn.disabled = true;
          try {
            const out = await apiPut(`/api/nodes/${encNode(node.node)}/hosts`, {
              data: textarea.value,
              digest: currentDigest || undefined,
            });
            currentDigest = out?.data?.digest || "";
            digestBadge.textContent = currentDigest ? `SHA1 ${currentDigest.slice(0, 10)}` : "saved";
            showToast(`Saved /etc/hosts on ${node.node}`, "ok");
          } catch (err) {
            showToast(`Failed to save /etc/hosts: ${err.message}`, "err");
          } finally {
            saveBtn.disabled = false;
          }
        },
      });
      body.appendChild(
        el(
          "div",
          { className: "card" },
          el(
            "div",
            { className: "card-header" },
            el("div", { className: "actions-row" }, el("h3", { className: "card-title", text: `/etc/hosts (${node.node})` }), digestBadge),
            el(
              "div",
              { className: "actions-row" },
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "Reload",
                onClick: () => renderHosts(),
              }),
              saveBtn
            )
          ),
          textarea
        )
      );
    } catch (err) {
      if (!destroyed) notice.textContent = `Failed to load /etc/hosts: ${err.message}`;
    }
  }

  function renderSubBody() {
    stopJournalTimer();
    if (subTab === "services") renderServices();
    else if (subTab === "journal") renderJournal();
    else if (subTab === "dns-time") renderDnsTime();
    else renderHosts();
  }

  renderSubNav();
  renderSubBody();

  return {
    update(nextNode) {
      node = nextNode;
    },
    refresh() {
      renderSubBody();
    },
    destroy() {
      destroyed = true;
      stopJournalTimer();
    },
  };
}

// ---------------------------------------------------------------------------
// 3. Network CRUD + Pending /etc/network/interfaces Diff Preview + Apply/Revert
// ---------------------------------------------------------------------------

function buildUnifiedDiffElement(diffText) {
  const viewer = el("div", { className: "diff-viewer mono" });
  for (const line of String(diffText || "").split("\n")) {
    let cls = "diff-line";
    if (line.startsWith("+++") || line.startsWith("---")) cls = "diff-line diff-line-meta";
    else if (line.startsWith("@@")) cls = "diff-line diff-line-hunk";
    else if (line.startsWith("+")) cls = "diff-line diff-line-add";
    else if (line.startsWith("-")) cls = "diff-line diff-line-del";
    viewer.appendChild(el("div", { className: cls, text: line || " " }));
  }
  return viewer;
}

function mountNodeNetworkTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let netState = { data: [], digest: null, changes: "", has_pending: false, management_ip: null };
  const initialReqSub = consumeNodeNetworkSubTab();
  let subTab =
    initialReqSub === "topology" || initialReqSub === "timemachine"
      ? initialReqSub
      : "interfaces";
  let topoView = null;
  let tmView = null;

  clear(container);
  const subNav = el("div", { className: "pill-row", role: "tablist", "aria-label": "Node Network views" });
  const host = el("div", { className: "form-stack" });
  container.append(subNav, host);

  function cleanupSubViews() {
    if (topoView) {
      try {
        topoView.destroy();
      } catch {
        // ignore cleanup error
      }
      topoView = null;
    }
    if (tmView) {
      try {
        tmView.destroy();
      } catch {
        // ignore cleanup error
      }
      tmView = null;
    }
  }

  function renderSubNav() {
    clear(subNav);
    for (const item of [
      { id: "interfaces", label: "Interfaces & Pending Diff" },
      { id: "topology", label: "Topology Map" },
      { id: "timemachine", label: "Time-Machine" },
    ]) {
      subNav.appendChild(
        el("button", {
          type: "button",
          role: "tab",
          "aria-selected": String(subTab === item.id),
          className: `btn btn-sm ${subTab === item.id ? "btn-primary" : "btn-secondary"}`,
          text: item.label,
          dataset: { nodeNetSubtab: item.id },
          onClick: () => {
            if (subTab === item.id) return;
            subTab = item.id;
            renderSubNav();
            renderActiveSubTab();
          },
        })
      );
    }
  }

  function renderActiveSubTab() {
    if (subTab === "topology") {
      cleanupSubViews();
      clear(host);
      topoView = createTopologyMapView({
        mode: "node",
        initialNode: node.node,
        onEditInterface: (_nodeName, ifaceItem, _payload, onSaved) => {
          openEditInterfaceModal(ifaceItem, onSaved);
        },
      });
      host.appendChild(topoView.element);
      return;
    }
    if (subTab === "timemachine") {
      cleanupSubViews();
      clear(host);
      tmView = createTimeMachinePanel({
        scope: "node_network",
        resourceId: node.node,
        resourceLabel: `Node ${node.node} Network`,
        onRestored: async () => {
          await refresh(true);
        },
      });
      host.appendChild(tmView.element);
      return;
    }
    cleanupSubViews();
    if (netState && Array.isArray(netState.data) && netState.data.length > 0) {
      renderView();
    } else {
      refresh(false);
    }
  }

  function openCreateInterfaceModal(ifaceType) {
    const labelMap = {
      bridge: "Linux Bridge (vmbr)",
      bond: "Linux Bond",
      vlan: "Linux VLAN",
    };
    const nextBridge = () => {
      const used = new Set((netState.data || []).map((i) => i.iface));
      for (let n = 0; n < 4094; n++) {
        if (!used.has(`vmbr${n}`)) return `vmbr${n}`;
      }
      return "vmbr10";
    };
    const nextBond = () => {
      const used = new Set((netState.data || []).map((i) => i.iface));
      for (let n = 0; n < 100; n++) {
        if (!used.has(`bond${n}`)) return `bond${n}`;
      }
      return "bond0";
    };

    const baseSchema = [
      {
        name: "iface",
        label: "Interface Name",
        type: "text",
        required: true,
        placeholder:
          ifaceType === "bridge" ? "vmbr2" : ifaceType === "bond" ? "bond0" : "vlan20 or vmbr0.20",
      },
      {
        name: "cidr",
        label: "IPv4/CIDR (Optional)",
        type: "cidr",
        allowDhcp: false,
        placeholder: "10.99.0.1/24",
      },
      { name: "gateway", label: "Gateway (Optional)", type: "text", placeholder: "10.99.0.254" },
      { name: "mtu", label: "MTU", type: "number", min: 576, max: 9216, placeholder: "1500" },
      { name: "autostart", label: "Autostart", type: "checkbox", checkboxLabel: "Start automatically on boot", default: true },
    ];

    if (ifaceType === "bridge") {
      baseSchema.push(
        { name: "bridge_ports", label: "Bridge Ports", type: "text", placeholder: "eno3" },
        {
          name: "bridge_vlan_aware",
          label: "VLAN Aware",
          type: "checkbox",
          checkboxLabel: "Bridge VLAN Aware (802.1Q trunk)",
          default: false,
        },
        { name: "bridge_vids", label: "Bridge VIDs", type: "text", placeholder: "2-4094", advanced: true }
      );
    } else if (ifaceType === "bond") {
      baseSchema.push(
        { name: "slaves", label: "Slaves (space-separated)", type: "text", required: true, placeholder: "eno3 eno4" },
        {
          name: "bond_mode",
          label: "Bond Mode",
          type: "select",
          required: true,
          options: [
            "802.3ad",
            "active-backup",
            "balance-rr",
            "balance-xor",
            "balance-tlb",
            "balance-alb",
            "broadcast",
          ],
          default: "802.3ad",
        },
        {
          name: "bond_xmit_hash_policy",
          label: "Hash Policy",
          type: "select",
          options: ["", "layer2", "layer2+3", "layer3+4"],
          default: "layer2+3",
          advanced: true,
        }
      );
    } else if (ifaceType === "vlan") {
      baseSchema.push(
        { name: "vlan_raw_device", label: "VLAN Raw Device", type: "text", required: true, placeholder: "eno1 or vmbr0" },
        { name: "vlan_id", label: "VLAN Tag (1–4094)", type: "number", required: true, min: 1, max: 4094 }
      );
    }
    baseSchema.push({ name: "comments", label: "Comment", type: "text", fullWidth: true });

    openSchemaModal({
      title: `Create ${labelMap[ifaceType] || ifaceType} on ${node.node}`,
      subtitle: "Changes are staged in /etc/network/interfaces.new until Applied",
      submitLabel: "Stage Interface",
      schema: baseSchema,
      initialValues: {
        iface: ifaceType === "bridge" ? nextBridge() : ifaceType === "bond" ? nextBond() : "vlan20",
        autostart: true,
        bond_mode: "802.3ad",
        vlan_raw_device: "vmbr0",
        vlan_id: 20,
      },
      onSubmit: async (vals) => {
        const payload = {
          iface: vals.iface.trim(),
          type: ifaceType,
          cidr: vals.cidr || undefined,
          gateway: vals.gateway || undefined,
          mtu: vals.mtu !== "" && vals.mtu !== undefined ? Number(vals.mtu) : undefined,
          autostart: Boolean(vals.autostart),
          bridge_ports: vals.bridge_ports || undefined,
          bridge_vlan_aware:
            ifaceType === "bridge" ? Boolean(vals.bridge_vlan_aware) : undefined,
          bridge_vids: vals.bridge_vids || undefined,
          slaves: vals.slaves || undefined,
          bond_mode: vals.bond_mode || undefined,
          bond_xmit_hash_policy: vals.bond_xmit_hash_policy || undefined,
          "vlan-raw-device": vals.vlan_raw_device || undefined,
          "vlan-id":
            vals.vlan_id !== "" && vals.vlan_id !== undefined ? Number(vals.vlan_id) : undefined,
          comments: vals.comments || undefined,
          digest: netState.digest || undefined,
        };
        const res = await apiPost(`/api/nodes/${encNode(node.node)}/network`, payload);
        netState = res;
        showToast(`Staged ${vals.iface} — review diff and click Apply Configuration`, "ok");
        renderView();
      },
    });
  }

  function openEditInterfaceModal(item, onSaved = null) {
    const isMgmt = netState.management_ip && item.address === netState.management_ip;
    const schema = [
      {
        name: "cidr",
        label: "IPv4/CIDR",
        type: "cidr",
        allowDhcp: false,
        help: isMgmt
          ? `WARNING: ${item.iface} carries this node's active management IP (${netState.management_ip}).`
          : undefined,
      },
      { name: "gateway", label: "Gateway", type: "text" },
      { name: "mtu", label: "MTU", type: "number", min: 576, max: 9216 },
      { name: "autostart", label: "Autostart", type: "checkbox", checkboxLabel: "Autostart on boot" },
    ];
    if (item.type === "bridge") {
      schema.push(
        { name: "bridge_ports", label: "Bridge Ports", type: "text" },
        { name: "bridge_vlan_aware", label: "VLAN Aware", type: "checkbox", checkboxLabel: "VLAN Aware" },
        { name: "bridge_vids", label: "Bridge VIDs", type: "text", advanced: true }
      );
    } else if (item.type === "bond") {
      schema.push(
        { name: "slaves", label: "Slaves", type: "text" },
        {
          name: "bond_mode",
          label: "Bond Mode",
          type: "select",
          options: ["802.3ad", "active-backup", "balance-rr", "balance-xor", "balance-tlb", "balance-alb"],
        }
      );
    } else if (item.type === "vlan") {
      schema.push(
        { name: "vlan_raw_device", label: "VLAN Raw Device", type: "text" },
        { name: "vlan_id", label: "VLAN ID", type: "number", min: 1, max: 4094 }
      );
    }
    schema.push({ name: "comments", label: "Comment", type: "text", fullWidth: true });

    openSchemaModal({
      title: `Edit Interface ${item.iface} (${item.type})`,
      subtitle: `Digest locked (SHA1 ${String(netState.digest || "").slice(0, 10)})`,
      submitLabel: "Stage Changes",
      schema,
      initialValues: {
        cidr: item.cidr || "",
        gateway: item.gateway || "",
        mtu: item.mtu || "",
        autostart: Boolean(item.autostart),
        bridge_ports: item.bridge_ports || "",
        bridge_vlan_aware: Boolean(item.bridge_vlan_aware),
        bridge_vids: item.bridge_vids || "",
        slaves: item.slaves || "",
        bond_mode: item.bond_mode || "802.3ad",
        vlan_raw_device: item["vlan-raw-device"] || "",
        vlan_id: item["vlan-id"] || "",
        comments: item.comments || "",
      },
      onSubmit: async (vals) => {
        const res = await apiPut(
          `/api/nodes/${encNode(node.node)}/network/${encodeURIComponent(item.iface)}`,
          {
            digest: netState.digest,
            type: item.type,
            cidr: vals.cidr ?? "",
            gateway: vals.gateway ?? "",
            mtu: vals.mtu !== "" && vals.mtu !== undefined ? Number(vals.mtu) : undefined,
            autostart: Boolean(vals.autostart),
            bridge_ports: item.type === "bridge" ? vals.bridge_ports ?? "" : undefined,
            bridge_vlan_aware:
              item.type === "bridge" ? Boolean(vals.bridge_vlan_aware) : undefined,
            bridge_vids: item.type === "bridge" ? vals.bridge_vids ?? "" : undefined,
            slaves: item.type === "bond" ? vals.slaves ?? "" : undefined,
            bond_mode: item.type === "bond" ? vals.bond_mode : undefined,
            "vlan-raw-device": item.type === "vlan" ? vals.vlan_raw_device : undefined,
            "vlan-id":
              item.type === "vlan" && vals.vlan_id !== "" ? Number(vals.vlan_id) : undefined,
            comments: vals.comments ?? "",
          }
        );
        netState = res;
        showToast(`Staged update for ${item.iface}`, "ok");
        if (subTab === "interfaces") {
          renderView();
        }
        if (typeof onSaved === "function") {
          await onSaved();
        }
      },
    });
  }

  async function deleteInterface(item) {
    if (item.type === "eth") {
      showToast("Physical interfaces cannot be deleted; edit them instead.", "warn");
      return;
    }
    const ok = await confirmModal({
      title: `Remove Interface ${item.iface}`,
      message: `Stage deletion of ${item.type} '${item.iface}' on ${node.node}? You can still Revert before clicking Apply Configuration.`,
      confirmLabel: "Stage Removal",
      danger: true,
    });
    if (!ok) return;
    try {
      const q = netState.digest ? `?digest=${encodeURIComponent(netState.digest)}` : "";
      const res = await apiDelete(
        `/api/nodes/${encNode(node.node)}/network/${encodeURIComponent(item.iface)}${q}`
      );
      netState = res;
      showToast(`Staged removal of ${item.iface}`, "ok");
      renderView();
    } catch (err) {
      showToast(`Delete failed: ${err.message}`, "err");
    }
  }

  async function applyOrRevert(action) {
    const ok = await confirmModal({
      title: action === "apply" ? "Apply Network Configuration" : "Revert Pending Network Changes",
      message:
        action === "apply"
          ? `Apply staged /etc/network/interfaces.new on ${node.node} using ifreload -a?`
          : `Discard all staged changes in /etc/network/interfaces.new on ${node.node}?`,
      confirmLabel: action === "apply" ? "Apply Configuration" : "Revert Pending",
      danger: action === "revert",
    });
    if (!ok) return;
    try {
      const res = await apiPut(`/api/nodes/${encNode(node.node)}/network`, { action });
      if (res?.data?.network) {
        netState = res.data.network;
      } else {
        await refresh();
        return;
      }
      if (action === "apply") {
        maybeOpenUpid(res?.data?.upid, `Applied network configuration on ${node.node}`);
      } else {
        showToast(`Reverted pending network changes on ${node.node}`, "ok");
      }
      renderView();
    } catch (err) {
      showToast(`Network ${action} failed: ${err.message}`, "err");
    }
  }

  function renderView() {
    clear(host);

    if (netState.has_pending && netState.changes) {
      const diffCard = el(
        "div",
        { className: "card pending-diff-card" },
        el(
          "div",
          { className: "card-header" },
          el(
            "div",
            { className: "actions-row" },
            badge("Pending Changes", "warn"),
            el("h3", { className: "card-title", text: "Pending /etc/network/interfaces Diff Preview" })
          ),
          el(
            "div",
            { className: "actions-row" },
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: "Revert Pending",
              onClick: () => applyOrRevert("revert"),
            }),
            el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              text: "Apply Configuration",
              onClick: () => applyOrRevert("apply"),
            })
          )
        ),
        buildUnifiedDiffElement(netState.changes)
      );
      host.appendChild(diffCard);
    }

    const dt = createDataTable({
      rows: netState.data || [],
      rowKey: (r) => r.iface,
      selectable: true,
      searchPlaceholder: "Filter network interfaces...",
      defaultSort: { key: "iface", dir: "asc" },
      toolbarActions: [
        { label: "+ Bridge (vmbr)", variant: "primary", onClick: () => openCreateInterfaceModal("bridge") },
        { label: "+ Bond", variant: "secondary", onClick: () => openCreateInterfaceModal("bond") },
        { label: "+ VLAN", variant: "secondary", onClick: () => openCreateInterfaceModal("vlan") },
        {
          label: "Edit",
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) => sel[0] && openEditInterfaceModal(sel[0]),
        },
        {
          label: "Delete",
          variant: "danger",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1 || sel[0]?.type === "eth",
          onClick: (sel) => sel[0] && deleteInterface(sel[0]),
        },
        {
          label: "⏱ Time-Machine",
          variant: "secondary",
          onClick: () => {
            subTab = "timemachine";
            renderSubNav();
            renderActiveSubTab();
          },
        },
        { label: "Refresh", variant: "secondary", onClick: () => refresh() },
      ],
      columns: [
        {
          key: "iface",
          label: "Interface",
          mono: true,
          render: (r) => {
            const isMgmt = netState.management_ip && r.address === netState.management_ip;
            return el(
              "span",
              { className: "actions-row" },
              el("span", { text: r.iface }),
              isMgmt ? badge("Mgmt", "info") : null,
              r.pending ? badge("Pending", "warn") : null
            );
          },
        },
        { key: "type", label: "Type", render: (r) => badge(r.type) },
        {
          key: "active",
          label: "Active",
          render: (r) => badge(r.active ? "Up" : "Pending/Down", r.active ? "ok" : "warn"),
        },
        {
          key: "autostart",
          label: "Autostart",
          render: (r) => (r.autostart ? "Yes" : "No"),
        },
        { key: "cidr", label: "CIDR", mono: true },
        { key: "gateway", label: "Gateway", mono: true },
        {
          key: "ports",
          label: "Ports / Slaves / VLAN",
          mono: true,
          render: (r) =>
            r.bridge_ports ||
            r.slaves ||
            (r["vlan-raw-device"] ? `${r["vlan-raw-device"]} (tag ${r["vlan-id"] || "?"})` : "—"),
        },
        { key: "comments", label: "Comment" },
        {
          key: "actions",
          label: "Actions",
          sortable: false,
          render: (r) =>
            el(
              "div",
              { className: "actions-row" },
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "Edit",
                onClick: () => openEditInterfaceModal(r),
              }),
              r.type !== "eth"
                ? el("button", {
                    type: "button",
                    className: "btn btn-sm btn-danger",
                    text: "Delete",
                    onClick: () => deleteInterface(r),
                  })
                : null
            ),
        },
      ],
    });
    host.appendChild(dt.element);
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const url = `/api/nodes/${encNode(node.node)}/network`;
    if (!netState && !peekApiCache(url).hit) {
      clear(host);
      host.appendChild(skeletonTable({ rows: 5, cols: 7 }));
    }
    try {
      const res = await apiGetSwr(url, {
        freshMs: 4000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          netState = fresh;
          if (subTab === "interfaces") renderView();
        },
      });
      if (destroyed) return;
      netState = res;
      if (subTab === "interfaces") renderView();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      if (subTab === "interfaces") {
        clear(host);
        host.appendChild(errorBanner(`Failed to load network: ${err.message}`, () => refresh(true)));
      }
    }
  }

  renderSubNav();
  if (subTab === "topology" || subTab === "timemachine") {
    refresh(false);
    renderActiveSubTab();
  } else {
    refresh(false);
  }

  return {
    update(nextNode) {
      node = nextNode;
      const requested = consumeNodeNetworkSubTab();
      if (requested && requested !== subTab) {
        subTab =
          requested === "topology" || requested === "timemachine"
            ? requested
            : "interfaces";
        renderSubNav();
        renderActiveSubTab();
      } else if (topoView) {
        topoView.update(nextNode);
      }
    },
    refresh: () =>
      subTab === "topology" && topoView
        ? topoView.refresh()
        : subTab === "timemachine" && tmView
          ? tmView.refresh()
          : refresh(true),
    destroy() {
      destroyed = true;
      cleanupSubViews();
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Ceph Overview Renderer (used by both `ceph` tab and `disks -> ceph` sub-tab)
// ---------------------------------------------------------------------------

async function renderCephOverviewInto(host, nodeName, isAlive, { force = false, signal = null } = {}) {
  const url = `/api/nodes/${encNode(nodeName)}/ceph/overview`;
  if (!peekApiCache(url).hit) {
    clear(host);
    host.appendChild(skeletonTable({ rows: 5, cols: 5 }));
  }
  try {
    const res = await apiGetSwr(url, { freshMs: 4000, force, signal });
    if (!isAlive()) return;
    const data = res?.data || {};
    clear(host);

    if (!data.initialized) {
      host.appendChild(
        el(
          "div",
          { className: "card" },
          el("h3", { className: "card-title", text: "Ceph Storage Not Initialized" }),
          el("p", {
            className: "muted",
            text: "Ceph is not installed or initialized on this Proxmox VE cluster.",
          })
        )
      );
      return;
    }

    const st = data.status || {};
    const healthStatus = st.health?.status || "HEALTH_OK";
    const healthVariant =
      healthStatus === "HEALTH_OK" ? "ok" : healthStatus === "HEALTH_WARN" ? "warn" : "err";
    const osdmap = st.osdmap || {};
    const pgmap = st.pgmap || {};
    const totalB = Number(pgmap.bytes_total) || 0;
    const usedB = Number(pgmap.bytes_used) || 0;
    const ratio = totalB > 0 ? usedB / totalB : 0;

    const kpiGrid = el(
      "div",
      { className: "kpi-grid" },
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Cluster Health" }),
        el("div", { className: "kpi-value" }, badge(healthStatus, healthVariant)),
        el("div", {
          className: "kpi-sub",
          text: `Quorum: ${(st.quorum_names || []).join(", ") || "—"}`,
        })
      ),
      buildLiveKpiCard(
        "OSDs (Up / In / Total)",
        `${osdmap.num_up_osds ?? 0} / ${osdmap.num_in_osds ?? 0} / ${osdmap.num_osds ?? 0}`,
        `${pgmap.num_pgs ?? 0} Placement Groups`
      ).element,
      buildLiveKpiCard(
        "Raw Capacity",
        formatPct(ratio),
        `${formatBytes(usedB)} / ${formatBytes(totalB)}`,
        ratio
      ).element,
      buildLiveKpiCard(
        "Client Throughput",
        `${formatRate(pgmap.read_bytes_sec || 0)} R`,
        `${formatRate(pgmap.write_bytes_sec || 0)} W · ${(pgmap.read_op_per_sec || 0) + (pgmap.write_op_per_sec || 0)} IOPS`
      ).element
    );

    const monsTable = createDataTable({
      rows: data.monitors || [],
      rowKey: (m) => m.name,
      searchPlaceholder: "Filter Ceph monitors...",
      columns: [
        { key: "name", label: "Monitor", mono: true },
        { key: "host", label: "Host", mono: true },
        { key: "addr", label: "Address", mono: true },
        {
          key: "state",
          label: "Role",
          render: (m) => badge(m.state || "peon", m.quorum ? "ok" : "warn"),
        },
        { key: "ceph_version_short", label: "Version", mono: true },
      ],
    });

    async function runOsdAction(osd, action, { danger = false, confirmMsg = null } = {}) {
      if (confirmMsg) {
        const ok = await confirmModal({
          title: `Ceph OSD.${osd.id} — ${action.toUpperCase()}`,
          message: confirmMsg,
          confirmLabel: action.toUpperCase(),
          danger,
        });
        if (!ok) return;
      }
      try {
        const res = await apiPost(
          `/api/nodes/${encNode(nodeName)}/ceph/osd/${encodeURIComponent(osd.id)}/${encodeURIComponent(action)}`,
          {}
        );
        maybeOpenUpid(res?.data?.upid, `OSD.${osd.id}: ${action} queued`);
        await renderCephOverviewInto(host, nodeName, isAlive, { force: true });
      } catch (err) {
        showToast(`OSD ${action} failed: ${err.message}`, "err");
      }
    }

    async function openCreateOsdModal() {
      let unusedDisks = [];
      try {
        const dRes = await apiGet(`/api/nodes/${encNode(nodeName)}/disks`);
        unusedDisks = (dRes?.data || []).filter((d) => d.used === "unused");
      } catch (err) {
        showToast(`Failed to scan unused disks: ${err.message}`, "err");
        return;
      }
      if (unusedDisks.length === 0) {
        showToast(`No unused disks available on ${nodeName} for a new Ceph OSD.`, "warn");
        return;
      }
      openSchemaModal({
        title: `Create Ceph OSD on ${nodeName}`,
        subtitle: "Initialize an unused physical disk as a BlueStore Ceph OSD",
        submitLabel: "Create OSD",
        width: 500,
        schema: [
          {
            name: "dev",
            label: "Unused Disk",
            type: "select",
            required: true,
            options: unusedDisks.map((d) => ({
              value: d.devpath,
              label: `${d.devpath} — ${formatBytes(d.size)} (${d.model})`,
            })),
          },
          {
            name: "device_class",
            label: "CRUSH Device Class",
            type: "select",
            default: "nvme",
            options: ["nvme", "ssd", "hdd"],
          },
        ],
        initialValues: { dev: unusedDisks[0].devpath, device_class: "nvme" },
        onSubmit: async (vals) => {
          const res = await apiPost(`/api/nodes/${encNode(nodeName)}/ceph/osd`, {
            dev: vals.dev,
            device_class: vals.device_class,
          });
          maybeOpenUpid(res?.data?.upid, `Created Ceph OSD on ${vals.dev}`);
          await renderCephOverviewInto(host, nodeName, isAlive, { force: true });
        },
      });
    }

    const osdsTable = createDataTable({
      rows: data.osds || [],
      rowKey: (o) => o.name || String(o.id),
      selectable: true,
      searchPlaceholder: "Filter Ceph OSDs...",
      toolbarActions: [
        { label: t("ceph.createOsd"), variant: "primary", onClick: () => openCreateOsdModal() },
        {
          label: t("ceph.scrub"),
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) => sel[0] && runOsdAction(sel[0], "scrub"),
        },
        {
          label: t("ceph.deepScrub"),
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) =>
            sel[0] &&
            runOsdAction(sel[0], "deep-scrub", {
              confirmMsg: `Start a full deep-scrub on OSD.${sel[0].id}? Deep scrub reads all object data to verify checksums.`,
            }),
        },
        {
          label: t("ceph.destroyOsd"),
          variant: "danger",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1 || Boolean(sel[0].in) || sel[0].status === "up",
          onClick: async (sel) => {
            const o = sel[0];
            if (!o) return;
            const ok = await confirmModal({
              title: `Destroy Ceph OSD.${o.id}`,
              message: `Permanently destroy Ceph OSD.${o.id} (${o.dev_path}) and clean up its disk?`,
              confirmLabel: t("ceph.destroyOsd"),
              danger: true,
            });
            if (!ok) return;
            try {
              const res = await apiDelete(`/api/nodes/${encNode(nodeName)}/ceph/osd/${encodeURIComponent(o.id)}`);
              maybeOpenUpid(res?.data, `Destroyed Ceph OSD.${o.id}`);
              await renderCephOverviewInto(host, nodeName, isAlive, { force: true });
            } catch (err) {
              showToast(`Destroy OSD failed: ${err.message}`, "err");
            }
          },
        },
      ],
      columns: [
        { key: "name", label: "OSD", mono: true },
        { key: "host", label: "Host", mono: true },
        {
          key: "status",
          label: "Status",
          render: (o) =>
            badge(
              `${o.status || "up"} / ${o.in ? "in" : "out"}`,
              o.status === "up" && o.in ? "ok" : "warn"
            ),
        },
        { key: "device_class", label: "Class", render: (o) => badge(o.device_class || "nvme") },
        { key: "dev_path", label: "Device", mono: true },
        {
          key: "bytes_used",
          label: "Usage",
          mono: true,
          render: (o) => `${formatBytes(o.bytes_used || 0)} / ${formatBytes(o.total_space || 0)}`,
        },
        {
          key: "commit_latency_ms",
          label: "Latency (Commit/Apply)",
          mono: true,
          render: (o) => `${o.commit_latency_ms ?? 0}ms / ${o.apply_latency_ms ?? 0}ms`,
        },
        {
          key: "actions",
          label: "Actions",
          sortable: false,
          render: (o) => {
            const nextInOut = o.in ? "out" : "in";
            const nextUpDown = o.status === "up" ? "down" : "up";
            return el(
              "div",
              { className: "actions-row" },
              el("button", {
                type: "button",
                className: `btn btn-sm ${o.in ? "btn-secondary" : "btn-primary"}`,
                text: o.in ? "Mark Out" : "Mark In",
                onClick: () =>
                  runOsdAction(o, nextInOut, {
                    danger: nextInOut === "out",
                    confirmMsg:
                      nextInOut === "out"
                        ? `Mark OSD.${o.id} (${o.host || nodeName}) out of the Ceph cluster? Placement groups will rebalance.`
                        : null,
                  }),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: o.status === "up" ? "Stop" : "Start",
                onClick: () =>
                  runOsdAction(o, nextUpDown, {
                    danger: nextUpDown === "down",
                    confirmMsg:
                      nextUpDown === "down"
                        ? `Stop Ceph OSD.${o.id} daemon on ${o.host || nodeName}?`
                        : null,
                  }),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: t("ceph.scrub"),
                onClick: () => runOsdAction(o, "scrub"),
              })
            );
          },
        },
      ],
    });

    const poolsTable = createDataTable({
      rows: data.pools || [],
      rowKey: (p) => p.pool_name || String(p.pool),
      selectable: true,
      searchPlaceholder: "Filter Ceph pools...",
      toolbarActions: [
        {
          label: "+ Create Pool",
          variant: "primary",
          onClick: () =>
            openSchemaModal({
              title: `Create Ceph Pool on ${nodeName}`,
              submitLabel: "Create Pool",
              width: 500,
              schema: [
                { name: "name", label: "Pool Name", type: "text", required: true, placeholder: "rbd-fast" },
                { name: "size", label: "Replica Size", type: "number", min: 1, max: 7, default: 3, required: true },
                { name: "min_size", label: "Min Size", type: "number", min: 1, max: 7, default: 2, required: true },
                { name: "pg_num", label: "Placement Groups (pg_num)", type: "number", min: 8, max: 4096, default: 128, required: true },
                {
                  name: "add_storages",
                  label: "Add Storage",
                  type: "checkbox",
                  checkboxLabel: "Automatically register as Proxmox RBD storage",
                  default: true,
                },
              ],
              initialValues: { size: 3, min_size: 2, pg_num: 128, add_storages: true },
              onSubmit: async (vals) => {
                await apiPost(`/api/nodes/${encNode(nodeName)}/ceph/pools`, {
                  name: vals.name.trim(),
                  size: Number(vals.size),
                  min_size: Number(vals.min_size),
                  pg_num: Number(vals.pg_num),
                  add_storages: Boolean(vals.add_storages),
                });
                showToast(`Created Ceph pool '${vals.name.trim()}'`, "ok");
                await renderCephOverviewInto(host, nodeName, isAlive);
              },
            }),
        },
        {
          label: t("ceph.editPool"),
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) => {
            const p = sel[0];
            if (!p) return;
            openSchemaModal({
              title: `Edit Ceph Pool '${p.pool_name}'`,
              submitLabel: t("common.save"),
              width: 480,
              schema: [
                { name: "size", label: "Replica Size", type: "number", min: 1, max: 7, required: true },
                { name: "min_size", label: "Min Size", type: "number", min: 1, max: 7, required: true },
                { name: "pg_num", label: "Placement Groups (pg_num)", type: "number", min: 8, max: 4096, required: true },
              ],
              initialValues: {
                size: p.size ?? 3,
                min_size: p.min_size ?? 2,
                pg_num: p.pg_num ?? 64,
              },
              onSubmit: async (vals) => {
                await apiPut(
                  `/api/nodes/${encNode(nodeName)}/ceph/pools/${encodeURIComponent(p.pool_name)}`,
                  {
                    size: Number(vals.size),
                    min_size: Number(vals.min_size),
                    pg_num: Number(vals.pg_num),
                  }
                );
                showToast(`Updated Ceph pool '${p.pool_name}'`, "ok");
                await renderCephOverviewInto(host, nodeName, isAlive, { force: true });
              },
            });
          },
        },
        {
          label: "Delete Pool",
          variant: "danger",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: async (sel) => {
            const p = sel[0];
            if (!p) return;
            const ok = await confirmModal({
              title: `Delete Ceph Pool '${p.pool_name}'`,
              message: `Permanently delete Ceph pool '${p.pool_name}' and associated RBD storage definition? All data in this pool will be destroyed.`,
              confirmLabel: "Delete Pool",
              danger: true,
            });
            if (!ok) return;
            try {
              await apiDelete(
                `/api/nodes/${encNode(nodeName)}/ceph/pools/${encodeURIComponent(p.pool_name)}`
              );
              showToast(`Deleted Ceph pool '${p.pool_name}'`, "ok");
              await renderCephOverviewInto(host, nodeName, isAlive);
            } catch (err) {
              showToast(`Delete pool failed: ${err.message}`, "err");
            }
          },
        },
      ],
      columns: [
        { key: "pool_name", label: "Pool", mono: true },
        { key: "type", label: "Type", render: (p) => badge(p.type || "replicated") },
        {
          key: "size",
          label: "Size / Min",
          mono: true,
          render: (p) => `${p.size ?? 3} / ${p.min_size ?? 2}`,
        },
        { key: "pg_num", label: "PGs", mono: true },
        {
          key: "bytes_used",
          label: "Used",
          mono: true,
          render: (p) => `${formatBytes(p.bytes_used || 0)} (${formatPct(p.percent_used || 0)})`,
        },
        { key: "crush_rule_name", label: "CRUSH Rule", mono: true },
      ],
    });

    host.append(
      kpiGrid,
      el("div", { className: "card" }, el("h3", { className: "card-title", text: "Ceph Monitors" }), monsTable.element),
      el("div", { className: "card" }, el("h3", { className: "card-title", text: "Ceph OSDs" }), osdsTable.element),
      el("div", { className: "card" }, el("h3", { className: "card-title", text: "Ceph Pools" }), poolsTable.element)
    );
  } catch (err) {
    if (isAlive()) {
      clear(host);
      if (!isAbortError(err)) {
        host.appendChild(
          errorBanner(`Failed to load Ceph overview: ${err.message}`, () =>
            renderCephOverviewInto(host, nodeName, isAlive, { force: true })
          )
        );
      }
    }
  }
}

function mountNodeCephTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let abortCtrl = null;
  const host = el("div", { className: "form-stack" });
  clear(container);
  container.appendChild(host);

  const refresh = (force = false) => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    return renderCephOverviewInto(host, node.node, () => !destroyed, {
      force,
      signal: abortCtrl.signal,
    });
  };
  refresh(false);

  return {
    update(nextNode) {
      node = nextNode;
    },
    refresh: () => refresh(true),
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// ---------------------------------------------------------------------------
// 5. Disks & Local Storage (Physical Disks/SMART/GPT/Wipe, ZFS, LVM, LVM-Thin, Dir, Ceph)
// ---------------------------------------------------------------------------

function mountNodeDisksTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let subTab = "physical";

  clear(container);
  const subBar = el("div", { className: "pill-row" });
  const body = el("div", { className: "form-stack" });
  container.append(subBar, body);

  function renderSubNav() {
    clear(subBar);
    for (const d of [
      { id: "physical", label: "Physical Disks" },
      { id: "zfs", label: "ZFS Pools" },
      { id: "lvm", label: "LVM" },
      { id: "lvmthin", label: "LVM-Thin" },
      { id: "directory", label: "Directory" },
      { id: "ceph", label: "Ceph" },
    ]) {
      subBar.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${subTab === d.id ? "btn-primary" : "btn-secondary"}`,
          text: d.label,
          onClick: () => {
            subTab = d.id;
            renderSubNav();
            renderSubBody();
          },
        })
      );
    }
  }

  function openSmartModal(disk) {
    openModal({
      title: `SMART Health — ${disk.devpath}`,
      subtitle: `${disk.model || "Unknown model"} (${disk.serial || "—"})`,
      width: 720,
      renderBody: (bodyEl) => {
        const host = el("div", { className: "form-stack" }, el("div", { className: "notice", text: "Reading SMART attributes..." }));
        bodyEl.appendChild(host);
        apiGet(`/api/nodes/${encNode(node.node)}/disks/smart?disk=${encodeURIComponent(disk.devpath)}`)
          .then((res) => {
            const data = res?.data || {};
            clear(host);
            host.appendChild(
              el(
                "div",
                { className: "actions-row" },
                el("strong", { text: "Overall Health:" }),
                badge(data.health || "PASSED", data.health === "PASSED" ? "ok" : "err")
              )
            );
            if (Array.isArray(data.attributes) && data.attributes.length > 0) {
              host.appendChild(
                createDataTable({
                  rows: data.attributes,
                  rowKey: (a) => `${a.id}-${a.name}`,
                  searchPlaceholder: "Filter SMART attributes...",
                  columns: [
                    { key: "id", label: "ID", mono: true },
                    { key: "name", label: "Attribute", mono: true },
                    { key: "value", label: "Value", mono: true },
                    { key: "worst", label: "Worst", mono: true },
                    { key: "threshold", label: "Thresh", mono: true },
                    { key: "raw", label: "Raw Value", mono: true },
                    { key: "fail", label: "Failed" },
                  ],
                }).element
              );
            }
            if (data.text) {
              host.appendChild(el("pre", { className: "journal-viewer", text: data.text }));
            }
          })
          .catch((err) => {
            clear(host);
            host.appendChild(el("div", { className: "notice error", text: `SMART read failed: ${err.message}` }));
          });
      },
      actions: [{ label: "Close", variant: "secondary" }],
    });
  }

  async function renderPhysicalDisks() {
    clear(body);
    const notice = el("div", { className: "notice", text: `Scanning physical disks on ${node.node}...` });
    body.appendChild(notice);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks`);
      if (destroyed || subTab !== "physical") return;
      const disks = res?.data || [];

      const runInitGpt = async (d) => {
        const ok = await confirmModal({
          title: `Initialize GPT on ${d.devpath}`,
          message: `Write a fresh GPT partition table to unused disk '${d.devpath}' (${formatBytes(d.size)})?`,
          confirmLabel: "Initialize GPT",
        });
        if (!ok) return;
        try {
          const out = await apiPost(`/api/nodes/${encNode(node.node)}/disks/initgpt`, { disk: d.devpath });
          maybeOpenUpid(out?.data?.upid, `Initialized GPT on ${d.devpath}`);
          renderPhysicalDisks();
        } catch (err) {
          showToast(`Init GPT failed: ${err.message}`, "err");
        }
      };

      const runWipe = async (d) => {
        const ok = await confirmModal({
          title: `Wipe Disk ${d.devpath}`,
          message: `Erase all partition tables and filesystem signatures on '${d.devpath}'? This cannot be undone.`,
          confirmLabel: "Wipe Disk",
          danger: true,
        });
        if (!ok) return;
        try {
          const out = await apiPost(`/api/nodes/${encNode(node.node)}/disks/wipe`, { disk: d.devpath });
          maybeOpenUpid(out?.data?.upid, `Wiped ${d.devpath}`);
          renderPhysicalDisks();
        } catch (err) {
          showToast(`Wipe failed: ${err.message}`, "err");
        }
      };

      clear(body);
      body.appendChild(
        createDataTable({
          rows: disks,
          rowKey: (d) => d.devpath,
          selectable: true,
          searchPlaceholder: "Filter disks by device, model, serial...",
          defaultSort: { key: "devpath", dir: "asc" },
          toolbarActions: [
            {
              label: "Show SMART",
              variant: "primary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1,
              onClick: (sel) => sel[0] && openSmartModal(sel[0]),
            },
            {
              label: "Init GPT",
              variant: "secondary",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0]?.used !== "unused",
              onClick: (sel) => sel[0] && runInitGpt(sel[0]),
            },
            {
              label: "Wipe Disk",
              variant: "danger",
              requiresSelection: true,
              isDisabled: (sel) => sel.length !== 1 || sel[0]?.used !== "unused",
              onClick: (sel) => sel[0] && runWipe(sel[0]),
            },
            { label: "Reload", variant: "secondary", onClick: () => renderPhysicalDisks() },
          ],
          columns: [
            { key: "devpath", label: "Device", mono: true },
            { key: "type", label: "Type", render: (d) => badge(String(d.type || "disk").toUpperCase()) },
            {
              key: "used",
              label: "Usage",
              render: (d) => badge(d.used || "unused", d.used === "unused" ? "info" : "ok"),
            },
            { key: "size", label: "Size", mono: true, render: (d) => formatBytes(d.size || 0) },
            { key: "gpt", label: "GPT", render: (d) => (d.gpt ? "Yes" : "No") },
            { key: "model", label: "Model" },
            { key: "serial", label: "Serial", mono: true },
            {
              key: "wearout",
              label: "Wearout",
              mono: true,
              render: (d) => (d.wearout !== undefined ? `${d.wearout}%` : "—"),
            },
            {
              key: "health",
              label: "SMART",
              render: (d) => badge(d.health || "PASSED", d.health === "PASSED" ? "ok" : "err"),
            },
            {
              key: "actions",
              label: "Actions",
              sortable: false,
              render: (d) =>
                el(
                  "div",
                  { className: "actions-row" },
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "SMART",
                    onClick: () => openSmartModal(d),
                  }),
                  d.used === "unused"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-secondary",
                        text: "GPT",
                        onClick: () => runInitGpt(d),
                      })
                    : null,
                  d.used === "unused"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        text: "Wipe",
                        onClick: () => runWipe(d),
                      })
                    : null
                ),
            },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) notice.textContent = `Failed to load disks: ${err.message}`;
    }
  }

  function openZfsDetailModal(poolName) {
    openModal({
      title: `ZFS Pool Status — ${poolName}`,
      subtitle: `Node ${node.node}`,
      width: 680,
      renderBody: (bodyEl) => {
        const host = el("div", { className: "form-stack" }, el("div", { className: "notice", text: "Loading ZFS pool status..." }));
        bodyEl.appendChild(host);
        apiGet(`/api/nodes/${encNode(node.node)}/disks/zfs/${encodeURIComponent(poolName)}`)
          .then((res) => {
            const p = res?.data || {};
            clear(host);
            const kv = el("table", { className: "kv-table" });
            for (const [k, v] of [
              ["Pool Name", p.name || poolName],
              ["State", p.state || "ONLINE"],
              ["RAID / Compression / Ashift", `${p.raidlevel || "—"} / ${p.compression || "lz4"} / ashift=${p.ashift ?? 12}`],
              ["Capacity", `${formatBytes(p.alloc || 0)} used / ${formatBytes(p.size || 0)} total`],
              ["Scan / Scrub", p.scan || "none requested"],
              ["Errors", p.errors || "No known data errors"],
            ]) {
              kv.appendChild(el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: String(v) })));
            }
            const flatVdevs = [];
            const walk = (items, depth) => {
              for (const c of items || []) {
                flatVdevs.push({
                  name: `${"  ".repeat(depth)}${c.name}`,
                  state: c.state || "ONLINE",
                  read: c.read ?? 0,
                  write: c.write ?? 0,
                  cksum: c.cksum ?? 0,
                });
                if (Array.isArray(c.children)) walk(c.children, depth + 1);
              }
            };
            walk(p.children, 0);
            host.append(
              kv,
              createDataTable({
                rows: flatVdevs,
                rowKey: (r) => r.name,
                searchPlaceholder: "Filter vdevs...",
                columns: [
                  { key: "name", label: "VDEV / Device", mono: true },
                  {
                    key: "state",
                    label: "State",
                    render: (r) => badge(r.state, r.state === "ONLINE" ? "ok" : "warn"),
                  },
                  { key: "read", label: "READ", mono: true },
                  { key: "write", label: "WRITE", mono: true },
                  { key: "cksum", label: "CKSUM", mono: true },
                ],
              }).element
            );
          })
          .catch((err) => {
            clear(host);
            host.appendChild(el("div", { className: "notice error", text: `Failed to load ZFS detail: ${err.message}` }));
          });
      },
      actions: [{ label: "Close", variant: "secondary" }],
    });
  }

  async function openCreateZfsModal() {
    let unusedDisks = [];
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks`);
      unusedDisks = (res?.data || []).filter((d) => d.used === "unused");
    } catch (err) {
      showToast(`Failed to scan unused disks: ${err.message}`, "err");
      return;
    }
    if (unusedDisks.length === 0) {
      showToast("No unused physical disks available on this node.", "warn");
      return;
    }

    const selectedDevs = new Set([unusedDisks[0].devpath]);
    let nameVal = "tank";
    let raidVal = unusedDisks.length >= 2 ? "mirror" : "single";
    if (raidVal === "mirror" && unusedDisks.length >= 2) {
      selectedDevs.add(unusedDisks[1].devpath);
    }
    let compVal = "lz4";
    let ashiftVal = 12;
    let addStorageVal = true;

    openModal({
      title: `Create ZFS Pool on ${node.node}`,
      subtitle: "Select unused disks and RAID topology",
      width: 600,
      renderBody: (bodyEl, modalRef) => {
        const errBanner = el("div", { className: "notice error", hidden: true });
        const nameInput = el("input", {
          type: "text",
          value: nameVal,
          onInput: (ev) => {
            nameVal = ev.target.value.trim();
          },
        });
        const raidSel = el(
          "select",
          {
            onChange: (ev) => {
              raidVal = ev.target.value;
            },
          },
          ...["single", "mirror", "raid10", "raidz", "raidz2", "raidz3"].map((r) =>
            el("option", { value: r, text: r, selected: r === raidVal })
          )
        );
        const compSel = el(
          "select",
          {
            onChange: (ev) => {
              compVal = ev.target.value;
            },
          },
          ...["lz4", "zstd", "on", "off"].map((c) =>
            el("option", { value: c, text: c, selected: c === compVal })
          )
        );
        const ashiftInput = el("input", {
          type: "number",
          min: 9,
          max: 16,
          value: String(ashiftVal),
          onInput: (ev) => {
            ashiftVal = Number(ev.target.value) || 12;
          },
        });
        const addStorageCb = el("input", {
          type: "checkbox",
          checked: addStorageVal,
          onChange: (ev) => {
            addStorageVal = ev.target.checked;
          },
        });

        const diskList = el("div", { className: "form-stack", style: { gap: "6px" } });
        for (const d of unusedDisks) {
          const cb = el("input", {
            type: "checkbox",
            checked: selectedDevs.has(d.devpath),
            onChange: (ev) => {
              if (ev.target.checked) selectedDevs.add(d.devpath);
              else selectedDevs.delete(d.devpath);
            },
          });
          diskList.appendChild(
            el(
              "label",
              { className: "sf-checkbox-row" },
              cb,
              el("span", {
                className: "mono",
                text: `${d.devpath} — ${formatBytes(d.size)} (${d.model})`,
              })
            )
          );
        }

        const createBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          text: "Create ZFS Pool",
          onClick: async () => {
            errBanner.hidden = true;
            if (!nameVal) {
              errBanner.textContent = "Pool name is required.";
              errBanner.hidden = false;
              return;
            }
            if (selectedDevs.size === 0) {
              errBanner.textContent = "Select at least one unused disk.";
              errBanner.hidden = false;
              return;
            }
            createBtn.disabled = true;
            try {
              const res = await apiPost(`/api/nodes/${encNode(node.node)}/disks/zfs`, {
                name: nameVal,
                raidlevel: raidVal,
                devices: Array.from(selectedDevs),
                compression: compVal,
                ashift: ashiftVal,
                add_storage: addStorageVal,
              });
              maybeOpenUpid(res?.data?.upid, `Created ZFS pool '${nameVal}' on ${node.node}`);
              modalRef.close();
              renderZfsPools();
            } catch (err) {
              errBanner.textContent = err.message;
              errBanner.hidden = false;
              createBtn.disabled = false;
            }
          },
        });

        bodyEl.append(
          errBanner,
          el(
            "div",
            { className: "sf-grid" },
            el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Pool Name *" }), nameInput),
            el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "RAID Level" }), raidSel),
            el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Compression" }), compSel),
            el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "ashift" }), ashiftInput),
            el(
              "div",
              { className: "sf-field full" },
              el("label", { className: "sf-label", text: "Unused Disks" }),
              diskList
            ),
            el(
              "div",
              { className: "sf-field full" },
              el("label", { className: "sf-checkbox-row" }, addStorageCb, el("span", { text: "Add as Proxmox ZFS Storage" }))
            )
          ),
          el(
            "div",
            { className: "actions-row", style: { justifyContent: "flex-end", marginTop: "14px" } },
            el("button", { type: "button", className: "btn btn-secondary", text: "Cancel", onClick: () => modalRef.close() }),
            createBtn
          )
        );
      },
    });
  }

  async function renderZfsPools() {
    clear(body);
    const notice = el("div", { className: "notice", text: `Loading ZFS pools on ${node.node}...` });
    body.appendChild(notice);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks/zfs`);
      if (destroyed || subTab !== "zfs") return;
      const pools = res?.data || [];

      const runScrub = async (pool) => {
        try {
          const out = await apiPost(
            `/api/nodes/${encNode(node.node)}/disks/zfs/${encodeURIComponent(pool.name)}/scrub`,
            {}
          );
          maybeOpenUpid(out?.data?.upid, `Started ZFS scrub on '${pool.name}'`);
          renderZfsPools();
        } catch (err) {
          showToast(`ZFS scrub failed: ${err.message}`, "err");
        }
      };

      clear(body);
      body.appendChild(
        createDataTable({
          rows: pools,
          rowKey: (p) => p.name,
          searchPlaceholder: "Filter ZFS pools...",
          toolbarActions: [
            { label: "+ Create ZFS Pool", variant: "primary", onClick: () => openCreateZfsModal() },
            { label: "Reload", variant: "secondary", onClick: () => renderZfsPools() },
          ],
          columns: [
            { key: "name", label: "Pool", mono: true },
            {
              key: "health",
              label: "Health",
              render: (p) => badge(p.health || "ONLINE", p.health === "ONLINE" ? "ok" : "warn"),
            },
            { key: "size", label: "Size", mono: true, render: (p) => formatBytes(p.size || 0) },
            { key: "alloc", label: "Allocated", mono: true, render: (p) => formatBytes(p.alloc || 0) },
            { key: "free", label: "Free", mono: true, render: (p) => formatBytes(p.free || 0) },
            { key: "frag", label: "Frag", mono: true, render: (p) => `${p.frag ?? 0}%` },
            {
              key: "actions",
              label: "Actions",
              sortable: false,
              render: (p) =>
                el(
                  "div",
                  { className: "actions-row" },
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-secondary",
                    text: "Status",
                    onClick: () => openZfsDetailModal(p.name),
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-primary",
                    text: "Scrub",
                    onClick: () => runScrub(p),
                  })
                ),
            },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) notice.textContent = `Failed to load ZFS pools: ${err.message}`;
    }
  }

  async function openCreateLocalDiskStorageModal(kind) {
    let unusedDisks = [];
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks`);
      unusedDisks = (res?.data || []).filter((d) => d.used === "unused");
    } catch (err) {
      showToast(`Failed to scan disks: ${err.message}`, "err");
      return;
    }
    if (unusedDisks.length === 0) {
      showToast("No unused physical disks available on this node.", "warn");
      return;
    }
    const labels = { lvm: "LVM Volume Group", lvmthin: "LVM-Thin Pool", directory: "Directory Storage" };
    const schema = [
      { name: "name", label: "Name", type: "text", required: true, placeholder: kind === "directory" ? "fast-dir" : `${kind}-data` },
      {
        name: "device",
        label: "Unused Disk",
        type: "select",
        required: true,
        options: unusedDisks.map((d) => ({
          value: d.devpath,
          label: `${d.devpath} — ${formatBytes(d.size)} (${d.model})`,
        })),
      },
    ];
    if (kind === "directory") {
      schema.push({
        name: "filesystem",
        label: "Filesystem",
        type: "select",
        options: ["ext4", "xfs"],
        default: "ext4",
      });
    }
    schema.push({
      name: "add_storage",
      label: "Add Storage",
      type: "checkbox",
      checkboxLabel: "Register as Proxmox storage",
      default: true,
    });

    openSchemaModal({
      title: `Create ${labels[kind]} on ${node.node}`,
      submitLabel: "Create",
      schema,
      initialValues: {
        device: unusedDisks[0].devpath,
        filesystem: "ext4",
        add_storage: true,
      },
      onSubmit: async (vals) => {
        const res = await apiPost(`/api/nodes/${encNode(node.node)}/disks/${kind}`, {
          name: vals.name.trim(),
          device: vals.device,
          filesystem: vals.filesystem || undefined,
          add_storage: Boolean(vals.add_storage),
        });
        maybeOpenUpid(res?.data?.upid, `Created ${labels[kind]} '${vals.name}'`);
        renderSubBody();
      },
    });
  }

  async function renderLvm() {
    clear(body);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks/lvm`);
      if (destroyed || subTab !== "lvm") return;
      const rows = res?.data?.children || [];
      body.appendChild(
        createDataTable({
          rows,
          rowKey: (r) => r.name,
          searchPlaceholder: "Filter LVM volume groups...",
          toolbarActions: [
            { label: "+ Create Volume Group", variant: "primary", onClick: () => openCreateLocalDiskStorageModal("lvm") },
            { label: "Reload", variant: "secondary", onClick: () => renderLvm() },
          ],
          columns: [
            { key: "name", label: "Volume Group", mono: true },
            { key: "lvcount", label: "LVs", mono: true },
            { key: "size", label: "Size", mono: true, render: (r) => formatBytes(r.size || 0) },
            { key: "free", label: "Free", mono: true, render: (r) => formatBytes(r.free || 0) },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) body.appendChild(el("div", { className: "notice error", text: `Failed to load LVM: ${err.message}` }));
    }
  }

  async function renderLvmThin() {
    clear(body);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks/lvmthin`);
      if (destroyed || subTab !== "lvmthin") return;
      const rows = res?.data || [];
      body.appendChild(
        createDataTable({
          rows,
          rowKey: (r) => `${r.vg}/${r.lv}`,
          searchPlaceholder: "Filter LVM-Thin pools...",
          toolbarActions: [
            { label: "+ Create Thinpool", variant: "primary", onClick: () => openCreateLocalDiskStorageModal("lvmthin") },
            { label: "Reload", variant: "secondary", onClick: () => renderLvmThin() },
          ],
          columns: [
            { key: "lv", label: "Thinpool LV", mono: true },
            { key: "vg", label: "VG", mono: true },
            { key: "lv_size", label: "Size", mono: true, render: (r) => formatBytes(r.lv_size || 0) },
            { key: "used", label: "Used", mono: true, render: (r) => formatBytes(r.used || 0) },
            {
              key: "metadata_used",
              label: "Metadata",
              mono: true,
              render: (r) => `${formatBytes(r.metadata_used || 0)} / ${formatBytes(r.metadata_size || 0)}`,
            },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) body.appendChild(el("div", { className: "notice error", text: `Failed to load LVM-Thin: ${err.message}` }));
    }
  }

  async function renderDirectory() {
    clear(body);
    try {
      const res = await apiGet(`/api/nodes/${encNode(node.node)}/disks/directory`);
      if (destroyed || subTab !== "directory") return;
      const rows = res?.data || [];
      body.appendChild(
        createDataTable({
          rows,
          rowKey: (r) => r.path,
          searchPlaceholder: "Filter directory mounts...",
          toolbarActions: [
            { label: "+ Create Directory", variant: "primary", onClick: () => openCreateLocalDiskStorageModal("directory") },
            { label: "Reload", variant: "secondary", onClick: () => renderDirectory() },
          ],
          columns: [
            { key: "path", label: "Mount Path", mono: true },
            { key: "device", label: "Device", mono: true },
            { key: "filesystem", label: "Filesystem", render: (r) => badge(r.filesystem || "ext4") },
            { key: "unitfile", label: "Systemd Unit", mono: true },
          ],
        }).element
      );
    } catch (err) {
      if (!destroyed) body.appendChild(el("div", { className: "notice error", text: `Failed to load directories: ${err.message}` }));
    }
  }

  function renderSubBody() {
    if (subTab === "physical") renderPhysicalDisks();
    else if (subTab === "zfs") renderZfsPools();
    else if (subTab === "lvm") renderLvm();
    else if (subTab === "lvmthin") renderLvmThin();
    else if (subTab === "directory") renderDirectory();
    else renderCephOverviewInto(body, node.node, () => !destroyed && subTab === "ceph");
  }

  renderSubNav();
  renderSubBody();

  return {
    update(nextNode) {
      node = nextNode;
    },
    refresh() {
      renderSubBody();
    },
    destroy() {
      destroyed = true;
    },
  };
}

// ---------------------------------------------------------------------------
// 6. APT Updates & 1-Click Repo Switcher (Zero Subscription Nag!)
// ---------------------------------------------------------------------------

function mountNodeAptTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let repoState = null;
  let packages = [];
  let selectedPveRepo = "no-subscription";
  let selectedCephRepo = "no-subscription";

  clear(container);
  const host = el("div", { className: "form-stack" });
  container.appendChild(host);

  function openVersionsModal() {
    openModal({
      title: `Installed Proxmox VE Package Versions (${node.node})`,
      width: 600,
      renderBody: (bodyEl) => {
        const slot = el("div", {}, el("div", { className: "notice", text: "Loading package versions..." }));
        bodyEl.appendChild(slot);
        apiGet(`/api/nodes/${encNode(node.node)}/apt/versions`)
          .then((res) => {
            clear(slot);
            slot.appendChild(
              createDataTable({
                rows: res?.data || [],
                rowKey: (r) => r.Package,
                searchPlaceholder: "Filter packages...",
                columns: [
                  { key: "Package", label: "Package", mono: true },
                  { key: "Version", label: "Installed Version", mono: true },
                  { key: "RunningKernel", label: "Kernel", mono: true },
                ],
              }).element
            );
          })
          .catch((err) => {
            clear(slot);
            slot.appendChild(el("div", { className: "notice error", text: err.message }));
          });
      },
      actions: [{ label: "Close", variant: "secondary" }],
    });
  }

  async function saveRepoProfile(btn) {
    btn.disabled = true;
    try {
      const res = await apiPut(`/api/nodes/${encNode(node.node)}/apt/repositories`, {
        pve_repo: selectedPveRepo,
        ceph_repo: selectedCephRepo,
        digest: repoState?.digest || undefined,
      });
      repoState = res?.data || repoState;
      selectedPveRepo =
        repoState?.pve_profile === "enterprise" ? "enterprise" : "no-subscription";
      selectedCephRepo = repoState?.ceph_mode || "disabled";
      showToast(
        `Switched APT repos on ${node.node}: PVE=${selectedPveRepo}, Ceph=${selectedCephRepo}`,
        "ok"
      );
      refreshAdvisor({ force: true }).catch(() => {});
      renderView();
    } catch (err) {
      showToast(`Repository switch failed: ${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  }

  async function toggleSingleRepoEntry(entry) {
    try {
      const res = await apiPut(`/api/nodes/${encNode(node.node)}/apt/repositories`, {
        path: entry.path,
        index: entry.index,
        enabled: !entry.enabled,
        digest: repoState?.digest || undefined,
      });
      repoState = res?.data || repoState;
      selectedPveRepo =
        repoState?.pve_profile === "enterprise" ? "enterprise" : "no-subscription";
      selectedCephRepo = repoState?.ceph_mode || "disabled";
      showToast(`Updated repository entry in ${entry.path}`, "ok");
      refreshAdvisor({ force: true }).catch(() => {});
      renderView();
    } catch (err) {
      showToast(`Repo toggle failed: ${err.message}`, "err");
    }
  }

  async function triggerAptUpdate() {
    try {
      const res = await apiPost(`/api/nodes/${encNode(node.node)}/apt/update`, {});
      maybeOpenUpid(res?.data?.upid, `Started apt-get update on ${node.node}`);
      await refresh();
    } catch (err) {
      showToast(`apt update failed: ${err.message}`, "err");
    }
  }

  async function triggerAptUpgrade() {
    const ok = await confirmModal({
      title: `Upgrade Packages on ${node.node}`,
      message: `Run Proxmox VE package upgrade (${packages.length} upgradable packages) on '${node.node}'?`,
      confirmLabel: "Run Upgrade",
    });
    if (!ok) return;
    try {
      const res = await apiPost(`/api/nodes/${encNode(node.node)}/apt/upgrade`, {});
      if (res?.data?.mode === "console") {
        showToast("Opening Node Shell — run 'pveupgrade' to upgrade interactively.", "info");
        setActiveTab("shell");
      } else {
        maybeOpenUpid(res?.data?.upid, `APT upgrade completed on ${node.node}`);
        await refresh();
      }
    } catch (err) {
      showToast(`Upgrade failed: ${err.message}`, "err");
    }
  }

  function buildRadioOption(groupName, value, title, desc, isChecked, onSelect) {
    const radio = el("input", {
      type: "radio",
      name: groupName,
      value,
      checked: isChecked,
      onChange: () => onSelect(value),
    });
    return el(
      "label",
      { className: `repo-option-card ${isChecked ? "active" : ""}` },
      el("div", { className: "actions-row" }, radio, el("strong", { text: title })),
      el("div", { className: "muted", text: desc })
    );
  }

  function renderView() {
    clear(host);
    const pveProfile = repoState?.pve_profile || "enterprise";
    const cephMode = repoState?.ceph_mode || "disabled";
    const cephName = repoState?.ceph_codename || "squid";

    const saveBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      text: "Save & Switch Repositories",
      onClick: () => saveRepoProfile(saveBtn),
    });

    const switcherCard = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", { className: "card-title", text: "1-Click APT Repository Switcher" }),
          badge(`PVE: ${pveProfile}`, pveProfile === "no-subscription" ? "ok" : "info"),
          badge(`Ceph (${cephName}): ${cephMode}`, cephMode === "no-subscription" ? "ok" : "")
        ),
        saveBtn
      ),
      el(
        "div",
        { className: "repo-switcher-grid" },
        el(
          "div",
          { className: "form-stack", style: { gap: "8px" } },
          el("div", { className: "sf-label", text: "Proxmox VE Channel" }),
          buildRadioOption(
            "pve-repo-channel",
            "no-subscription",
            "No-Subscription (Community / Homelab)",
            "Enables download.proxmox.com/debian/pve and disables pve-enterprise cleanly.",
            selectedPveRepo === "no-subscription",
            (v) => {
              selectedPveRepo = v;
              renderView();
            }
          ),
          buildRadioOption(
            "pve-repo-channel",
            "enterprise",
            "Enterprise (Valid Subscription)",
            "Enables enterprise.proxmox.com/debian/pve and disables pve-no-subscription.",
            selectedPveRepo === "enterprise",
            (v) => {
              selectedPveRepo = v;
              renderView();
            }
          )
        ),
        el(
          "div",
          { className: "form-stack", style: { gap: "8px" } },
          el("div", { className: "sf-label", text: `Ceph (${cephName}) Channel` }),
          buildRadioOption(
            "ceph-repo-channel",
            "no-subscription",
            `Ceph ${cephName} No-Subscription`,
            "Community Ceph packages without enterprise repository errors.",
            selectedCephRepo === "no-subscription",
            (v) => {
              selectedCephRepo = v;
              renderView();
            }
          ),
          buildRadioOption(
            "ceph-repo-channel",
            "enterprise",
            `Ceph ${cephName} Enterprise`,
            "Subscription-backed Ceph enterprise repository.",
            selectedCephRepo === "enterprise",
            (v) => {
              selectedCephRepo = v;
              renderView();
            }
          ),
          buildRadioOption(
            "ceph-repo-channel",
            "disabled",
            "Ceph Repos Disabled",
            "Disable all Ceph APT sources on nodes not running Ceph.",
            selectedCephRepo === "disabled",
            (v) => {
              selectedCephRepo = v;
              renderView();
            }
          )
        )
      )
    );

    // Flatten repository entries
    const flatRepos = [];
    for (const f of repoState?.files || []) {
      (f.repositories || []).forEach((r, idx) => {
        flatRepos.push({
          id: `${f.path}:${idx}`,
          path: f.path,
          index: idx,
          enabled: r.Enabled !== false,
          uris: (r.URIs || []).join(" "),
          suites: (r.Suites || []).join(" "),
          components: (r.Components || []).join(" "),
          fileType: f["file-type"] || "list",
        });
      });
    }

    const reposTable = createDataTable({
      rows: flatRepos,
      rowKey: (r) => r.id,
      searchPlaceholder: "Filter APT source entries...",
      columns: [
        {
          key: "enabled",
          label: "Enabled",
          render: (r) => badge(r.enabled ? "Enabled" : "Disabled", r.enabled ? "ok" : ""),
        },
        { key: "path", label: "File", mono: true },
        { key: "uris", label: "URI", mono: true },
        { key: "suites", label: "Suite", mono: true },
        { key: "components", label: "Components", mono: true },
        {
          key: "actions",
          label: "Toggle",
          sortable: false,
          render: (r) =>
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: r.enabled ? "Disable" : "Enable",
              onClick: () => toggleSingleRepoEntry(r),
            }),
        },
      ],
    });

    const packagesTable = createDataTable({
      rows: packages,
      rowKey: (p) => p.Package,
      searchPlaceholder: "Filter upgradable packages...",
      defaultSort: { key: "Package", dir: "asc" },
      emptyText: "All packages on this node are up to date.",
      toolbarActions: [
        { label: "Refresh (apt update)", variant: "primary", onClick: () => triggerAptUpdate() },
        {
          label: "Run Upgrade Task",
          variant: "secondary",
          isDisabled: () => packages.length === 0,
          onClick: () => triggerAptUpgrade(),
        },
        {
          label: ">_ Launch Upgrade Shell",
          variant: "secondary",
          onClick: () => {
            showToast("Opened Node Shell — run 'pveupgrade' to inspect/confirm upgrades.", "info");
            setActiveTab("shell");
          },
        },
        { label: "Package Versions", variant: "secondary", onClick: () => openVersionsModal() },
      ],
      columns: [
        { key: "Package", label: "Package", mono: true },
        { key: "OldVersion", label: "Current", mono: true },
        { key: "Version", label: "New Version", mono: true },
        { key: "Origin", label: "Origin", render: (p) => badge(p.Origin || "Debian") },
        { key: "Section", label: "Section", mono: true },
        { key: "Title", label: "Description" },
      ],
    });

    host.append(
      switcherCard,
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: `Upgradable Packages (${packages.length})` })
        ),
        packagesTable.element
      ),
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: "Configured APT Repository Sources" })
        ),
        reposTable.element
      )
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const repoUrl = `/api/nodes/${encNode(node.node)}/apt/repositories`;
    const pkgUrl = `/api/nodes/${encNode(node.node)}/apt/packages`;
    if (!repoState && !peekApiCache(repoUrl).hit) {
      clear(host);
      host.appendChild(skeletonTable({ rows: 5, cols: 5 }));
    }
    try {
      const swr = { freshMs: 4000, force, signal: abortCtrl.signal };
      const [repoRes, pkgRes] = await Promise.all([
        apiGetSwr(repoUrl, swr),
        apiGetSwr(pkgUrl, swr),
      ]);
      if (destroyed) return;
      repoState = repoRes?.data || {};
      packages = pkgRes?.data || [];
      selectedPveRepo =
        repoState.pve_profile === "enterprise" ? "enterprise" : "no-subscription";
      selectedCephRepo = repoState.ceph_mode || "disabled";
      renderView();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(host);
      host.appendChild(errorBanner(`Failed to load APT state: ${err.message}`, () => refresh(true)));
    }
  }

  refresh(false);

  return {
    update(nextNode) {
      node = nextNode;
    },
    refresh: () => refresh(true),
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// ---------------------------------------------------------------------------
// 7. Certificates & ACME Let's Encrypt
// ---------------------------------------------------------------------------

function mountNodeCertsTab(container, initialNode) {
  let node = initialNode;
  let destroyed = false;
  let certData = null;

  clear(container);
  const host = el("div", { className: "form-stack" });
  container.appendChild(host);

  function openUploadCustomPemModal() {
    let certPem = "";
    let keyPem = "";
    let keyTextarea = null;

    openModal({
      title: `Upload Custom TLS Certificate (${node.node})`,
      subtitle: "Validates PEM certificate chain and PKCS#8 / RSA / EC private key before uploading",
      width: 660,
      onClose: () => {
        keyPem = "";
        if (keyTextarea) keyTextarea.value = "";
      },
      renderBody: (bodyEl, modalRef) => {
        const errBanner = el("div", { className: "notice error", hidden: true });
        const certTextarea = el("textarea", {
          rows: 6,
          className: "mono",
          placeholder: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
          onInput: (ev) => {
            certPem = ev.target.value;
          },
        });
        keyTextarea = el("textarea", {
          rows: 6,
          className: "mono",
          placeholder: "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
          onInput: (ev) => {
            keyPem = ev.target.value;
          },
        });

        const loadFileInto = (textarea, setter) => {
          const fileInput = el("input", {
            type: "file",
            accept: ".pem,.crt,.cer,.key",
            hidden: true,
            onChange: async (ev) => {
              const f = ev.target.files?.[0];
              if (!f) return;
              const txt = await f.text();
              textarea.value = txt;
              setter(txt);
            },
          });
          fileInput.click();
        };

        const uploadBtn = el("button", {
          type: "button",
          className: "btn btn-primary",
          text: "Validate & Upload PEM",
          onClick: async () => {
            errBanner.hidden = true;
            if (!certPem.trim() || !keyPem.trim()) {
              errBanner.textContent = "Both Certificate Chain PEM and Private Key PEM are required.";
              errBanner.hidden = false;
              return;
            }
            uploadBtn.disabled = true;
            try {
              await apiPost(`/api/nodes/${encNode(node.node)}/certificates/custom`, {
                certificates: certPem,
                key: keyPem,
                force: true,
                restart: true,
              });
              keyPem = "";
              keyTextarea.value = "";
              showToast(`Installed custom TLS certificate on ${node.node}`, "ok");
              modalRef.close();
              refresh();
            } catch (err) {
              errBanner.textContent = err.message;
              errBanner.hidden = false;
              uploadBtn.disabled = false;
            }
          },
        });

        bodyEl.append(
          errBanner,
          el(
            "div",
            { className: "form-stack" },
            el(
              "div",
              { className: "sf-field" },
              el(
                "div",
                { className: "sf-label-row" },
                el("label", { className: "sf-label", text: "Certificate Chain (PEM) *" }),
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: "Load .pem / .crt...",
                  onClick: () =>
                    loadFileInto(certTextarea, (t) => {
                      certPem = t;
                    }),
                })
              ),
              certTextarea
            ),
            el(
              "div",
              { className: "sf-field" },
              el(
                "div",
                { className: "sf-label-row" },
                el("label", { className: "sf-label", text: "Private Key (PEM, unencrypted) *" }),
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: "Load .key...",
                  onClick: () =>
                    loadFileInto(keyTextarea, (t) => {
                      keyPem = t;
                    }),
                })
              ),
              keyTextarea
            )
          ),
          el(
            "div",
            { className: "actions-row", style: { justifyContent: "flex-end", marginTop: "14px" } },
            el("button", {
              type: "button",
              className: "btn btn-secondary",
              text: "Cancel",
              onClick: () => modalRef.close(),
            }),
            uploadBtn
          )
        );
      },
    });
  }

  function openAcmeAccountModal() {
    openSchemaModal({
      title: "Register ACME / Let's Encrypt Account",
      subtitle: "Creates or updates a cluster-wide ACME account",
      submitLabel: "Register Account",
      width: 540,
      schema: [
        { name: "name", label: "Account Name", type: "text", required: true, default: "default" },
        { name: "contact", label: "Contact Email", type: "text", required: true, placeholder: "ops@example.com" },
        {
          name: "directory",
          label: "ACME Directory",
          type: "select",
          fullWidth: true,
          options: [
            { value: "https://acme-v02.api.letsencrypt.org/directory", label: "Let's Encrypt V2 (Production)" },
            { value: "https://acme-staging-v02.api.letsencrypt.org/directory", label: "Let's Encrypt V2 (Staging)" },
          ],
          default: "https://acme-v02.api.letsencrypt.org/directory",
        },
        {
          name: "tos_accepted",
          label: "Terms of Service",
          type: "checkbox",
          checkboxLabel: "I accept the Let's Encrypt ACME Subscriber Agreement",
          default: true,
        },
      ],
      initialValues: {
        name: "default",
        contact: "ops@prod-dc-01.local",
        directory: "https://acme-v02.api.letsencrypt.org/directory",
        tos_accepted: true,
      },
      onSubmit: async (vals) => {
        const res = await apiPost(`/api/nodes/${encNode(node.node)}/certificates/acme/account`, vals);
        maybeOpenUpid(res?.data?.upid, `Registered ACME account '${vals.name}'`);
        refresh();
      },
    });
  }

  function openAcmeConfigModal() {
    const accounts = certData?.acme_accounts || [];
    const plugins = certData?.acme_plugins || [];
    const currentDom = String(certData?.acme_config?.acmedomain0 || "").split(",")[0] || `${node.node}.prod.local`;

    openSchemaModal({
      title: `Configure ACME Domain on ${node.node}`,
      submitLabel: "Save ACME Domain",
      width: 520,
      schema: [
        {
          name: "account",
          label: "ACME Account",
          type: "select",
          options: accounts.length > 0 ? accounts.map((a) => a.name) : ["default"],
          default: accounts[0]?.name || "default",
        },
        {
          name: "plugin",
          label: "Challenge Plugin",
          type: "select",
          options:
            plugins.length > 0
              ? plugins.map((p) => ({ value: p.plugin, label: `${p.plugin} (${p.type})` }))
              : ["standalone"],
          default: plugins[0]?.plugin || "standalone",
        },
        {
          name: "domain",
          label: "Domain (FQDN)",
          type: "text",
          required: true,
          fullWidth: true,
        },
      ],
      initialValues: {
        account: accounts[0]?.name || "default",
        plugin: plugins[0]?.plugin || "standalone",
        domain: currentDom,
      },
      onSubmit: async (vals) => {
        await apiPut(`/api/nodes/${encNode(node.node)}/certificates/acme/config`, {
          account: vals.account,
          plugin: vals.plugin,
          domain: vals.domain,
          digest: certData?.acme_config?.digest || undefined,
        });
        showToast(`Saved ACME domain '${vals.domain}' on ${node.node}`, "ok");
        refresh();
      },
    });
  }

  async function triggerAcme(action) {
    try {
      const res = await apiPost(`/api/nodes/${encNode(node.node)}/certificates/acme/${action}`, {
        force: true,
      });
      maybeOpenUpid(
        res?.data?.upid,
        action === "order"
          ? `Ordered Let's Encrypt certificate for ${node.node}`
          : `Renewed Let's Encrypt certificate for ${node.node}`
      );
      refresh();
    } catch (err) {
      showToast(`ACME ${action} failed: ${err.message}`, "err");
    }
  }

  async function resetCustomCert() {
    const ok = await confirmModal({
      title: "Reset Custom TLS Certificate",
      message: `Remove custom pveproxy-ssl.pem on ${node.node} and revert to the cluster-signed node certificate?`,
      confirmLabel: "Reset Certificate",
      danger: true,
    });
    if (!ok) return;
    try {
      await apiDelete(`/api/nodes/${encNode(node.node)}/certificates/custom`);
      showToast(`Reverted to default node certificate on ${node.node}`, "ok");
      refresh();
    } catch (err) {
      showToast(`Reset failed: ${err.message}`, "err");
    }
  }

  function renderView() {
    clear(host);
    const certs = certData?.certificates || [];
    const accounts = certData?.acme_accounts || [];
    const acmeCfg = certData?.acme_config || {};
    const hasCustom = certs.some((c) => c.filename === "pveproxy-ssl.pem");

    const certsTable = createDataTable({
      rows: certs,
      rowKey: (c) => c.filename,
      searchPlaceholder: "Filter certificates...",
      toolbarActions: [
        { label: "Upload Custom PEM...", variant: "primary", onClick: () => openUploadCustomPemModal() },
        {
          label: "Reset Custom Cert",
          variant: "danger",
          isDisabled: () => !hasCustom,
          onClick: () => resetCustomCert(),
        },
        { label: "Reload", variant: "secondary", onClick: () => refresh() },
      ],
      columns: [
        {
          key: "filename",
          label: "File",
          mono: true,
          render: (c) =>
            el(
              "span",
              { className: "actions-row" },
              el("span", { text: c.filename }),
              c.acme ? badge("ACME", "ok") : c.custom ? badge("Custom", "info") : null
            ),
        },
        { key: "subject", label: "Subject", mono: true },
        { key: "issuer", label: "Issuer" },
        {
          key: "san",
          label: "SANs",
          mono: true,
          render: (c) => (Array.isArray(c.san) && c.san.length ? c.san.join(", ") : "—"),
        },
        { key: "notbefore", label: "Valid From", mono: true, render: (c) => formatDate(c.notbefore) },
        { key: "notafter", label: "Expires", mono: true, render: (c) => formatDate(c.notafter) },
        {
          key: "fingerprint",
          label: "Fingerprint",
          mono: true,
          render: (c) => String(c.fingerprint || "—").slice(0, 29),
        },
      ],
    });

    const acmeKv = el("table", { className: "kv-table" });
    acmeKv.append(
      el(
        "tr",
        {},
        el("th", { text: "Registered Accounts" }),
        el("td", {
          className: "mono",
          text:
            accounts.length > 0
              ? accounts.map((a) => `${a.name} (${a.contact})`).join(", ")
              : "None",
        })
      ),
      el(
        "tr",
        {},
        el("th", { text: "Node ACME Account" }),
        el("td", { className: "mono", text: acmeCfg.acme || "Not configured" })
      ),
      el(
        "tr",
        {},
        el("th", { text: "Configured Domain" }),
        el("td", { className: "mono", text: acmeCfg.acmedomain0 || "Not configured" })
      )
    );

    const acmeCard = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el("h3", { className: "card-title", text: "ACME / Let's Encrypt Automated TLS" }),
        el(
          "div",
          { className: "actions-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Register Account...",
            onClick: () => openAcmeAccountModal(),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Configure Domain...",
            onClick: () => openAcmeConfigModal(),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Order Certificate Now",
            onClick: () => triggerAcme("order"),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Renew Certificate",
            onClick: () => triggerAcme("renew"),
          })
        )
      ),
      acmeKv
    );

    host.append(
      el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "card-header" },
          el("h3", { className: "card-title", text: `TLS Certificates (${node.node})` })
        ),
        certsTable.element
      ),
      acmeCard
    );
  }

  let abortCtrl = null;
  async function refresh(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const url = `/api/nodes/${encNode(node.node)}/certificates`;
    if (!certData && !peekApiCache(url).hit) {
      clear(host);
      host.appendChild(skeletonTable({ rows: 4, cols: 6 }));
    }
    try {
      const res = await apiGetSwr(url, {
        freshMs: 5000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          certData = fresh?.data || {};
          renderView();
        },
      });
      if (destroyed) return;
      certData = res?.data || {};
      renderView();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(host);
      host.appendChild(
        errorBanner(`Failed to load certificates: ${err.message}`, () => refresh(true))
      );
    }
  }

  refresh(false);

  return {
    update(nextNode) {
      node = nextNode;
    },
    refresh: () => refresh(true),
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

// ---------------------------------------------------------------------------
// Public Dispatcher
// ---------------------------------------------------------------------------

export function mountNodeView(container, nodeItem, tab) {
  switch (tab) {
    case "summary":
      return mountNodeSummaryTab(container, nodeItem);
    case "system":
      return mountNodeSystemTab(container, nodeItem);
    case "network":
      return mountNodeNetworkTab(container, nodeItem);
    case "disks":
      return mountNodeDisksTab(container, nodeItem);
    case "ceph":
      return mountNodeCephTab(container, nodeItem);
    case "apt":
      return mountNodeAptTab(container, nodeItem);
    case "certificates":
      return mountNodeCertsTab(container, nodeItem);
    default:
      return mountNodeSummaryTab(container, nodeItem);
  }
}

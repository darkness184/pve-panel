/**
 * Wave 2 (U6): "What-If" Placement & Capacity Simulator.
 *
 * Embeds live Before -> After capacity impact bars across Create VM, Create LXC,
 * Clone, Mass-Clone (N copies), and Migrate wizards:
 * - Stacked progress bars: Current Allocation % (solid) + +Projected Delta % (striped) = Projected Total %
 * - Automatic lowest-pressure valid node badge: "★ Best Fit" (1-click apply)
 * - Inline amber (> 90%) and red (> 100%) capacity warning banners for Node RAM & Target Storage
 *
 * Pure ES module with zero /vendor imports and zero unguarded top-level DOM side effects
 * so Node unit tests can import and test all math directly.
 */

import { badge, clear, el, formatBytes } from "../lib/dom.js";
import { getGuests, getNodes, getStorages, subscribe } from "../lib/store.js";

export const MIB_BYTES = 1024 * 1024;
export const GIB_BYTES = 1024 * 1024 * 1024;

// =============================================================================
// 1. Pure Placement & Projection Math
// =============================================================================

export function computeStorageWhatIfProjection({
  storages = [],
  targetNode = "",
  storageName = "",
  deltaDiskBytes = 0,
} = {}) {
  const name = String(storageName || "").trim();
  const delta = Math.max(0, Number(deltaDiskBytes) || 0);
  if (!name) {
    return null;
  }

  let matched = (storages || []).find(
    (s) => s && s.storage === name && (!targetNode || s.node === targetNode)
  );
  if (!matched) {
    matched = (storages || []).find(
      (s) => s && s.storage === name && (s.shared === 1 || s.shared === true)
    );
  }
  if (!matched) {
    return {
      found: false,
      storage: name,
      node: targetNode,
      shared: false,
      currentBytes: 0,
      deltaBytes: delta,
      projectedBytes: delta,
      totalBytes: 0,
      currentPct: 0,
      deltaPct: 0,
      projectedPct: 0,
      exceeds90: false,
      exceeds100: false,
    };
  }

  const totalBytes = Math.max(0, Number(matched.maxdisk ?? matched.total) || 0);
  const currentBytes = Math.max(0, Number(matched.disk ?? matched.used) || 0);
  const projectedBytes = currentBytes + delta;
  const currentPct = totalBytes > 0 ? (currentBytes / totalBytes) * 100 : 0;
  const deltaPct = totalBytes > 0 ? (delta / totalBytes) * 100 : 0;
  const projectedPct = totalBytes > 0 ? (projectedBytes / totalBytes) * 100 : 0;

  return {
    found: true,
    storage: matched.storage,
    node: matched.node || targetNode,
    shared: Boolean(matched.shared === 1 || matched.shared === true),
    currentBytes,
    deltaBytes: delta,
    projectedBytes,
    totalBytes,
    currentPct,
    deltaPct,
    projectedPct,
    exceeds90: projectedPct > 90,
    exceeds100: projectedPct > 100,
  };
}

/**
 * Computes Before -> After capacity projections across candidate cluster nodes
 * and selects the lowest-pressure valid node as `bestFitNode` ("★ Best Fit").
 */
export function computeWhatIfPlacement({
  mode = "create",
  nodes = [],
  guests = [],
  storages = [],
  targetNode = "",
  sourceNode = null,
  deltaMemBytes = 0,
  deltaCores = 0,
  deltaDiskBytes = 0,
  targetStorage = "",
} = {}) {
  const safeDeltaMem = Math.max(0, Number(deltaMemBytes) || 0);
  const safeDeltaCores = Math.max(0, Number(deltaCores) || 0);
  const safeDeltaDisk = Math.max(0, Number(deltaDiskBytes) || 0);
  const safeTargetStorage = String(targetStorage || "").trim();

  // Baseline per node: sum of running non-template guests' maxmem & maxcpu
  const baselineByNode = new Map();
  for (const g of guests || []) {
    if (!g || g.template || g.status !== "running" || !g.node) continue;
    const prev = baselineByNode.get(g.node) || { memBytes: 0, cores: 0, count: 0 };
    prev.memBytes += Math.max(0, Number(g.maxmem) || 0);
    prev.cores += Math.max(0, Number(g.maxcpu) || 0);
    prev.count += 1;
    baselineByNode.set(g.node, prev);
  }

  let sourceRelief = null;
  const candidates = [];

  for (const n of nodes || []) {
    if (!n || !n.node) continue;
    const base = baselineByNode.get(n.node) || { memBytes: 0, cores: 0, count: 0 };
    const maxMemBytes = Math.max(0, Number(n.maxmem) || 0);
    const maxCores = Math.max(0, Number(n.maxcpu) || 0);
    const currentMemBytes = base.memBytes;
    const currentCores = base.cores;

    if (mode === "migrate" && sourceNode && n.node === sourceNode) {
      const afterMemBytes = Math.max(0, currentMemBytes - safeDeltaMem);
      const afterCores = Math.max(0, currentCores - safeDeltaCores);
      sourceRelief = {
        node: n.node,
        beforeMemPct: maxMemBytes > 0 ? (currentMemBytes / maxMemBytes) * 100 : 0,
        afterMemPct: maxMemBytes > 0 ? (afterMemBytes / maxMemBytes) * 100 : 0,
        beforeMemBytes: currentMemBytes,
        afterMemBytes,
        maxMemBytes,
        beforeCores: currentCores,
        afterCores,
        maxCores,
      };
      continue;
    }

    const projectedMemBytes = currentMemBytes + safeDeltaMem;
    const projectedCores = currentCores + safeDeltaCores;

    const currentMemPct = maxMemBytes > 0 ? (currentMemBytes / maxMemBytes) * 100 : 0;
    const deltaMemPct = maxMemBytes > 0 ? (safeDeltaMem / maxMemBytes) * 100 : 0;
    const projectedMemPct = maxMemBytes > 0 ? (projectedMemBytes / maxMemBytes) * 100 : 0;

    const currentCpuPct = maxCores > 0 ? (currentCores / maxCores) * 100 : 0;
    const deltaCpuPct = maxCores > 0 ? (safeDeltaCores / maxCores) * 100 : 0;
    const projectedCpuPct = maxCores > 0 ? (projectedCores / maxCores) * 100 : 0;

    const storageProjection = safeTargetStorage
      ? computeStorageWhatIfProjection({
          storages,
          targetNode: n.node,
          storageName: safeTargetStorage,
          deltaDiskBytes: safeDeltaDisk,
        })
      : null;

    const isOnline = String(n.status || "online") === "online";
    const storageFits =
      !storageProjection ||
      safeDeltaDisk <= 0 ||
      (storageProjection.found && storageProjection.projectedPct <= 100);
    const isValidFit = isOnline && maxMemBytes > 0 && projectedMemPct <= 100 && storageFits;

    const memPressure = projectedMemPct / 100;
    const cpuPressure = Math.min(projectedCpuPct / 100, 2.5);
    const diskPressure =
      storageProjection && storageProjection.found ? storageProjection.projectedPct / 100 : 0;
    const pressureScore = memPressure * 0.7 + cpuPressure * 0.2 + diskPressure * 0.1;

    candidates.push({
      node: n.node,
      status: n.status || "online",
      isOnline,
      isSelected: n.node === targetNode,
      isValidFit,
      pressureScore,
      currentMemBytes,
      deltaMemBytes: safeDeltaMem,
      projectedMemBytes,
      maxMemBytes,
      currentMemPct,
      deltaMemPct,
      projectedMemPct,
      currentCores,
      deltaCores: safeDeltaCores,
      projectedCores,
      maxCores,
      currentCpuPct,
      deltaCpuPct,
      projectedCpuPct,
      storageProjection,
    });
  }

  // Pick lowest-pressure valid node as ★ Best Fit
  const validCandidates = candidates.filter((c) => c.isValidFit);
  validCandidates.sort((a, b) => {
    if (Math.abs(a.pressureScore - b.pressureScore) > 1e-6) {
      return a.pressureScore - b.pressureScore;
    }
    return a.node.localeCompare(b.node);
  });
  const bestFitNode = validCandidates.length > 0 ? validCandidates[0].node : null;

  for (const c of candidates) {
    c.isBestFit = Boolean(bestFitNode && c.node === bestFitNode);
  }

  const selected =
    candidates.find((c) => c.node === targetNode) || candidates[0] || null;
  const selectedStorage = selected?.storageProjection || null;

  const warnings = [];
  let warningLevel = "ok";

  const promote = (lvl) => {
    if (lvl === "critical") warningLevel = "critical";
    else if (lvl === "warn" && warningLevel === "ok") warningLevel = "warn";
  };

  if (selected) {
    if (!selected.isOnline) {
      promote("critical");
      warnings.push({
        level: "critical",
        message: `Target node ${selected.node} is currently ${selected.status}. Select an online cluster node.`,
      });
    }
    if (selected.projectedMemPct > 100) {
      promote("critical");
      warnings.push({
        level: "critical",
        message: `RAM Overcommit Alert: Projected allocation on ${selected.node} reaches ${selected.projectedMemPct.toFixed(1)}% (${formatBytes(selected.projectedMemBytes)} / ${formatBytes(selected.maxMemBytes)}).${bestFitNode && bestFitNode !== selected.node ? ` Consider switching to ★ Best Fit node ${bestFitNode}.` : ""}`,
      });
    } else if (selected.projectedMemPct > 90) {
      promote("warn");
      warnings.push({
        level: "warn",
        message: `High RAM Pressure: Projected allocation on ${selected.node} reaches ${selected.projectedMemPct.toFixed(1)}% (> 90%).${bestFitNode && bestFitNode !== selected.node ? ` ★ Best Fit node ${bestFitNode} has lower pressure.` : ""}`,
      });
    }

    if (selectedStorage && safeDeltaDisk > 0) {
      if (!selectedStorage.found) {
        promote("warn");
        warnings.push({
          level: "warn",
          message: `Storage '${selectedStorage.storage}' was not found in telemetry on ${selected.node}.`,
        });
      } else if (selectedStorage.projectedPct > 100) {
        promote("critical");
        warnings.push({
          level: "critical",
          message: `Storage Exhaustion Alert: Target storage '${selectedStorage.storage}' reaches ${selectedStorage.projectedPct.toFixed(1)}% (${formatBytes(selectedStorage.projectedBytes)} / ${formatBytes(selectedStorage.totalBytes)}).`,
        });
      } else if (selectedStorage.projectedPct > 90) {
        promote("warn");
        warnings.push({
          level: "warn",
          message: `High Storage Usage: Target storage '${selectedStorage.storage}' reaches ${selectedStorage.projectedPct.toFixed(1)}% (> 90%).`,
        });
      }
    }
  }

  if (candidates.length > 0 && !bestFitNode && warnings.every((w) => w.level !== "critical")) {
    promote("critical");
    warnings.push({
      level: "critical",
      message: "No online node can accommodate this workload without exceeding 100% RAM or storage capacity.",
    });
  }

  return {
    mode,
    targetNode: selected?.node || targetNode,
    bestFitNode,
    candidates,
    selected,
    selectedStorage,
    sourceRelief,
    warnings,
    warningLevel,
    deltaMemBytes: safeDeltaMem,
    deltaCores: safeDeltaCores,
    deltaDiskBytes: safeDeltaDisk,
    targetStorage: safeTargetStorage,
  };
}

// =============================================================================
// 2. Live DOM What-If Placement Simulator Widget (XSS-Safe)
// =============================================================================

function stackedBarVariant(projectedPct) {
  if (projectedPct > 100) return "err";
  if (projectedPct > 90) return "warn";
  return "ok";
}

function buildStackedBar(currentPct, deltaPct, projectedPct) {
  const curW = Math.max(0, Math.min(100, currentPct));
  const remW = Math.max(0, 100 - curW);
  const deltaW = Math.max(0, Math.min(remW, deltaPct));
  const variant = stackedBarVariant(projectedPct);

  return el(
    "div",
    {
      className: `whatif-bar-track is-${variant}`,
      role: "progressbar",
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": String(Math.round(projectedPct)),
    },
    el("div", {
      className: `whatif-bar-current is-${variant}`,
      style: { width: `${curW.toFixed(2)}%` },
    }),
    deltaW > 0
      ? el("div", {
          className: `whatif-bar-delta is-${variant}`,
          style: { width: `${deltaW.toFixed(2)}%` },
        })
      : null
  );
}

/**
 * Reusable live "What-If" Placement & Capacity Simulator widget for wizards & modals.
 */
export function createWhatIfSimulator({
  mode = "create",
  getParams,
  onSelectNode = null,
} = {}) {
  const root = el("section", {
    className: "whatif-panel",
    "aria-label": "What-If Placement & Capacity Simulator",
  });

  let lastProjection = null;

  function render() {
    const params = typeof getParams === "function" ? getParams() || {} : {};
    const proj = computeWhatIfPlacement({
      mode,
      nodes: getNodes(),
      guests: getGuests(),
      storages: getStorages(),
      targetNode: params.targetNode || "",
      sourceNode: params.sourceNode || null,
      deltaMemBytes: params.deltaMemBytes || 0,
      deltaCores: params.deltaCores || 0,
      deltaDiskBytes: params.deltaDiskBytes || 0,
      targetStorage: params.targetStorage || "",
    });
    lastProjection = proj;

    clear(root);

    const deltaParts = [];
    if (params.copyCount && Number(params.copyCount) > 1) {
      deltaParts.push(`×${Number(params.copyCount)} copies`);
    }
    if (proj.deltaMemBytes > 0) deltaParts.push(`+${formatBytes(proj.deltaMemBytes)} RAM`);
    if (proj.deltaCores > 0) deltaParts.push(`+${proj.deltaCores} vCPU`);
    if (proj.deltaDiskBytes > 0 && proj.targetStorage) {
      deltaParts.push(`+${formatBytes(proj.deltaDiskBytes)} on ${proj.targetStorage}`);
    }

    const header = el(
      "div",
      { className: "whatif-header" },
      el(
        "div",
        { className: "whatif-title-row" },
        el("strong", { className: "whatif-title", text: "What-If Capacity Impact" }),
        deltaParts.length > 0 ? badge(deltaParts.join(" · "), "info") : null
      ),
      proj.bestFitNode && proj.bestFitNode !== proj.targetNode && typeof onSelectNode === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-primary whatif-apply-best",
            dataset: { whatifApplyBest: proj.bestFitNode },
            text: `★ Use Best Fit (${proj.bestFitNode})`,
            onClick: () => onSelectNode(proj.bestFitNode),
          })
        : null
    );
    root.appendChild(header);

    if (proj.sourceRelief) {
      const sr = proj.sourceRelief;
      root.appendChild(
        el("div", {
          className: "whatif-source-note muted mono",
          text: `Source relief (${sr.node}): RAM ${sr.beforeMemPct.toFixed(1)}% → ${sr.afterMemPct.toFixed(1)}% (${formatBytes(sr.afterMemBytes)} / ${formatBytes(sr.maxMemBytes)})`,
        })
      );
    }

    const listEl = el("div", { className: "whatif-node-list" });
    if (proj.candidates.length === 0) {
      listEl.appendChild(
        el("div", { className: "muted", text: "No candidate cluster nodes available." })
      );
    } else {
      for (const c of proj.candidates) {
        const clickable = typeof onSelectNode === "function" && !c.isSelected && c.isOnline;
        const row = el(
          "div",
          {
            className: `whatif-node-row${c.isSelected ? " is-selected" : ""}${c.isBestFit ? " is-best-fit" : ""}${clickable ? " is-clickable" : ""}`,
            dataset: { whatifNode: c.node },
            tabIndex: clickable ? 0 : undefined,
            role: clickable ? "button" : undefined,
            title: clickable ? `Select ${c.node} as Target Node` : undefined,
            onClick: clickable ? () => onSelectNode(c.node) : undefined,
            onKeydown: clickable
              ? (ev) => {
                  if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    onSelectNode(c.node);
                  }
                }
              : undefined,
          },
          el(
            "div",
            { className: "whatif-node-meta" },
            el(
              "div",
              { className: "whatif-node-badges" },
              el("strong", { className: "mono", text: c.node }),
              c.isSelected ? badge("Target", "info") : null,
              c.isBestFit
                ? el("span", {
                    className: "badge badge-ok whatif-best-fit",
                    dataset: { whatifBestFit: c.node },
                    text: "★ Best Fit",
                  })
                : null,
              !c.isOnline ? badge(c.status, "err") : null
            ),
            el("span", {
              className: `whatif-pct mono${c.projectedMemPct > 100 ? " is-err" : c.projectedMemPct > 90 ? " is-warn" : ""}`,
              text: `RAM ${c.currentMemPct.toFixed(1)}% → ${c.projectedMemPct.toFixed(1)}% (${formatBytes(c.projectedMemBytes)} / ${formatBytes(c.maxMemBytes)}) · vCPU ${c.currentCores}→${c.projectedCores}/${c.maxCores}`,
            })
          ),
          buildStackedBar(c.currentMemPct, c.deltaMemPct, c.projectedMemPct)
        );
        listEl.appendChild(row);
      }
    }
    root.appendChild(listEl);

    // Target storage Before -> After bar
    const sp = proj.selectedStorage;
    if (sp && sp.found && proj.deltaDiskBytes > 0) {
      root.appendChild(
        el(
          "div",
          { className: "whatif-storage-row", dataset: { whatifStorage: sp.storage } },
          el(
            "div",
            { className: "whatif-node-meta" },
            el(
              "div",
              { className: "whatif-node-badges" },
              el("strong", { className: "mono", text: `Storage: ${sp.storage}` }),
              badge(sp.shared ? "Shared" : `Local (${sp.node})`, sp.shared ? "info" : "muted")
            ),
            el("span", {
              className: `whatif-pct mono${sp.exceeds100 ? " is-err" : sp.exceeds90 ? " is-warn" : ""}`,
              text: `${sp.currentPct.toFixed(1)}% → ${sp.projectedPct.toFixed(1)}% (${formatBytes(sp.projectedBytes)} / ${formatBytes(sp.totalBytes)})`,
            })
          ),
          buildStackedBar(sp.currentPct, sp.deltaPct, sp.projectedPct)
        )
      );
    }

    // Inline threshold warning banner (>90% amber, >100% red)
    if (proj.warnings.length > 0) {
      for (const w of proj.warnings) {
        root.appendChild(
          el("div", {
            className: `whatif-warning notice ${w.level === "critical" ? "error" : "warn"}`,
            dataset: { whatifWarningLevel: w.level },
            role: "alert",
            text: w.message,
          })
        );
      }
    }

    // Legend row
    root.appendChild(
      el(
        "div",
        { className: "whatif-legend muted" },
        el(
          "span",
          { className: "whatif-legend-item" },
          el("span", { className: "whatif-swatch solid" }),
          "Current Allocation"
        ),
        el(
          "span",
          { className: "whatif-legend-item" },
          el("span", { className: "whatif-swatch striped" }),
          "+Projected Delta"
        )
      )
    );
  }

  const unsub = subscribe(() => render());
  render();

  return {
    element: root,
    update: render,
    getProjection: () => lastProjection,
    destroy() {
      unsub();
    },
  };
}

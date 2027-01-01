/**
 * Wave 2 (U2): Git-Style Interactive Snapshot DAG View.
 * - Reconstructs parent-child branching history from each snapshot's `parent`
 *   up to `current` ("YOU ARE HERE / HEAD" live state).
 * - Renders a pixel-aligned <svg> commit-tree rail (vertical trunk + smooth
 *   cubic Bezier branch forks + double-ring HEAD bullseye + vmstate dots)
 *   created strictly via document.createElementNS (ZERO innerHTML).
 */

import { badge, clear, el } from "../lib/dom.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const AGED_SNAP_SECS = 14 * 86400;

function isTruthy(v) {
  return v === 1 || v === "1" || v === true || v === "true" || v === "on";
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  return node;
}

export function formatRelativeSnapTime(unixSecs, nowSecs = Math.floor(Date.now() / 1000)) {
  const ts = Number(unixSecs);
  if (!Number.isFinite(ts) || ts <= 0) return "—";
  const delta = Math.max(0, Math.floor(nowSecs - ts));
  if (delta < 60) return "just now";
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`;
  const days = Math.floor(delta / 86400);
  if (days < 60) return `${days}d ago`;
  return `${Math.floor(days / 30)}mo ago`;
}

export function formatAbsoluteSnapTime(unixSecs) {
  const ts = Number(unixSecs);
  if (!Number.isFinite(ts) || ts <= 0) return "—";
  const d = new Date(ts * 1000);
  const pad2 = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

/**
 * Pure DAG reconstruction & swimlane assignment for Proxmox snapshots.
 * Returns `{ rows, edges, laneCount, branchCount, snapshotCount }`.
 */
export function buildSnapshotDagLayout(rawSnapshots) {
  const input = Array.isArray(rawSnapshots) ? rawSnapshots : [];
  const byName = new Map();
  for (const item of input) {
    if (!item || !item.name) continue;
    byName.set(String(item.name), { ...item, name: String(item.name) });
  }
  if (!byName.has("current")) {
    byName.set("current", {
      name: "current",
      description: "You are here!",
      running: 0,
    });
  }

  // Build parent -> children adjacency (dangling parents become roots)
  const childrenMap = new Map(); // parentName | null -> node[]
  const addChild = (parentKey, node) => {
    let list = childrenMap.get(parentKey);
    if (!list) {
      list = [];
      childrenMap.set(parentKey, list);
    }
    list.push(node);
  };

  for (const node of byName.values()) {
    const p =
      node.parent && String(node.parent) !== node.name && byName.has(String(node.parent))
        ? String(node.parent)
        : null;
    node._resolvedParent = p;
    addChild(p, node);
  }

  // Trace HEAD lineage from `current` back to its root (cycle-safe)
  const headPath = new Set();
  let curName = "current";
  let guard = 0;
  while (curName && byName.has(curName) && !headPath.has(curName) && guard < byName.size + 2) {
    headPath.add(curName);
    curName = byName.get(curName)._resolvedParent;
    guard += 1;
  }

  // Sort siblings: HEAD-path trunk first (or earliest timestamp), secondary branches after
  for (const list of childrenMap.values()) {
    list.sort((a, b) => {
      const aHead = headPath.has(a.name) ? 0 : 1;
      const bHead = headPath.has(b.name) ? 0 : 1;
      if (aHead !== bHead) return aHead - bHead;
      const aIsCur = a.name === "current" ? 1 : 0;
      const bIsCur = b.name === "current" ? 1 : 0;
      if (aIsCur !== bIsCur) return aIsCur - bIsCur;
      return (Number(a.snaptime) || 0) - (Number(b.snaptime) || 0);
    });
  }

  const rows = [];
  const rowIndexByName = new Map();
  const visited = new Set();
  let maxLane = 0;
  let branchCount = 0;

  const visit = (node, lane, depth) => {
    if (!node || visited.has(node.name)) return;
    visited.add(node.name);
    if (lane > maxLane) maxLane = lane;

    const children = childrenMap.get(node.name) || [];
    const rowIdx = rows.length;
    rowIndexByName.set(node.name, rowIdx);
    rows.push({
      node,
      name: node.name,
      parent: node._resolvedParent,
      isCurrent: node.name === "current",
      onHeadPath: headPath.has(node.name),
      lane,
      depth,
      isBranchPoint: children.length > 1,
      rowIdx,
    });

    for (let i = 0; i < children.length; i++) {
      const child = children[i];
      if (i === 0) {
        visit(child, lane, depth + 1);
      } else {
        branchCount += 1;
        visit(child, maxLane + 1, depth + 1);
      }
    }
  };

  const roots = childrenMap.get(null) || [];
  for (let i = 0; i < roots.length; i++) {
    visit(roots[i], i === 0 ? 0 : maxLane + 1, 0);
  }
  // Safety pass in case of a cycle in malformed upstream data
  for (const node of byName.values()) {
    if (!visited.has(node.name)) {
      visit(node, maxLane + 1, 0);
    }
  }

  const edges = [];
  for (const row of rows) {
    if (row.parent && rowIndexByName.has(row.parent)) {
      const fromRow = rowIndexByName.get(row.parent);
      const parentRec = rows[fromRow];
      edges.push({
        fromRow,
        fromLane: parentRec.lane,
        toRow: row.rowIdx,
        toLane: row.lane,
        isHeadEdge: parentRec.onHeadPath && row.onHeadPath,
        laneColorIdx: row.lane,
      });
    }
  }

  return {
    rows,
    edges,
    laneCount: maxLane + 1,
    branchCount,
    snapshotCount: Math.max(0, rows.length - 1),
  };
}

/**
 * Renders the Git-Style Interactive Snapshot DAG view alongside 1-click actions.
 * Returns `{ element, layout, destroy() }`.
 */
export function createSnapshotDagView({
  guest,
  snapshots = [],
  onTakeSnapshot = null,
  onRollback = null,
  onViewConfig = null,
  onEdit = null,
  onDelete = null,
} = {}) {
  const layout = buildSnapshotDagLayout(snapshots);
  const nowSecs = Math.floor(Date.now() / 1000);
  const laneSpacing = 20;
  const padX = 16;
  const railWidth = Math.max(44, padX * 2 + (layout.laneCount - 1) * laneSpacing + 8);

  const laneColors = [
    "var(--accent)",
    "var(--info)",
    "var(--warn)",
    "var(--ok)",
    "var(--muted)",
  ];

  const svg = svgEl("svg", {
    class: "snap-dag-svg",
    width: railWidth,
    height: Math.max(60, layout.rows.length * 56),
    "aria-hidden": "true",
  });
  const railWrap = el(
    "div",
    { className: "snap-dag-rail", style: { width: `${railWidth}px` } },
    svg
  );
  const rowsWrap = el("div", { className: "snap-dag-rows" });
  const container = el("div", { className: "snap-dag-container" }, railWrap, rowsWrap);

  const rowEls = [];
  for (const row of layout.rows) {
    const n = row.node;
    const isCurrent = row.isCurrent;
    const aged =
      !isCurrent &&
      Number.isFinite(Number(n.snaptime)) &&
      nowSecs - Number(n.snaptime) > AGED_SNAP_SECS;

    const titleLine = el(
      "div",
      { className: "snap-dag-title-line" },
      el("strong", {
        className: "mono snap-dag-name",
        text: isCurrent ? "NOW (current)" : n.name,
      }),
      isCurrent ? badge("YOU ARE HERE · HEAD", "ok") : null,
      !isCurrent && row.lane > 0 ? badge(`branch ← ${row.parent || "root"}`, "info") : null,
      isCurrent
        ? badge(n.running ? "Running" : "Stopped", n.running ? "ok" : "muted")
        : isTruthy(n.vmstate)
          ? badge("RAM Included (vmstate)", "info")
          : badge("Disk Only", "muted"),
      aged ? badge(">14d CoW", "warn") : null
    );

    const timeLine = el(
      "div",
      { className: "snap-dag-meta" },
      isCurrent
        ? el("span", {
            className: "mono muted",
            text: `Live ${guest?.type?.toUpperCase() || "GUEST"} ${guest?.vmid ?? ""} state${row.parent ? ` · parent: ${row.parent}` : ""}`,
          })
        : el(
            "span",
            { className: "mono snap-dag-time" },
            el("span", {
              className: "snap-dag-rel",
              text: formatRelativeSnapTime(n.snaptime, nowSecs),
            }),
            el("span", { className: "muted", text: " · " }),
            el("span", {
              className: "muted",
              text: formatAbsoluteSnapTime(n.snaptime),
            })
          )
    );

    const descEl =
      !isCurrent && n.description
        ? el("div", { className: "snap-dag-desc", text: String(n.description) })
        : null;

    const actionsEl = el("div", { className: "actions-row snap-dag-actions" });
    if (isCurrent) {
      if (typeof onTakeSnapshot === "function") {
        actionsEl.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "+ Take Snapshot",
            onClick: () => onTakeSnapshot(),
          })
        );
      }
    } else {
      if (typeof onRollback === "function") {
        actionsEl.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Rollback",
            onClick: () => onRollback(n),
          })
        );
      }
      if (typeof onViewConfig === "function") {
        actionsEl.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Config",
            onClick: () => onViewConfig(n),
          })
        );
      }
      if (typeof onEdit === "function") {
        actionsEl.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Edit",
            onClick: () => onEdit(n),
          })
        );
      }
      if (typeof onDelete === "function") {
        actionsEl.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-danger",
            text: "Delete",
            onClick: () => onDelete(n),
          })
        );
      }
    }

    const rowEl = el(
      "div",
      {
        className: `snap-dag-row ${isCurrent ? "is-head" : ""} ${row.onHeadPath ? "on-head-path" : "is-side-branch"}`.trim(),
        dataset: { snapName: n.name, lane: String(row.lane) },
      },
      el("div", { className: "snap-dag-info" }, titleLine, timeLine, descEl),
      actionsEl
    );

    rowEls.push(rowEl);
    rowsWrap.appendChild(rowEl);
  }

  function redrawSvg() {
    clear(svg);
    const totalH = Math.max(
      rowsWrap.offsetHeight || layout.rows.length * 56,
      layout.rows.length * 42,
      60
    );
    svg.setAttribute("width", String(railWidth));
    svg.setAttribute("height", String(totalH));
    svg.setAttribute("viewBox", `0 0 ${railWidth} ${totalH}`);

    const laneX = (lane) => padX + lane * laneSpacing;
    const rowY = (idx) => {
      const rEl = rowEls[idx];
      if (rEl && rEl.offsetHeight > 0) {
        return rEl.offsetTop + rEl.offsetHeight / 2;
      }
      return idx * 56 + 28;
    };

    // 1. Draw parent -> child edges (side branches first, HEAD trunk on top)
    const sortedEdges = [...layout.edges].sort((a, b) => Number(a.isHeadEdge) - Number(b.isHeadEdge));
    for (const edge of sortedEdges) {
      const x1 = laneX(edge.fromLane);
      const y1 = rowY(edge.fromRow);
      const x2 = laneX(edge.toLane);
      const y2 = rowY(edge.toRow);
      const stroke = edge.isHeadEdge
        ? "var(--ok)"
        : laneColors[edge.laneColorIdx % laneColors.length];
      const strokeWidth = edge.isHeadEdge ? "2.5" : "2";

      if (x1 === x2) {
        svg.appendChild(
          svgEl("line", {
            x1,
            y1,
            x2,
            y2,
            stroke,
            "stroke-width": strokeWidth,
            "stroke-linecap": "round",
          })
        );
      } else {
        const midY = y1 + Math.min(28, Math.max(12, (y2 - y1) * 0.45));
        const d = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
        svg.appendChild(
          svgEl("path", {
            d,
            fill: "none",
            stroke,
            "stroke-width": strokeWidth,
            "stroke-linecap": "round",
          })
        );
      }
    }

    // 2. Draw commit nodes on top of edges
    for (const row of layout.rows) {
      const cx = laneX(row.lane);
      const cy = rowY(row.rowIdx);
      const color = row.isCurrent
        ? "var(--ok)"
        : row.onHeadPath
          ? "var(--ok)"
          : laneColors[row.lane % laneColors.length];

      if (row.isCurrent) {
        svg.appendChild(
          svgEl("circle", {
            cx,
            cy,
            r: 8,
            fill: "var(--ok-soft)",
            stroke: "var(--ok)",
            "stroke-width": 2,
          })
        );
        svg.appendChild(
          svgEl("circle", {
            cx,
            cy,
            r: 3.5,
            fill: "var(--ok)",
          })
        );
      } else if (isTruthy(row.node.vmstate)) {
        svg.appendChild(
          svgEl("circle", {
            cx,
            cy,
            r: 6,
            fill: "var(--surface)",
            stroke: color,
            "stroke-width": 2.25,
          })
        );
        svg.appendChild(
          svgEl("circle", {
            cx,
            cy,
            r: 2.5,
            fill: "var(--info)",
          })
        );
      } else {
        svg.appendChild(
          svgEl("circle", {
            cx,
            cy,
            r: 5,
            fill: color,
            stroke: "var(--surface)",
            "stroke-width": 2,
          })
        );
      }
    }
  }

  let rafId = null;
  const scheduleRedraw = () => {
    if (rafId !== null) return;
    rafId = requestAnimationFrame(() => {
      rafId = null;
      if (container.isConnected) {
        redrawSvg();
      }
    });
  };

  let ro = null;
  if (typeof ResizeObserver === "function") {
    ro = new ResizeObserver(scheduleRedraw);
    ro.observe(rowsWrap);
  }
  redrawSvg();
  if (typeof requestAnimationFrame === "function") {
    scheduleRedraw();
  }

  return {
    element: container,
    layout,
    destroy() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      if (ro) {
        ro.disconnect();
        ro = null;
      }
    },
  };
}

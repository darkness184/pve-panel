/**
 * Zone 2: Resizable Left Resource Tree.
 * Wave 2 (U7): Inline tabular-aligned CPU & RAM micro-meters on every running
 * Node, QEMU VM, and LXC row (green <70%, amber 70-89%, red >=90%), updated
 * surgically via data-id without tree rebuild, scroll reset, or focus loss.
 * Preserves Stage 10 WAI-ARIA keyboard navigation & rAF drag-resize.
 */

import { clear, el, statusDot } from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import {
  clearCheckedResources,
  getClusterSummary,
  getGuests,
  getNodes,
  getPools,
  getState,
  getStorages,
  selectResource,
  setMobileSidebarOpen,
  setTreeSearch,
  setTreeView,
  toggleCheckedResource,
} from "../lib/store.js";

const LEFT_WIDTH_KEY = "pve_panel_left_width";
const collapsedGroups = new Set();

export const TREE_METER_RAIL_WIDTH_PX = 58;

/**
 * Pure visibility predicate for bulk-selection checkboxes in the Left Resource Tree.
 * Checkboxes stay hidden by default so resource names get full breathing room,
 * appearing only in Select mode, on hover/focus-within, or when already checked.
 */
export function shouldShowTreeCheckbox({
  checkable = false,
  selectMode = false,
  checked = false,
  hovered = false,
  focusedWithin = false,
} = {}) {
  return Boolean(checkable) && Boolean(selectMode || checked || hovered || focusedWithin);
}

/**
 * Maps a resource utilization ratio (0..1) to color variant per U7 spec:
 * green ("ok") <70%, amber ("warn") 70-89%, red ("err") >=90%.
 */
export function meterColorVariant(ratio) {
  const pct = Math.max(0, Math.min(100, Math.round((Number(ratio) || 0) * 100)));
  if (pct >= 90) return "err";
  if (pct >= 70) return "warn";
  return "ok";
}

function parseTags(tagStr) {
  if (!tagStr || typeof tagStr !== "string") {
    return [];
  }
  return tagStr
    .split(/[;,]/)
    .map((t) => t.trim())
    .filter(Boolean);
}

function resourceIcon(item) {
  if (item.type === "datacenter") return "◈";
  if (item.type === "node") return "▣";
  if (item.type === "qemu") return item.template ? "⬚" : "🖥";
  if (item.type === "lxc") return "📦";
  if (item.type === "storage") return "▤";
  if (item.type === "pool") return "◫";
  if (item.type === "tag") return "#";
  return "•";
}

function resourceStatusVariant(item) {
  if (item.status === "online" || item.status === "running" || item.status === "available") {
    return "ok";
  }
  if (item.status === "paused" || item.status === "degraded") {
    return "warn";
  }
  if (item.status === "offline" || item.status === "error") {
    return "err";
  }
  return "";
}

function matchesSearch(label, meta, search) {
  if (!search) {
    return true;
  }
  const q = search.toLowerCase();
  return (
    String(label || "").toLowerCase().includes(q) || String(meta || "").toLowerCase().includes(q)
  );
}

function guestTreeNode(g, fallbackMeta) {
  const running = g.status === "running" && !g.template;
  const cpuRatio = running ? Number(g.cpu) || 0 : 0;
  const memRatio = running && Number(g.maxmem) > 0 ? (Number(g.mem) || 0) / Number(g.maxmem) : 0;
  return {
    id: g.id,
    type: g.type,
    label: `${g.vmid} (${g.name || g.id})`,
    meta: g.template ? "tmpl" : running ? fallbackMeta : "off",
    status: g.status,
    template: g.template,
    showMeters: running,
    cpuRatio,
    memRatio,
    checkable: true,
    children: [],
  };
}

function buildTreeModel(state) {
  const summary = getClusterSummary();
  const nodes = getNodes();
  const guests = getGuests();
  const storages = getStorages();
  const pools = getPools();
  const search = state.treeSearch.trim();

  const root = {
    id: "datacenter",
    type: "datacenter",
    label: `Datacenter (${summary.name})`,
    meta: `${summary.onlineNodes}/${summary.totalNodes}`,
    status: summary.quorate ? "online" : "offline",
    showMeters: false,
    checkable: false,
    children: [],
  };

  if (state.treeView === "server") {
    for (const node of nodes) {
      const nodeGuests = guests
        .filter((g) => g.node === node.node)
        .map((g) => guestTreeNode(g, ""));
      const nodeStorages = storages
        .filter((s) => s.node === node.node)
        .map((s) => ({
          id: s.id,
          type: "storage",
          label: s.storage,
          meta: s.plugintype || "",
          status: s.status,
          showMeters: false,
          checkable: true,
          children: [],
        }));

      const children = [...nodeGuests, ...nodeStorages].filter((c) =>
        matchesSearch(c.label, `${c.meta} ${node.node}`, search)
      );
      const isOnline = node.status === "online";
      const nodeCpu = isOnline ? Number(node.cpu) || 0 : 0;
      const nodeMem =
        isOnline && Number(node.maxmem) > 0 ? (Number(node.mem) || 0) / Number(node.maxmem) : 0;
      if (!search || matchesSearch(node.node, node.status, search) || children.length > 0) {
        root.children.push({
          id: node.id || `node/${node.node}`,
          type: "node",
          label: node.node,
          meta: isOnline ? "" : "offline",
          status: node.status,
          showMeters: isOnline,
          cpuRatio: nodeCpu,
          memRatio: nodeMem,
          checkable: true,
          children,
        });
      }
    }
    return root;
  }

  if (state.treeView === "tag") {
    const tagGroups = new Map();
    for (const g of guests) {
      const tags = parseTags(g.tags);
      const buckets = tags.length > 0 ? tags : ["untagged"];
      for (const tag of buckets) {
        if (!tagGroups.has(tag)) {
          tagGroups.set(tag, []);
        }
        tagGroups.get(tag).push(guestTreeNode(g, g.node));
      }
    }
    const sortedTags = Array.from(tagGroups.keys()).sort((a, b) => a.localeCompare(b));
    for (const tag of sortedTags) {
      const members = tagGroups
        .get(tag)
        .filter((m) => matchesSearch(m.label, `${tag} ${m.meta}`, search));
      if (!search || matchesSearch(tag, "", search) || members.length > 0) {
        root.children.push({
          id: `tag/${tag}`,
          type: "tag",
          label: tag,
          meta: String(members.length),
          status: "online",
          showMeters: false,
          checkable: false,
          children: members,
        });
      }
    }
    return root;
  }

  // Pool View
  const poolMap = new Map();
  for (const p of pools) {
    poolMap.set(p.pool, []);
  }
  const unassigned = [];
  for (const g of guests) {
    const item = guestTreeNode(g, g.node);
    if (g.pool) {
      if (!poolMap.has(g.pool)) {
        poolMap.set(g.pool, []);
      }
      poolMap.get(g.pool).push(item);
    } else {
      unassigned.push(item);
    }
  }
  for (const [poolName, members] of poolMap.entries()) {
    const filtered = members.filter((m) => matchesSearch(m.label, `${poolName} ${m.meta}`, search));
    if (!search || matchesSearch(poolName, "", search) || filtered.length > 0) {
      root.children.push({
        id: `pool/${poolName}`,
        type: "pool",
        label: poolName,
        meta: String(filtered.length),
        status: "online",
        showMeters: false,
        checkable: false,
        children: filtered,
      });
    }
  }
  if (unassigned.length > 0) {
    const filtered = unassigned.filter((m) => matchesSearch(m.label, m.meta, search));
    if (!search || filtered.length > 0) {
      root.children.push({
        id: "pool/unassigned",
        type: "pool",
        label: "Unassigned",
        meta: String(filtered.length),
        status: "",
        showMeters: false,
        checkable: false,
        children: filtered,
      });
    }
  }
  return root;
}

function flattenVisibleTree(root) {
  const out = [];
  const walk = (node, depth, parentId) => {
    const hasChildren = Array.isArray(node.children) && node.children.length > 0;
    const isCollapsed = collapsedGroups.has(node.id);
    out.push({ node, depth, parentId, hasChildren, isCollapsed });
    if (hasChildren && !isCollapsed) {
      for (const child of node.children) {
        walk(child, depth + 1, node.id);
      }
    }
  };
  walk(root, 0, null);
  return out;
}

export function initResourceTree(container, resizerEl, actions = {}) {
  // Restore persisted left pane width
  try {
    const savedWidth = Number(localStorage.getItem(LEFT_WIDTH_KEY));
    if (savedWidth >= 200 && savedWidth <= 520) {
      container.style.width = `${savedWidth}px`;
    }
  } catch {
    // ignore storage errors
  }

  // Wire rAF-batched horizontal drag-resize handle (zero layout thrash)
  if (resizerEl) {
    resizerEl.addEventListener("pointerdown", (ev) => {
      ev.preventDefault();
      document.body.classList.add("is-resizing");
      const startX = ev.clientX;
      const startWidth = Math.round(container.getBoundingClientRect().width);
      let latestWidth = startWidth;
      let moveRaf = null;

      const onMove = (moveEv) => {
        latestWidth = Math.max(200, Math.min(520, Math.round(startWidth + (moveEv.clientX - startX))));
        if (moveRaf === null) {
          moveRaf = requestAnimationFrame(() => {
            moveRaf = null;
            container.style.width = `${latestWidth}px`;
          });
        }
      };
      const onUp = () => {
        if (moveRaf !== null) {
          cancelAnimationFrame(moveRaf);
          moveRaf = null;
        }
        container.style.width = `${latestWidth}px`;
        document.body.classList.remove("is-resizing");
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
        try {
          localStorage.setItem(LEFT_WIDTH_KEY, String(latestWidth));
        } catch {
          // ignore
        }
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    });
  }

  const headerEl = el("div", { className: "tree-header" });
  const mobileBar = el(
    "div",
    { className: "tree-mobile-bar mobile-only" },
    el("strong", { text: "Resources" }),
    el(
      "div",
      { className: "actions-row" },
      typeof actions.onCreateVm === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "+ VM",
            onClick: () => {
              setMobileSidebarOpen(false);
              actions.onCreateVm();
            },
          })
        : null,
      typeof actions.onCreateCt === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "+ CT",
            onClick: () => {
              setMobileSidebarOpen(false);
              actions.onCreateCt();
            },
          })
        : null,
      typeof actions.onOpenMultiConsole === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "⊞ Grid",
            onClick: () => {
              setMobileSidebarOpen(false);
              actions.onOpenMultiConsole();
            },
          })
        : null,
      el("button", {
        type: "button",
        className: "icon-btn",
        "aria-label": "Close resource tree",
        text: "✕",
        onClick: () => setMobileSidebarOpen(false),
      })
    )
  );
  const tabsRow = el("div", {
    className: "tree-view-tabs",
    role: "tablist",
    "aria-label": "Resource tree views",
  });
  const viewDefs = [
    { id: "server", label: "Server View" },
    { id: "tag", label: "Tag View" },
    { id: "pool", label: "Pool View" },
  ];
  const viewBtns = new Map();
  for (const def of viewDefs) {
    const btn = el("button", {
      type: "button",
      role: "tab",
      className: "tree-view-btn",
      text: def.label,
      onClick: () => setTreeView(def.id),
    });
    viewBtns.set(def.id, btn);
    tabsRow.appendChild(btn);
  }
  tabsRow.addEventListener("keydown", (ev) => {
    const ids = viewDefs.map((d) => d.id);
    const curIdx = ids.indexOf(getState().treeView);
    if (ev.key === "ArrowRight") {
      ev.preventDefault();
      const next = ids[(curIdx + 1) % ids.length];
      setTreeView(next);
      viewBtns.get(next)?.focus();
    } else if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      const next = ids[(curIdx - 1 + ids.length) % ids.length];
      setTreeView(next);
      viewBtns.get(next)?.focus();
    }
  });

  let selectMode = false;
  const selectToggleBtn = el("button", {
    type: "button",
    className: "tree-select-toggle",
    "aria-pressed": "false",
    title: "Toggle multi-select checkboxes",
    text: "Select",
    onClick: () => setSelectMode(!selectMode),
  });

  function setSelectMode(next) {
    const val = Boolean(next);
    selectMode = val;
    container.classList.toggle("tree-select-mode", val);
    selectToggleBtn.classList.toggle("active", val);
    selectToggleBtn.setAttribute("aria-pressed", String(val));
  }

  const topControlsRow = el(
    "div",
    { className: "tree-top-controls" },
    tabsRow,
    selectToggleBtn
  );

  const searchInput = el("input", {
    type: "search",
    placeholder: "Filter resources...",
    "aria-label": "Filter resource tree",
    onInput: (ev) => setTreeSearch(ev.target.value),
  });
  headerEl.append(mobileBar, topControlsRow, searchInput);

  container.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && selectMode) {
      const modalRoot = typeof document !== "undefined" ? document.getElementById("modal-root") : null;
      if (!modalRoot || modalRoot.childElementCount === 0) {
        ev.preventDefault();
        setSelectMode(false);
      }
    }
  });

  // Memoized selection bar (built once, updated in-place)
  const selectionCountEl = el("span", { text: "0 selected" });
  const selectionBar = el(
    "div",
    { className: "tree-selection-bar", hidden: true },
    selectionCountEl,
    el(
      "div",
      { className: "actions-row" },
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Bulk Ops",
        onClick: () => selectResource("datacenter", "bulk"),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Clear",
        onClick: () => clearCheckedResources(),
      })
    )
  );
  let lastSelectedCount = 0;

  const scrollEl = el("div", {
    className: "tree-scroll",
    role: "tree",
    "aria-label": "Cluster resources",
  });

  clear(container);
  container.append(headerEl, selectionBar, scrollEl);

  // Keyed row reconciliation cache (surgical updates by data-id)
  const rowCache = new Map();
  let visibleEntries = [];
  let focusedId = null;
  let lastMobileOpen = null;
  let lastTreeView = null;

  function syncRovingTabIndex(selectedId) {
    if (visibleEntries.length === 0) return;
    const activeId =
      focusedId && rowCache.has(focusedId)
        ? focusedId
        : selectedId && rowCache.has(selectedId)
          ? selectedId
          : visibleEntries[0].node.id;
    for (const entry of visibleEntries) {
      const rec = rowCache.get(entry.node.id);
      if (!rec) continue;
      const desired = entry.node.id === activeId ? 0 : -1;
      if (rec.snap.tabIdx !== desired) {
        rec.rowEl.tabIndex = desired;
        rec.snap.tabIdx = desired;
      }
    }
  }

  function createRowRecord(entry) {
    const rec = {
      currentEntry: entry,
      snap: {
        depth: -1,
        hasChildren: null,
        isCollapsed: null,
        isSelected: null,
        isChecked: null,
        checkable: null,
        dotClass: null,
        icon: null,
        label: null,
        meta: null,
        showMeters: null,
        cpuPct: -1,
        cpuTone: "",
        ramPct: -1,
        ramTone: "",
        tabIdx: null,
      },
      rowEl: null,
      toggleBtn: null,
      checkbox: null,
      dotEl: null,
      iconEl: null,
      labelEl: null,
      metaEl: null,
      metersEl: null,
      cpuFillEl: null,
      cpuValEl: null,
      ramFillEl: null,
      ramValEl: null,
    };

    const toggleBtn = el("button", {
      type: "button",
      className: "tree-toggle",
      tabIndex: -1,
      "aria-label": "Collapse",
      text: "▾",
      onClick: (ev) => {
        ev.stopPropagation();
        const id = rec.currentEntry.node.id;
        if (collapsedGroups.has(id)) {
          collapsedGroups.delete(id);
        } else {
          collapsedGroups.add(id);
        }
        render(getState());
      },
    });

    const checkbox = el("input", {
      type: "checkbox",
      className: "tree-check",
      tabIndex: -1,
      hidden: true,
      onClick: (ev) => ev.stopPropagation(),
      onChange: (ev) => toggleCheckedResource(rec.currentEntry.node.id, ev.target.checked),
    });

    const dotEl = statusDot("");
    const iconEl = el("span", { className: "tree-icon", "aria-hidden": "true" });
    const labelEl = el("span", { className: "tree-label" });
    const metaEl = el("span", { className: "tree-meta", hidden: true });

    const cpuFillEl = el("div", { className: "tree-meter-fill ok", style: { width: "0%" } });
    const cpuValEl = el("span", { className: "tree-meter-val", text: "0%" });
    const ramFillEl = el("div", { className: "tree-meter-fill ok", style: { width: "0%" } });
    const ramValEl = el("span", { className: "tree-meter-val", text: "0%" });

    const metersEl = el(
      "div",
      {
        className: "tree-meters",
        hidden: true,
        dataset: { meterId: entry.node.id },
      },
      el(
        "div",
        { className: "tree-meter-row" },
        el("div", { className: "tree-meter-track" }, cpuFillEl),
        cpuValEl
      ),
      el(
        "div",
        { className: "tree-meter-row" },
        el("div", { className: "tree-meter-track" }, ramFillEl),
        ramValEl
      )
    );

    const rowEl = el(
      "div",
      {
        className: "tree-row",
        role: "treeitem",
        dataset: { id: entry.node.id, resourceId: entry.node.id },
        onClick: () => {
          focusedId = rec.currentEntry.node.id;
          selectResource(rec.currentEntry.node.id);
        },
        onDblclick: () => {
          const n = rec.currentEntry.node;
          const canConsole =
            n.type === "node" || ((n.type === "qemu" || n.type === "lxc") && !n.template);
          if (canConsole) {
            selectResource(n.id, n.type === "node" ? "shell" : "console");
          }
        },
        onFocus: () => {
          const id = rec.currentEntry.node.id;
          if (focusedId !== id) {
            focusedId = id;
            syncRovingTabIndex(getState().selectedId);
          }
        },
      },
      toggleBtn,
      checkbox,
      dotEl,
      iconEl,
      labelEl,
      metaEl,
      metersEl
    );

    rec.rowEl = rowEl;
    rec.toggleBtn = toggleBtn;
    rec.checkbox = checkbox;
    rec.dotEl = dotEl;
    rec.iconEl = iconEl;
    rec.labelEl = labelEl;
    rec.metaEl = metaEl;
    rec.metersEl = metersEl;
    rec.cpuFillEl = cpuFillEl;
    rec.cpuValEl = cpuValEl;
    rec.ramFillEl = ramFillEl;
    rec.ramValEl = ramValEl;
    return rec;
  }

  function patchRowRecord(rec, entry, state) {
    rec.currentEntry = entry;
    const { node, depth, hasChildren, isCollapsed } = entry;
    const s = rec.snap;
    const isSelected = state.selectedId === node.id;
    const isChecked = state.checkedIds.has(node.id);
    const dotVariant = resourceStatusVariant(node);
    const nextDotClass = dotVariant ? `status-dot ${dotVariant}` : "status-dot";
    const nextIcon = resourceIcon(node);
    const nextLabel = String(node.label || "");
    const nextShowMeters = Boolean(node.showMeters);
    const nextMeta = nextShowMeters ? "" : node.meta ? String(node.meta) : "";

    if (s.depth !== depth) {
      rec.rowEl.style.paddingLeft = `${6 + depth * 14}px`;
      rec.rowEl.setAttribute("aria-level", String(depth + 1));
      s.depth = depth;
    }

    if (s.isSelected !== isSelected) {
      rec.rowEl.classList.toggle("selected", isSelected);
      rec.rowEl.setAttribute("aria-selected", String(isSelected));
      s.isSelected = isSelected;
    }

    if (s.hasChildren !== hasChildren || s.isCollapsed !== isCollapsed) {
      rec.toggleBtn.className = hasChildren ? "tree-toggle" : "tree-toggle placeholder";
      rec.toggleBtn.textContent = isCollapsed ? "▸" : "▾";
      rec.toggleBtn.setAttribute("aria-label", isCollapsed ? "Expand" : "Collapse");
      if (hasChildren) {
        rec.rowEl.setAttribute("aria-expanded", String(!isCollapsed));
      } else {
        rec.rowEl.removeAttribute("aria-expanded");
      }
      s.hasChildren = hasChildren;
      s.isCollapsed = isCollapsed;
    }

    if (s.checkable !== Boolean(node.checkable)) {
      rec.checkbox.hidden = !node.checkable;
      if (!node.checkable) {
        rec.rowEl.classList.remove("is-checked");
      }
      s.checkable = Boolean(node.checkable);
    }

    if (node.checkable && s.isChecked !== isChecked) {
      rec.checkbox.checked = isChecked;
      rec.rowEl.classList.toggle("is-checked", isChecked);
      s.isChecked = isChecked;
    }

    if (s.dotClass !== nextDotClass) {
      rec.dotEl.className = nextDotClass;
      s.dotClass = nextDotClass;
    }

    if (s.icon !== nextIcon) {
      rec.iconEl.textContent = nextIcon;
      s.icon = nextIcon;
    }

    if (s.label !== nextLabel) {
      rec.labelEl.textContent = nextLabel;
      rec.labelEl.title = nextLabel;
      if (node.checkable) {
        rec.checkbox.setAttribute("aria-label", `Select ${nextLabel}`);
      }
      s.label = nextLabel;
    }

    if (s.meta !== nextMeta) {
      rec.metaEl.textContent = nextMeta;
      rec.metaEl.hidden = !nextMeta;
      s.meta = nextMeta;
    }

    if (s.showMeters !== nextShowMeters) {
      rec.metersEl.hidden = !nextShowMeters;
      s.showMeters = nextShowMeters;
    }

    if (nextShowMeters) {
      const cpuPct = Math.max(0, Math.min(100, Math.round((Number(node.cpuRatio) || 0) * 100)));
      const ramPct = Math.max(0, Math.min(100, Math.round((Number(node.memRatio) || 0) * 100)));
      const cpuTone = meterColorVariant(cpuPct / 100);
      const ramTone = meterColorVariant(ramPct / 100);

      let meterChanged = false;
      if (s.cpuPct !== cpuPct) {
        rec.cpuFillEl.style.width = `${cpuPct}%`;
        rec.cpuValEl.textContent = `${cpuPct}%`;
        s.cpuPct = cpuPct;
        meterChanged = true;
      }
      if (s.cpuTone !== cpuTone) {
        rec.cpuFillEl.className = `tree-meter-fill ${cpuTone}`;
        s.cpuTone = cpuTone;
        meterChanged = true;
      }
      if (s.ramPct !== ramPct) {
        rec.ramFillEl.style.width = `${ramPct}%`;
        rec.ramValEl.textContent = `${ramPct}%`;
        s.ramPct = ramPct;
        meterChanged = true;
      }
      if (s.ramTone !== ramTone) {
        rec.ramFillEl.className = `tree-meter-fill ${ramTone}`;
        s.ramTone = ramTone;
        meterChanged = true;
      }
      if (meterChanged) {
        rec.metersEl.title = `CPU ${cpuPct}% · RAM ${ramPct}%`;
        rec.metersEl.setAttribute("aria-label", `CPU ${cpuPct} percent, RAM ${ramPct} percent`);
      }
    }
  }

  // Keyboard navigation on the resource tree
  scrollEl.addEventListener("keydown", (ev) => {
    const target = ev.target;
    if (target && target.tagName === "INPUT") return;
    const rowEl = target?.closest ? target.closest(".tree-row[data-resource-id]") : null;
    if (!rowEl || visibleEntries.length === 0) return;
    const id = rowEl.dataset.resourceId;
    const idx = visibleEntries.findIndex((e) => e.node.id === id);
    if (idx < 0) return;
    const entry = visibleEntries[idx];

    const focusIndex = (nextIdx) => {
      const clamped = Math.max(0, Math.min(visibleEntries.length - 1, nextIdx));
      const nextId = visibleEntries[clamped].node.id;
      const rec = rowCache.get(nextId);
      if (!rec) return;
      focusedId = nextId;
      syncRovingTabIndex(getState().selectedId);
      rec.rowEl.focus({ preventScroll: true });
      rec.rowEl.scrollIntoView?.({ block: "nearest" });
    };

    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      focusIndex(idx + 1);
      return;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      focusIndex(idx - 1);
      return;
    }
    if (ev.key === "Home") {
      ev.preventDefault();
      focusIndex(0);
      return;
    }
    if (ev.key === "End") {
      ev.preventDefault();
      focusIndex(visibleEntries.length - 1);
      return;
    }
    if (ev.key === "ArrowRight") {
      ev.preventDefault();
      if (entry.hasChildren && entry.isCollapsed) {
        collapsedGroups.delete(id);
        render(getState());
      } else if (entry.hasChildren && idx + 1 < visibleEntries.length) {
        focusIndex(idx + 1);
      }
      return;
    }
    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      if (entry.hasChildren && !entry.isCollapsed) {
        collapsedGroups.add(id);
        render(getState());
      } else if (entry.parentId) {
        const parentIdx = visibleEntries.findIndex((e) => e.node.id === entry.parentId);
        if (parentIdx >= 0) focusIndex(parentIdx);
      }
      return;
    }
    if (ev.key === "Enter") {
      ev.preventDefault();
      selectResource(entry.node.id);
      return;
    }
    if (ev.key === " ") {
      ev.preventDefault();
      if (entry.node.checkable) {
        toggleCheckedResource(entry.node.id);
      } else {
        selectResource(entry.node.id);
      }
    }
  });

  function render(state) {
    const viewLabelKeys = {
      server: "nav.serverView",
      tag: "nav.tagView",
      pool: "nav.poolView",
    };
    for (const [id, btn] of viewBtns.entries()) {
      const lbl = t(viewLabelKeys[id] || id);
      if (btn.textContent !== lbl) btn.textContent = lbl;
    }
    const ph = t("nav.searchPlaceholder");
    if (searchInput.placeholder !== ph) searchInput.placeholder = ph;
    if (lastMobileOpen !== state.mobileSidebarOpen) {
      container.classList.toggle("mobile-open", state.mobileSidebarOpen);
      lastMobileOpen = state.mobileSidebarOpen;
    }
    if (lastTreeView !== state.treeView) {
      for (const [id, btn] of viewBtns.entries()) {
        const active = state.treeView === id;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", String(active));
      }
      lastTreeView = state.treeView;
    }
    if (searchInput.value !== state.treeSearch) {
      searchInput.value = state.treeSearch;
    }

    const selCount = state.checkedIds.size;
    if (selCount !== lastSelectedCount) {
      lastSelectedCount = selCount;
      selectionBar.hidden = selCount === 0;
      if (selCount > 0) {
        selectionCountEl.textContent = `${selCount} selected`;
      }
    }

    const model = buildTreeModel(state);
    visibleEntries = flattenVisibleTree(model);
    const visibleIds = new Set(visibleEntries.map((e) => e.node.id));

    // Remove disappeared rows
    for (const [id, rec] of rowCache.entries()) {
      if (!visibleIds.has(id)) {
        if (rec.rowEl.parentNode === scrollEl) {
          scrollEl.removeChild(rec.rowEl);
        }
        rowCache.delete(id);
      }
    }

    // Reconcile visible rows surgically in-place by data-id
    for (let i = 0; i < visibleEntries.length; i++) {
      const entry = visibleEntries[i];
      const id = entry.node.id;
      let rec = rowCache.get(id);
      if (!rec) {
        rec = createRowRecord(entry);
        rowCache.set(id, rec);
      }
      patchRowRecord(rec, entry, state);
      if (scrollEl.children[i] !== rec.rowEl) {
        scrollEl.insertBefore(rec.rowEl, scrollEl.children[i] || null);
      }
    }

    syncRovingTabIndex(state.selectedId);
  }

  return {
    render,
    destroy() {
      setSelectMode(false);
      rowCache.clear();
      visibleEntries = [];
      focusedId = null;
      lastSelectedCount = 0;
      clear(scrollEl);
      selectionBar.hidden = true;
      searchInput.value = "";
    },
  };
}

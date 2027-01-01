/**
 * Reusable sortable, filterable, multi-select DataTable primitive with toolbar actions.
 * Stage 10: Keyed row reconciliation (surgical in-place cell/badge updates),
 * persistent sortable header, loading skeletons, structured empty state,
 * and keyboard navigation (ArrowUp/Down, Home/End, Enter, Space).
 * 100% XSS-safe (renders strings via textContent and accepts DOM Nodes from column.render).
 */

import { clear, el, emptyState } from "../lib/dom.js";

function compareValues(a, b) {
  if (a === b) {
    return 0;
  }
  if (a === null || a === undefined) {
    return -1;
  }
  if (b === null || b === undefined) {
    return 1;
  }
  if (typeof a === "number" && typeof b === "number") {
    return a - b;
  }
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

function shallowRowEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i];
    if (a[k] !== b[k]) return false;
  }
  return true;
}

function setsEqual(a, b) {
  if (a.size !== b.size) return false;
  for (const v of a) {
    if (!b.has(v)) return false;
  }
  return true;
}

function isSimpleBadgeNode(node) {
  return (
    node instanceof Element &&
    node.tagName === "SPAN" &&
    node.classList.contains("badge") &&
    node.childElementCount === 0
  );
}

export function createDataTable({
  columns = [],
  rows = [],
  rowKey = (row) => row.id,
  rowDataset = null,
  selectable = false,
  selectedKeys = new Set(),
  onSelectionChange = null,
  onRowClick = null,
  toolbarActions = [],
  filterPills = [],
  searchPlaceholder = "Filter rows...",
  defaultSort = null,
  emptyText = "No items to display.",
  emptyHint = "",
  loading = false,
} = {}) {
  let currentRows = Array.isArray(rows) ? [...rows] : [];
  let selected = new Set(selectedKeys || []);
  let searchText = "";
  let activePillId = filterPills[0]?.id || null;
  let sortKey = defaultSort?.key || null;
  let sortDir = defaultSort?.dir || "asc";
  let isLoading = Boolean(loading);
  let focusedKey = null;
  let highlightedKey = null;
  let visibleKeysOrder = [];

  // Keyed row cache & reconciliation metrics
  const rowCache = new Map(); // key -> { tr, cb, cells: [{ td, text, badgeEl, isNode }], prevRow, currentRow, trClass, isSel, tabIdx }
  const reconcileStats = {
    renders: 0,
    rowsCreated: 0,
    rowsReused: 0,
    rowsSkippedUnchanged: 0,
    cellsUpdated: 0,
  };

  const wrap = el("div", { className: "dt-wrap" });
  const toolbarLeft = el("div", { className: "dt-toolbar-left" });
  const toolbarRight = el("div", { className: "dt-toolbar-right" });
  const toolbar = el("div", { className: "dt-toolbar" }, toolbarLeft, toolbarRight);
  const thead = el("thead");
  const tbody = el("tbody");
  const table = el("table", { className: "dt-table" }, thead, tbody);
  const scroll = el("div", { className: "dt-scroll" }, table);
  wrap.append(toolbar, scroll);

  const searchInput = el("input", {
    type: "search",
    className: "dt-search",
    placeholder: searchPlaceholder,
    "aria-label": searchPlaceholder,
    onInput: (ev) => {
      searchText = ev.target.value.trim().toLowerCase();
      renderBody();
    },
  });

  const actionButtons = [];
  const pillButtons = new Map();

  // Persistent header state (built once, updated in-place)
  let selectAllCb = null;
  let lastVisibleKeysForSelectAll = [];
  const sortHeaderRefs = new Map(); // colKey -> { th, iconSpan }

  // Cached empty & skeleton rows
  const colSpan = Math.max(1, columns.length + (selectable ? 1 : 0));
  const emptyTr = el(
    "tr",
    { className: "dt-empty-row" },
    el("td", { colSpan, className: "dt-empty" }, emptyState({ title: emptyText, hint: emptyHint }))
  );
  const skeletonRows = Array.from({ length: 5 }, (_, rIdx) => {
    const tds = [];
    for (let c = 0; c < colSpan; c++) {
      const pct = 50 + ((rIdx * 17 + c * 29) % 44);
      tds.push(
        el(
          "td",
          {},
          el("div", { className: "skeleton skeleton-line", style: { width: `${pct}%` } })
        )
      );
    }
    return el("tr", { className: "dt-skeleton-row", "aria-hidden": "true" }, tds);
  });

  function buildHeaderOnce() {
    clear(thead);
    const tr = el("tr");

    if (selectable) {
      selectAllCb = el("input", {
        type: "checkbox",
        "aria-label": "Select all visible rows",
        onChange: (ev) => {
          if (ev.target.checked) {
            for (const k of lastVisibleKeysForSelectAll) {
              selected.add(k);
            }
          } else {
            for (const k of lastVisibleKeysForSelectAll) {
              selected.delete(k);
            }
          }
          if (typeof onSelectionChange === "function") {
            onSelectionChange(new Set(selected), getSelectedRows());
          }
          renderBody();
        },
      });
      tr.appendChild(el("th", { className: "dt-check-col", style: { width: "32px" } }, selectAllCb));
    }

    for (const col of columns) {
      const isSortable = col.sortable !== false;
      const labelSpan = el("span", { text: col.label });
      const iconSpan = el("span", { className: "dt-sort-icon", "aria-hidden": "true", text: "" });
      const toggleSort = () => {
        if (sortKey === col.key) {
          sortDir = sortDir === "asc" ? "desc" : "asc";
        } else {
          sortKey = col.key;
          sortDir = "asc";
        }
        renderBody();
      };
      const th = el(
        "th",
        {
          role: "columnheader",
          className: isSortable ? "sortable" : "",
          tabIndex: isSortable ? 0 : undefined,
          "aria-sort": isSortable ? "none" : undefined,
          onClick: isSortable ? toggleSort : null,
          onKeydown: isSortable
            ? (ev) => {
                if (ev.key === "Enter" || ev.key === " ") {
                  ev.preventDefault();
                  toggleSort();
                }
              }
            : null,
        },
        labelSpan,
        iconSpan
      );
      if (isSortable) {
        sortHeaderRefs.set(col.key, { th, iconSpan });
      }
      tr.appendChild(th);
    }

    thead.appendChild(tr);
  }

  function syncHeaderState(visibleRows) {
    if (selectable && selectAllCb) {
      const visibleKeys = visibleRows.map((r) => String(rowKey(r)));
      lastVisibleKeysForSelectAll = visibleKeys;
      let checkedCount = 0;
      for (const k of visibleKeys) {
        if (selected.has(k)) checkedCount += 1;
      }
      const nextChecked = visibleKeys.length > 0 && checkedCount === visibleKeys.length;
      const nextIndet = checkedCount > 0 && checkedCount < visibleKeys.length;
      if (selectAllCb.checked !== nextChecked) {
        selectAllCb.checked = nextChecked;
      }
      if (selectAllCb.indeterminate !== nextIndet) {
        selectAllCb.indeterminate = nextIndet;
      }
    }

    for (const [colKey, ref] of sortHeaderRefs.entries()) {
      const isSorted = sortKey === colKey;
      const nextAria = isSorted ? (sortDir === "asc" ? "ascending" : "descending") : "none";
      const nextIcon = isSorted ? (sortDir === "asc" ? " ▲" : " ▼") : "";
      if (ref.th.getAttribute("aria-sort") !== nextAria) {
        ref.th.setAttribute("aria-sort", nextAria);
      }
      if (ref.iconSpan.textContent !== nextIcon) {
        ref.iconSpan.textContent = nextIcon;
      }
    }
  }

  function getFilteredRows() {
    let list = currentRows;
    if (activePillId) {
      const pill = filterPills.find((p) => p.id === activePillId);
      if (pill && typeof pill.predicate === "function") {
        list = list.filter(pill.predicate);
      }
    }
    if (searchText) {
      list = list.filter((row) =>
        columns.some((col) => {
          const val =
            typeof col.searchValue === "function"
              ? col.searchValue(row)
              : typeof col.sortValue === "function"
                ? col.sortValue(row)
                : row[col.key];
          return val !== null && val !== undefined && String(val).toLowerCase().includes(searchText);
        })
      );
    }
    if (sortKey) {
      const col = columns.find((c) => c.key === sortKey);
      if (col) {
        list = [...list].sort((a, b) => {
          const va = typeof col.sortValue === "function" ? col.sortValue(a) : a[col.key];
          const vb = typeof col.sortValue === "function" ? col.sortValue(b) : b[col.key];
          const cmp = compareValues(va, vb);
          return sortDir === "desc" ? -cmp : cmp;
        });
      }
    }
    return list;
  }

  function getSelectedRows() {
    return currentRows.filter((row) => selected.has(String(rowKey(row))));
  }

  function syncToolbarActions() {
    const selRows = getSelectedRows();
    for (const item of actionButtons) {
      let disabled = false;
      if (item.action.requiresSelection && selRows.length === 0) {
        disabled = true;
      }
      if (typeof item.action.isDisabled === "function" && item.action.isDisabled(selRows)) {
        disabled = true;
      }
      if (item.btn.disabled !== disabled) {
        item.btn.disabled = disabled;
      }
    }
  }

  function buildToolbarOnce() {
    clear(toolbarLeft);
    clear(toolbarRight);
    actionButtons.length = 0;
    pillButtons.clear();

    toolbarLeft.appendChild(searchInput);

    if (filterPills.length > 0) {
      const pillGroup = el("div", { className: "pill-row" });
      for (const pill of filterPills) {
        const btn = el("button", {
          type: "button",
          className: `btn btn-sm ${activePillId === pill.id ? "btn-primary" : "btn-secondary"}`,
          text: pill.label,
          onClick: () => {
            if (activePillId === pill.id) return;
            activePillId = pill.id;
            for (const [id, pBtn] of pillButtons.entries()) {
              pBtn.className = `btn btn-sm ${activePillId === id ? "btn-primary" : "btn-secondary"}`;
            }
            renderBody();
          },
        });
        pillButtons.set(pill.id, btn);
        pillGroup.appendChild(btn);
      }
      toolbarLeft.appendChild(pillGroup);
    }

    for (const act of toolbarActions) {
      const btn = el("button", {
        type: "button",
        className: `btn btn-sm ${act.variant ? `btn-${act.variant}` : "btn-secondary"}`,
        text: act.label,
        onClick: async () => {
          if (typeof act.onClick === "function") {
            await act.onClick(getSelectedRows());
          }
        },
      });
      actionButtons.push({ action: act, btn });
      toolbarRight.appendChild(btn);
    }
    syncToolbarActions();
  }

  function toggleRowSelection(key, explicitChecked = undefined) {
    const next = explicitChecked !== undefined ? Boolean(explicitChecked) : !selected.has(key);
    if (next) {
      selected.add(key);
    } else {
      selected.delete(key);
    }
    if (typeof onSelectionChange === "function") {
      onSelectionChange(new Set(selected), getSelectedRows());
    }
    renderBody();
  }

  function createRowRecord(key, row) {
    const rec = {
      key,
      currentRow: row,
      prevRow: null,
      tr: null,
      cb: null,
      cells: [],
      trClass: "",
      isSel: null,
      tabIdx: null,
    };

    const extraDataset =
      typeof rowDataset === "function"
        ? rowDataset(row) || {}
        : rowDataset && typeof rowDataset === "object"
          ? rowDataset
          : {};
    const tr = el("tr", {
      dataset: { rowKey: key, ...extraDataset },
      onClick: (ev) => {
        focusedKey = key;
        syncRovingTabIndex();
        if (ev.target && typeof ev.target.closest === "function" && ev.target.closest("input, button, a, select")) {
          return;
        }
        if (typeof onRowClick === "function") {
          onRowClick(rec.currentRow);
        }
      },
      onFocus: () => {
        if (focusedKey !== key) {
          focusedKey = key;
          syncRovingTabIndex();
        }
      },
    });
    rec.tr = tr;

    if (selectable) {
      const cb = el("input", {
        type: "checkbox",
        "aria-label": `Select ${key}`,
        onChange: (ev) => {
          toggleRowSelection(key, ev.target.checked);
        },
      });
      rec.cb = cb;
      tr.appendChild(el("td", { className: "dt-check-col" }, cb));
    }

    for (const col of columns) {
      const isActionCol =
        col.sortable === false || col.key === "actions" || col.key === "row_actions";
      const cls = [col.mono ? "mono" : "", isActionCol ? "dt-actions-cell" : ""]
        .filter(Boolean)
        .join(" ");
      const td = el("td", { className: cls });
      tr.appendChild(td);
      rec.cells.push({
        td,
        text: undefined,
        badgeEl: null,
        hasNode: false,
      });
    }

    reconcileStats.rowsCreated += 1;
    return rec;
  }

  function updateCell(cell, col, row) {
    if (typeof col.render === "function") {
      const rendered = col.render(row);
      if (rendered instanceof Node) {
        if (isSimpleBadgeNode(rendered)) {
          if (cell.badgeEl && cell.td.firstChild === cell.badgeEl && cell.td.childNodes.length === 1) {
            if (cell.badgeEl.className !== rendered.className) {
              cell.badgeEl.className = rendered.className;
              reconcileStats.cellsUpdated += 1;
            }
            if (cell.badgeEl.textContent !== rendered.textContent) {
              cell.badgeEl.textContent = rendered.textContent;
              reconcileStats.cellsUpdated += 1;
            }
            return;
          }
          clear(cell.td);
          cell.td.appendChild(rendered);
          cell.badgeEl = rendered;
          cell.hasNode = true;
          cell.text = undefined;
          reconcileStats.cellsUpdated += 1;
          return;
        }
        clear(cell.td);
        cell.td.appendChild(rendered);
        cell.badgeEl = null;
        cell.hasNode = true;
        cell.text = undefined;
        reconcileStats.cellsUpdated += 1;
        return;
      }

      const nextText = rendered === null || rendered === undefined ? "" : String(rendered);
      if (cell.hasNode || cell.text !== nextText) {
        if (cell.hasNode) {
          clear(cell.td);
          cell.hasNode = false;
          cell.badgeEl = null;
        }
        cell.td.textContent = nextText;
        cell.text = nextText;
        reconcileStats.cellsUpdated += 1;
      }
      return;
    }

    const raw = row[col.key];
    const nextText = raw === null || raw === undefined ? "—" : String(raw);
    if (cell.hasNode || cell.text !== nextText) {
      if (cell.hasNode) {
        clear(cell.td);
        cell.hasNode = false;
        cell.badgeEl = null;
      }
      cell.td.textContent = nextText;
      cell.text = nextText;
      reconcileStats.cellsUpdated += 1;
    }
  }

  function syncRovingTabIndex() {
    if (visibleKeysOrder.length === 0) return;
    const activeFocusKey =
      focusedKey && rowCache.has(focusedKey) && visibleKeysOrder.includes(focusedKey)
        ? focusedKey
        : visibleKeysOrder[0];
    for (const k of visibleKeysOrder) {
      const rec = rowCache.get(k);
      if (!rec) continue;
      const desired = k === activeFocusKey ? 0 : -1;
      if (rec.tabIdx !== desired) {
        rec.tr.tabIndex = desired;
        rec.tabIdx = desired;
      }
    }
  }

  // Keyboard navigation on tbody (ArrowDown/Up, Home/End, Enter, Space)
  tbody.addEventListener("keydown", (ev) => {
    const target = ev.target;
    if (
      target &&
      typeof target.closest === "function" &&
      target.closest("input, button, select, textarea, a")
    ) {
      return;
    }
    const tr = target?.closest ? target.closest("tr[data-row-key]") : null;
    if (!tr || visibleKeysOrder.length === 0) return;
    const key = tr.dataset.rowKey;
    const idx = visibleKeysOrder.indexOf(key);
    if (idx < 0) return;

    const focusAt = (nextIdx) => {
      const clamped = Math.max(0, Math.min(visibleKeysOrder.length - 1, nextIdx));
      const nextKey = visibleKeysOrder[clamped];
      const rec = rowCache.get(nextKey);
      if (!rec) return;
      focusedKey = nextKey;
      syncRovingTabIndex();
      rec.tr.focus({ preventScroll: true });
      rec.tr.scrollIntoView?.({ block: "nearest" });
    };

    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      focusAt(idx + 1);
      return;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      focusAt(idx - 1);
      return;
    }
    if (ev.key === "Home") {
      ev.preventDefault();
      focusAt(0);
      return;
    }
    if (ev.key === "End") {
      ev.preventDefault();
      focusAt(visibleKeysOrder.length - 1);
      return;
    }
    if (ev.key === "Enter") {
      ev.preventDefault();
      const rec = rowCache.get(key);
      if (!rec) return;
      if (typeof onRowClick === "function") {
        onRowClick(rec.currentRow);
      } else if (selectable) {
        toggleRowSelection(key);
      }
      return;
    }
    if (ev.key === " " && selectable) {
      ev.preventDefault();
      toggleRowSelection(key);
    }
  });

  function clearSpecialRows() {
    if (emptyTr.parentNode === tbody) {
      tbody.removeChild(emptyTr);
    }
    for (const sk of skeletonRows) {
      if (sk.parentNode === tbody) {
        tbody.removeChild(sk);
      }
    }
  }

  function renderBody() {
    reconcileStats.renders += 1;
    const visible = getFilteredRows();
    syncHeaderState(visible);

    if (isLoading && currentRows.length === 0) {
      for (const rec of rowCache.values()) {
        if (rec.tr.parentNode === tbody) tbody.removeChild(rec.tr);
      }
      rowCache.clear();
      visibleKeysOrder = [];
      if (emptyTr.parentNode === tbody) tbody.removeChild(emptyTr);
      for (const sk of skeletonRows) {
        if (sk.parentNode !== tbody) tbody.appendChild(sk);
      }
      syncToolbarActions();
      return;
    }

    if (visible.length === 0) {
      for (const rec of rowCache.values()) {
        if (rec.tr.parentNode === tbody) tbody.removeChild(rec.tr);
      }
      rowCache.clear();
      visibleKeysOrder = [];
      for (const sk of skeletonRows) {
        if (sk.parentNode === tbody) tbody.removeChild(sk);
      }
      if (emptyTr.parentNode !== tbody) {
        tbody.appendChild(emptyTr);
      }
      syncToolbarActions();
      return;
    }

    clearSpecialRows();

    const nextKeys = new Set();
    const nextOrder = [];
    for (const row of visible) {
      const k = String(rowKey(row));
      nextKeys.add(k);
      nextOrder.push(k);
    }

    // Remove disappeared rows
    for (const [k, rec] of rowCache.entries()) {
      if (!nextKeys.has(k)) {
        if (rec.tr.parentNode === tbody) {
          tbody.removeChild(rec.tr);
        }
        rowCache.delete(k);
      }
    }

    // Reconcile visible rows in-place
    for (let i = 0; i < visible.length; i++) {
      const row = visible[i];
      const key = nextOrder[i];
      const isSel = selected.has(key);

      let rec = rowCache.get(key);
      if (!rec) {
        rec = createRowRecord(key, row);
        rowCache.set(key, rec);
      } else {
        reconcileStats.rowsReused += 1;
        rec.currentRow = row;
      }

      const isHighlighted = highlightedKey !== null && key === highlightedKey;
      const nextTrClass = [
        onRowClick ? "clickable" : "",
        isSel ? "selected" : "",
        isHighlighted ? "is-fw-winning-rule" : "",
      ]
        .filter(Boolean)
        .join(" ");
      if (rec.trClass !== nextTrClass) {
        rec.tr.className = nextTrClass;
        rec.trClass = nextTrClass;
      }
      if (typeof rowDataset === "function") {
        const ds = rowDataset(row) || {};
        for (const [dk, dv] of Object.entries(ds)) {
          const val = dv === null || dv === undefined ? "" : String(dv);
          if (rec.tr.dataset[dk] !== val) {
            rec.tr.dataset[dk] = val;
          }
        }
      }
      if (selectable && rec.isSel !== isSel) {
        rec.tr.setAttribute("aria-selected", String(isSel));
        if (rec.cb && rec.cb.checked !== isSel) {
          rec.cb.checked = isSel;
        }
        rec.isSel = isSel;
      }

      if (rec.prevRow !== null && shallowRowEqual(rec.prevRow, row)) {
        reconcileStats.rowsSkippedUnchanged += 1;
      } else {
        for (let c = 0; c < columns.length; c++) {
          updateCell(rec.cells[c], columns[c], row);
        }
        rec.prevRow = row;
      }

      if (tbody.children[i] !== rec.tr) {
        tbody.insertBefore(rec.tr, tbody.children[i] || null);
      }
    }

    visibleKeysOrder = nextOrder;
    syncRovingTabIndex();
    syncToolbarActions();
  }

  buildToolbarOnce();
  buildHeaderOnce();
  renderBody();

  return {
    element: wrap,
    setRows(nextRows) {
      currentRows = Array.isArray(nextRows) ? [...nextRows] : [];
      isLoading = false;
      renderBody();
    },
    setSelectedKeys(nextKeys) {
      const nextSet = new Set(nextKeys || []);
      if (setsEqual(selected, nextSet)) {
        return;
      }
      selected = nextSet;
      renderBody();
    },
    setLoading(nextLoading) {
      const flag = Boolean(nextLoading);
      if (isLoading === flag) return;
      isLoading = flag;
      renderBody();
    },
    highlightRow(key, { scroll = true } = {}) {
      const next = key === null || key === undefined ? null : String(key);
      highlightedKey = next;
      renderBody();
      if (next === null) return false;
      const rec = rowCache.get(next);
      if (!rec) return false;
      if (scroll && typeof rec.tr.scrollIntoView === "function") {
        rec.tr.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      return true;
    },
    clearHighlight() {
      highlightedKey = null;
      renderBody();
    },
    getSelectedRows,
    getReconcileStats() {
      return { ...reconcileStats, cachedRows: rowCache.size };
    },
  };
}

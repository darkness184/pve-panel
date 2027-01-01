/**
 * Wave 2 (U2): Zero-dependency Storage Capacity Squarified Treemap.
 * - Proportional to byte size using Bruls-Huizing-van Wijk squarified layout
 * - Grouped/colored by category: VM Disks, CT Volumes, Backups, ISOs/Templates, Free Space
 * - Detects Orphan / Unreferenced volumes (VMID missing from /cluster/resources
 *   or detached unused* disks) and highlights with amber/red diagonal hatch + badge
 * - XSS-safe pure DOM builders (ZERO innerHTML).
 */

import { badge, clear, el, formatBytes, formatPct } from "../lib/dom.js";

export const TREEMAP_CATEGORIES = [
  "VM Disks",
  "CT Volumes",
  "Backups",
  "ISOs/Templates",
  "Free Space",
];

const CATEGORY_CLASS = {
  "VM Disks": "cat-vm-disks",
  "CT Volumes": "cat-ct-volumes",
  Backups: "cat-backups",
  "ISOs/Templates": "cat-isos",
  "Free Space": "cat-free",
};

export function classifyStorageVolume(vol) {
  if (!vol || vol.isFreeSpace) {
    return "Free Space";
  }
  const content = String(vol.content || "").toLowerCase();
  const volid = String(vol.volid || "").toLowerCase();
  if (content === "rootdir" || volid.includes("subvol-")) {
    return "CT Volumes";
  }
  if (content === "images" || content === "import") {
    return "VM Disks";
  }
  if (content === "backup" || volid.includes("vzdump-") || volid.includes(":backup/")) {
    return "Backups";
  }
  if (content === "iso" || content === "vztmpl" || content === "snippets") {
    return "ISOs/Templates";
  }
  if (volid.includes("vm-") || volid.includes("base-")) {
    return "VM Disks";
  }
  return "ISOs/Templates";
}

export function extractVolidVmid(vol) {
  if (!vol) return null;
  const direct = Number(vol.vmid);
  if (Number.isInteger(direct) && direct >= 100) {
    return direct;
  }
  const volid = String(vol.volid || "");
  const m =
    volid.match(/(?:vm|base|subvol)-(\d+)-/i) ||
    volid.match(/\/(?:vm|ct)\/(\d+)\//i) ||
    volid.match(/vzdump-(?:qemu|lxc)-(\d+)-/i);
  if (m) {
    const parsed = Number(m[1]);
    if (Number.isInteger(parsed) && parsed >= 100) {
      return parsed;
    }
  }
  return null;
}

/**
 * Detects whether a storage volume is an Orphan / Unreferenced volume:
 * - detached `unused*` disk (amber warning hatch), OR
 * - disk/volume whose VMID no longer exists in `/cluster/resources` (red orphan hatch).
 */
export function detectVolumeOrphanStatus(
  vol,
  { knownVmids = new Set(), unusedVolidsByVmid = new Map() } = {}
) {
  if (!vol || vol.isFreeSpace) {
    return { isOrphan: false, kind: null, label: "", severity: "" };
  }
  const volid = String(vol.volid || "");
  const unusedHit = unusedVolidsByVmid?.get?.(volid);
  if (unusedHit) {
    return {
      isOrphan: true,
      kind: "unused",
      severity: "warn",
      badgeText: "UNUSED",
      label: `Detached ${unusedHit.key || "unused*"} disk on VM ${unusedHit.vmid}${unusedHit.guestName ? ` (${unusedHit.guestName})` : ""}`,
    };
  }

  const vmid = extractVolidVmid(vol);
  const content = String(vol.content || "").toLowerCase();
  const isDiskVolume = content === "images" || content === "rootdir";
  if (vmid !== null && !knownVmids.has(vmid)) {
    return {
      isOrphan: true,
      kind: "missing-vmid",
      severity: isDiskVolume ? "err" : "warn",
      badgeText: "ORPHAN",
      label: `Unreferenced volume — VMID ${vmid} no longer exists in cluster`,
    };
  }
  if (isDiskVolume && vmid === null) {
    return {
      isOrphan: true,
      kind: "unowned-disk",
      severity: "err",
      badgeText: "ORPHAN",
      label: "Unreferenced disk volume with no owner VMID",
    };
  }
  return { isOrphan: false, kind: null, label: "", severity: "", badgeText: "" };
}

function worstAspectRatio(rowAreas, shortSide) {
  if (!rowAreas.length || shortSide <= 0) return Infinity;
  let sum = 0;
  let minA = Infinity;
  let maxA = 0;
  for (const a of rowAreas) {
    sum += a;
    if (a < minA) minA = a;
    if (a > maxA) maxA = a;
  }
  if (sum <= 0 || minA <= 0) return Infinity;
  const s2 = shortSide * shortSide;
  const sum2 = sum * sum;
  return Math.max((s2 * maxA) / sum2, sum2 / (s2 * minA));
}

/**
 * Bruls-Huizing-van Wijk Squarified Treemap layout.
 * Input: items with positive numeric `value` (bytes) and `{ x, y, width, height }`.
 * Output: array of positioned rectangles `{ ...item, x, y, w, h, areaRatio }`
 * whose areas are strictly proportional to `item.value`.
 */
export function computeSquarifiedLayout(items, rect = {}) {
  const width = Math.max(0, Number(rect.width) || 0);
  const height = Math.max(0, Number(rect.height) || 0);
  const startX = Number(rect.x) || 0;
  const startY = Number(rect.y) || 0;
  if (!Array.isArray(items) || items.length === 0 || width <= 0 || height <= 0) {
    return [];
  }

  const positive = items
    .map((it) => ({ ...it, value: Number(it?.value) || 0 }))
    .filter((it) => Number.isFinite(it.value) && it.value > 0)
    .sort((a, b) => b.value - a.value);

  if (positive.length === 0) {
    return [];
  }

  const totalValue = positive.reduce((acc, it) => acc + it.value, 0);
  const totalArea = width * height;
  const scaled = positive.map((it) => ({
    item: it,
    area: (it.value / totalValue) * totalArea,
    areaRatio: it.value / totalValue,
  }));

  const out = [];
  let rx = startX;
  let ry = startY;
  let rw = width;
  let rh = height;

  const commitRow = (row) => {
    if (row.length === 0) return;
    const rowArea = row.reduce((acc, entry) => acc + entry.area, 0);
    if (rw >= rh) {
      // Lay out a vertical strip along the left edge of the remaining rect
      const stripW = rh > 0 ? Math.min(rw, rowArea / rh) : 0;
      let cy = ry;
      for (let i = 0; i < row.length; i++) {
        const entry = row[i];
        const tileH =
          i === row.length - 1
            ? Math.max(0, ry + rh - cy)
            : stripW > 0
              ? entry.area / stripW
              : 0;
        out.push({
          ...entry.item,
          x: rx,
          y: cy,
          w: stripW,
          h: tileH,
          areaRatio: entry.areaRatio,
        });
        cy += tileH;
      }
      rx += stripW;
      rw = Math.max(0, rw - stripW);
    } else {
      // Lay out a horizontal strip along the top edge of the remaining rect
      const stripH = rw > 0 ? Math.min(rh, rowArea / rw) : 0;
      let cx = rx;
      for (let i = 0; i < row.length; i++) {
        const entry = row[i];
        const tileW =
          i === row.length - 1
            ? Math.max(0, rx + rw - cx)
            : stripH > 0
              ? entry.area / stripH
              : 0;
        out.push({
          ...entry.item,
          x: cx,
          y: ry,
          w: tileW,
          h: stripH,
          areaRatio: entry.areaRatio,
        });
        cx += tileW;
      }
      ry += stripH;
      rh = Math.max(0, rh - stripH);
    }
  };

  let row = [];
  let rowAreas = [];
  for (const entry of scaled) {
    const shortSide = Math.min(rw, rh);
    if (row.length === 0) {
      row.push(entry);
      rowAreas.push(entry.area);
      continue;
    }
    const curWorst = worstAspectRatio(rowAreas, shortSide);
    const nextAreas = [...rowAreas, entry.area];
    const nextWorst = worstAspectRatio(nextAreas, shortSide);
    if (nextWorst <= curWorst) {
      row.push(entry);
      rowAreas = nextAreas;
    } else {
      commitRow(row);
      row = [entry];
      rowAreas = [entry.area];
    }
  }
  commitRow(row);

  return out;
}

function shortVolumeLabel(vol) {
  if (vol.isFreeSpace) return "Free Space";
  const raw = String(vol.volid || "");
  const afterColon = raw.includes(":") ? raw.slice(raw.indexOf(":") + 1) : raw;
  const parts = afterColon.split("/").filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : raw;
}

/**
 * Mounts an interactive Storage Capacity Squarified Treemap card.
 * Returns `{ element, update(nextProps), destroy() }`.
 */
export function createStorageTreemap({
  storageItem,
  volumes = [],
  guests = [],
  unusedVolidsByVmid = new Map(),
  onSelectVolume = null,
  onSelectFreeSpace = null,
  title = "Storage Capacity Treemap",
  compact = false,
} = {}) {
  let state = {
    storageItem: storageItem || {},
    volumes: Array.isArray(volumes) ? volumes : [],
    guests: Array.isArray(guests) ? guests : [],
    unusedVolidsByVmid: unusedVolidsByVmid || new Map(),
  };
  let includeFreeSpace = true;
  let activeFilter = "all"; // "all" | "orphans" | category name
  let resizeRaf = null;
  let ro = null;

  const card = el("div", { className: `card treemap-card ${compact ? "treemap-compact" : ""}` });
  const headerLeft = el("div", { className: "actions-row" });
  const headerRight = el("div", { className: "actions-row" });
  const header = el("div", { className: "card-header" }, headerLeft, headerRight);
  const legendBar = el("div", { className: "treemap-legend" });
  const viewport = el("div", {
    className: "treemap-viewport",
    role: "region",
    "aria-label": "Storage capacity treemap",
  });
  const tooltip = el("div", {
    className: "treemap-tooltip",
    role: "status",
    "aria-live": "off",
    hidden: true,
  });
  const stage = el("div", { className: "treemap-stage" }, viewport, tooltip);
  card.append(header, legendBar, stage);

  const hideTooltip = () => {
    tooltip.hidden = true;
  };

  const showTooltip = (ev, tile) => {
    clear(tooltip);
    const v = tile.volume;
    const orphan = tile.orphan;
    tooltip.appendChild(
      el("div", {
        className: "treemap-tip-title mono",
        text: v.isFreeSpace ? `Free Space (${state.storageItem.storage || ""})` : v.volid,
      })
    );
    const rows = [
      ["Category", tile.category],
      ["Guest", tile.guestLabel],
      ["Format", v.isFreeSpace ? "unallocated" : v.format || "—"],
      ["Size", `${formatBytes(tile.value)} (${formatPct(tile.areaRatio)})`],
    ];
    for (const [k, val] of rows) {
      tooltip.appendChild(
        el(
          "div",
          { className: "treemap-tip-row" },
          el("span", { className: "muted", text: k }),
          el("span", { className: "mono", text: val })
        )
      );
    }
    if (orphan?.isOrphan) {
      tooltip.appendChild(
        el("div", {
          className: `treemap-tip-orphan ${orphan.severity === "err" ? "err" : "warn"}`,
          text: `⚠ ${orphan.label}`,
        })
      );
    }
    tooltip.hidden = false;

    const stageRect = stage.getBoundingClientRect();
    const tipW = tooltip.offsetWidth || 240;
    const tipH = tooltip.offsetHeight || 110;
    let left = (ev?.clientX ?? stageRect.left + tile.x + tile.w / 2) - stageRect.left + 12;
    let top = (ev?.clientY ?? stageRect.top + tile.y + 12) - stageRect.top + 12;
    if (left + tipW > stageRect.width - 6) {
      left = Math.max(6, left - tipW - 24);
    }
    if (top + tipH > stageRect.height - 6) {
      top = Math.max(6, stageRect.height - tipH - 6);
    }
    tooltip.style.left = `${Math.round(left)}px`;
    tooltip.style.top = `${Math.round(top)}px`;
  };

  function buildEnrichedItems() {
    const guestByVmid = new Map();
    const knownVmids = new Set();
    for (const g of state.guests) {
      const id = Number(g?.vmid);
      if (Number.isInteger(id)) {
        knownVmids.add(id);
        guestByVmid.set(id, g);
      }
    }

    const categoryTotals = new Map(TREEMAP_CATEGORIES.map((c) => [c, 0]));
    let orphanCount = 0;
    let orphanBytes = 0;
    let listedVolBytes = 0;

    const items = [];
    for (const vol of state.volumes) {
      const size = Math.max(0, Number(vol.size) || 0);
      if (size <= 0) continue;
      listedVolBytes += size;
      const category = classifyStorageVolume(vol);
      const orphan = detectVolumeOrphanStatus(vol, {
        knownVmids,
        unusedVolidsByVmid: state.unusedVolidsByVmid,
      });
      if (orphan.isOrphan) {
        orphanCount += 1;
        orphanBytes += size;
      }
      categoryTotals.set(category, (categoryTotals.get(category) || 0) + size);

      const vmid = extractVolidVmid(vol);
      const guestObj = vmid !== null ? guestByVmid.get(vmid) : null;
      const guestLabel = guestObj
        ? `${guestObj.type.toUpperCase()} ${guestObj.vmid} (${guestObj.name || guestObj.id})`
        : vmid !== null
          ? `VMID ${vmid} (not in cluster)`
          : "—";

      items.push({
        id: vol.volid,
        value: size,
        category,
        orphan,
        guestLabel,
        volume: vol,
      });
    }

    const maxDisk = Math.max(0, Number(state.storageItem?.maxdisk) || 0);
    const reportedUsed = Math.max(0, Number(state.storageItem?.disk) || 0);
    const freeBytes = Math.max(0, maxDisk - Math.max(reportedUsed, listedVolBytes));
    categoryTotals.set("Free Space", freeBytes);

    if (includeFreeSpace && freeBytes > 0 && activeFilter !== "orphans") {
      items.push({
        id: "__free_space__",
        value: freeBytes,
        category: "Free Space",
        orphan: { isOrphan: false, kind: null, label: "", severity: "", badgeText: "" },
        guestLabel: "Unallocated pool capacity",
        volume: {
          volid: "Free Space",
          content: "free",
          format: "unallocated",
          size: freeBytes,
          isFreeSpace: true,
        },
      });
    }

    let filtered = items;
    if (activeFilter === "orphans") {
      filtered = items.filter((it) => it.orphan.isOrphan);
    } else if (activeFilter !== "all") {
      filtered = items.filter((it) => it.category === activeFilter);
    }

    return { items: filtered, allCount: state.volumes.length, categoryTotals, orphanCount, orphanBytes, freeBytes };
  }

  function render() {
    hideTooltip();
    const { items, allCount, categoryTotals, orphanCount, orphanBytes, freeBytes } = buildEnrichedItems();

    clear(headerLeft);
    headerLeft.append(
      el("h3", { className: "card-title", text: title }),
      badge(`${allCount} volume(s)`)
    );
    if (orphanCount > 0) {
      headerLeft.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${activeFilter === "orphans" ? "btn-danger" : "treemap-orphan-pill"}`,
          text: `⚠ ${orphanCount} Orphan / Unused (${formatBytes(orphanBytes)})`,
          title: "Filter treemap to highlight orphan & detached unused* volumes",
          onClick: () => {
            activeFilter = activeFilter === "orphans" ? "all" : "orphans";
            render();
          },
        })
      );
    }

    clear(headerRight);
    if (activeFilter !== "all") {
      headerRight.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Show All",
          onClick: () => {
            activeFilter = "all";
            render();
          },
        })
      );
    }
    if (freeBytes > 0) {
      headerRight.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${includeFreeSpace ? "btn-primary" : "btn-secondary"}`,
          "aria-pressed": String(includeFreeSpace),
          text: includeFreeSpace ? "Free Space: Shown" : "Free Space: Hidden",
          title: "Toggle Free Space tile to zoom into allocated volumes",
          onClick: () => {
            includeFreeSpace = !includeFreeSpace;
            if (!includeFreeSpace && activeFilter === "Free Space") {
              activeFilter = "all";
            }
            render();
          },
        })
      );
    }

    // Legend chips
    clear(legendBar);
    for (const cat of TREEMAP_CATEGORIES) {
      const bytes = categoryTotals.get(cat) || 0;
      if (bytes <= 0 && cat !== "Free Space") continue;
      if (cat === "Free Space" && (!includeFreeSpace || bytes <= 0)) continue;
      const isActive = activeFilter === cat;
      legendBar.appendChild(
        el(
          "button",
          {
            type: "button",
            className: `treemap-legend-chip ${isActive ? "active" : ""}`,
            onClick: () => {
              activeFilter = activeFilter === cat ? "all" : cat;
              render();
            },
          },
          el("span", {
            className: `treemap-swatch ${CATEGORY_CLASS[cat] || ""}`,
            "aria-hidden": "true",
          }),
          el("span", { text: cat }),
          el("span", { className: "muted mono", text: formatBytes(bytes) })
        )
      );
    }

    clear(viewport);
    const rect = viewport.getBoundingClientRect();
    const width = Math.max(220, Math.floor(rect.width || viewport.clientWidth || 640));
    const height = Math.max(150, Math.floor(rect.height || viewport.clientHeight || (compact ? 184 : 236)));

    if (items.length === 0) {
      viewport.appendChild(
        el("div", {
          className: "treemap-empty muted",
          text:
            activeFilter === "orphans"
              ? "No orphan or detached unused* volumes detected on this storage."
              : "No allocated volumes to display in treemap.",
        })
      );
      return;
    }

    const layout = computeSquarifiedLayout(items, { x: 0, y: 0, width, height });
    for (const tile of layout) {
      const catCls = CATEGORY_CLASS[tile.category] || "cat-isos";
      const orphanCls = tile.orphan.isOrphan
        ? `is-orphan orphan-${tile.orphan.severity || "warn"}`
        : "";
      const leftPct = (tile.x / width) * 100;
      const topPct = (tile.y / height) * 100;
      const widthPct = (tile.w / width) * 100;
      const heightPct = (tile.h / height) * 100;

      const tileBtn = el("button", {
        type: "button",
        className: `treemap-tile ${catCls} ${orphanCls}`.trim(),
        dataset: {
          volid: tile.volume.volid,
          category: tile.category,
          orphan: tile.orphan.isOrphan ? "1" : "0",
        },
        "aria-label": `${tile.volume.volid} — ${tile.category} — ${formatBytes(tile.value)}${tile.orphan.isOrphan ? ` (${tile.orphan.label})` : ""}`,
        style: {
          left: `${leftPct}%`,
          top: `${topPct}%`,
          width: `${widthPct}%`,
          height: `${heightPct}%`,
        },
        onMousemove: (ev) => showTooltip(ev, tile),
        onMouseenter: (ev) => showTooltip(ev, tile),
        onMouseleave: hideTooltip,
        onFocus: () => showTooltip(null, tile),
        onBlur: hideTooltip,
        onClick: () => {
          hideTooltip();
          if (tile.volume.isFreeSpace) {
            if (typeof onSelectFreeSpace === "function") {
              onSelectFreeSpace(tile.volume);
            }
            return;
          }
          if (typeof onSelectVolume === "function") {
            onSelectVolume(tile.volume, tile.orphan);
          }
        },
      });

      const showName = tile.w >= 64 && tile.h >= 28;
      const showSize = tile.w >= 54 && tile.h >= 44;
      const showOrphanBadge = tile.orphan.isOrphan && tile.w >= 46 && tile.h >= 22;

      if (showOrphanBadge) {
        tileBtn.appendChild(
          el("span", {
            className: `treemap-orphan-tag ${tile.orphan.severity === "err" ? "err" : "warn"}`,
            text: tile.orphan.badgeText || "ORPHAN",
          })
        );
      }
      if (showName) {
        tileBtn.appendChild(
          el("span", {
            className: "treemap-tile-name mono",
            text: shortVolumeLabel(tile.volume),
          })
        );
      }
      if (showSize) {
        tileBtn.appendChild(
          el("span", {
            className: "treemap-tile-size mono",
            text: formatBytes(tile.value),
          })
        );
      }

      viewport.appendChild(tileBtn);
    }
  }

  const scheduleRender = () => {
    if (resizeRaf !== null) return;
    resizeRaf = requestAnimationFrame(() => {
      resizeRaf = null;
      if (card.isConnected) {
        render();
      }
    });
  };

  if (typeof ResizeObserver === "function") {
    ro = new ResizeObserver(scheduleRender);
    ro.observe(viewport);
  }
  stage.addEventListener("mouseleave", hideTooltip);

  render();

  return {
    element: card,
    update(next = {}) {
      if (next.storageItem) state.storageItem = next.storageItem;
      if (Array.isArray(next.volumes)) state.volumes = next.volumes;
      if (Array.isArray(next.guests)) state.guests = next.guests;
      if (next.unusedVolidsByVmid) state.unusedVolidsByVmid = next.unusedVolidsByVmid;
      render();
    },
    destroy() {
      if (resizeRaf !== null) {
        cancelAnimationFrame(resizeRaf);
        resizeRaf = null;
      }
      if (ro) {
        ro.disconnect();
        ro = null;
      }
      stage.removeEventListener("mouseleave", hideTooltip);
    },
  };
}

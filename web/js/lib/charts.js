/**
 * Zero-dependency HTML5 <canvas> sparklines and Proxmox RRD line/area charts.
 * Wave 2 (U7): Synchronized hover crosshair & floating metric readout tooltips
 * across sibling charts sharing a `syncGroup` ID via lightweight callback bus
 * + CustomEvent("pve-chart-sync"), graceful differing series length/timestamp
 * matching, hide on leave, clear all charts on window blur, 100% XSS-safe DOM.
 */

import { clear, el, formatBytes, formatRate, formatTimestamp } from "./dom.js";

let cachedThemeName = null;
let cachedPalette = null;

// Lightweight pub/sub bus keyed by syncGroup ID
const syncGroups = new Map(); // syncGroup -> Set<fn(payload)>
const activeRrdCanvases = new Set();

export function destroyRrdChart(canvas) {
  if (canvas && typeof canvas._rrdCleanup === "function") {
    canvas._rrdCleanup();
    canvas._rrdCleanup = null;
  }
}

export function getChartDiagnostics() {
  let syncSubscriberCount = 0;
  for (const subs of syncGroups.values()) {
    syncSubscriberCount += subs.size;
  }
  return {
    activeRrdCharts: activeRrdCanvases.size,
    syncGroupCount: syncGroups.size,
    syncSubscriberCount,
  };
}

export function subscribeChartSync(syncGroup, callback) {
  if (!syncGroup || typeof callback !== "function") {
    return () => {};
  }
  const key = String(syncGroup);
  let subs = syncGroups.get(key);
  if (!subs) {
    subs = new Set();
    syncGroups.set(key, subs);
  }
  subs.add(callback);
  return () => {
    const cur = syncGroups.get(key);
    if (!cur) return;
    cur.delete(callback);
    if (cur.size === 0) {
      syncGroups.delete(key);
    }
  };
}

export function broadcastChartSync(syncGroup, { timestamp = null, ratio = null, source = null } = {}) {
  if (!syncGroup) return;
  const key = String(syncGroup);
  const payload = { syncGroup: key, timestamp, ratio, source };
  const subs = syncGroups.get(key);
  if (subs) {
    for (const fn of subs) {
      try {
        fn(payload);
      } catch (err) {
        console.error("chart sync subscriber error:", err);
      }
    }
  }
  if (typeof window !== "undefined" && typeof CustomEvent === "function") {
    window.dispatchEvent(
      new CustomEvent("pve-chart-sync", {
        detail: { syncGroup: key, timestamp, ratio },
      })
    );
  }
}

export function clearChartSync(syncGroup = null) {
  if (syncGroup) {
    broadcastChartSync(syncGroup, { timestamp: null, ratio: null, source: null });
    return;
  }
  for (const key of Array.from(syncGroups.keys())) {
    broadcastChartSync(key, { timestamp: null, ratio: null, source: null });
  }
}

/**
 * Finds the best matching point index in `series` for a broadcast `targetTimestamp`,
 * gracefully falling back to `fallbackRatio` when timestamps are absent or differing
 * series lengths exist.
 */
export function findNearestSeriesIndex(series, targetTimestamp, fallbackRatio = null) {
  if (!Array.isArray(series) || series.length === 0) {
    return -1;
  }
  const hasTs = targetTimestamp !== null && targetTimestamp !== undefined && Number.isFinite(Number(targetTimestamp));
  const hasRatio = fallbackRatio !== null && fallbackRatio !== undefined && Number.isFinite(Number(fallbackRatio));
  if (!hasTs && !hasRatio) {
    return -1;
  }

  if (hasTs) {
    const target = Number(targetTimestamp);
    let bestIdx = -1;
    let bestDist = Infinity;
    for (let i = 0; i < series.length; i++) {
      const t = Number(series[i]?.time);
      if (!Number.isFinite(t)) continue;
      const dist = Math.abs(t - target);
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = i;
      }
    }
    if (bestIdx >= 0) {
      return bestIdx;
    }
  }

  if (hasRatio) {
    const clamped = Math.max(0, Math.min(1, Number(fallbackRatio)));
    return Math.round(clamped * (series.length - 1));
  }

  return -1;
}

function readThemePalette() {
  const themeName =
    (typeof document !== "undefined" && document.documentElement?.dataset?.theme) || "dark";
  if (cachedPalette && cachedThemeName === themeName) {
    return cachedPalette;
  }
  if (typeof document === "undefined" || typeof getComputedStyle !== "function") {
    return {
      text: "#e6edf3",
      muted: "#8b9bb0",
      border: "#283545",
      surface: "#151c24",
      accent: "#e57000",
      ok: "#2ea043",
      info: "#388bfd",
      warn: "#d29922",
    };
  }
  const style = getComputedStyle(document.documentElement);
  const pick = (name, fallback) => style.getPropertyValue(name).trim() || fallback;
  cachedThemeName = themeName;
  cachedPalette = {
    text: pick("--text", "#e6edf3"),
    muted: pick("--muted", "#8b9bb0"),
    border: pick("--border", "#283545"),
    surface: pick("--surface", "#151c24"),
    accent: pick("--accent", "#e57000"),
    ok: pick("--ok", "#2ea043"),
    info: pick("--info", "#388bfd"),
    warn: pick("--warn", "#d29922"),
  };
  return cachedPalette;
}

if (typeof window !== "undefined") {
  window.addEventListener("pve-theme-change", () => {
    cachedThemeName = null;
    cachedPalette = null;
  });
  window.addEventListener("blur", () => {
    clearChartSync();
  });
}

function setupHiDpiCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(100, Math.floor(rect.width || canvas.clientWidth || 300));
  const height = Math.max(30, Math.floor(rect.height || canvas.clientHeight || 160));
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
    canvas.width = width * dpr;
    canvas.height = height * dpr;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width, height, rect };
}

export function renderSparkline(canvas, values, options = {}) {
  if (!canvas || !Array.isArray(values) || values.length < 2) {
    return;
  }
  const palette = readThemePalette();
  const { ctx, width, height } = setupHiDpiCanvas(canvas);
  const color = options.color || palette.accent;
  const minVal = options.min ?? 0;
  const maxVal = options.max ?? Math.max(...values, 0.01);
  const span = Math.max(maxVal - minVal, 0.0001);
  const pad = 3;

  ctx.clearRect(0, 0, width, height);

  const coords = values.map((v, i) => {
    const x = pad + (i / (values.length - 1)) * (width - pad * 2);
    const norm = Math.max(0, Math.min(1, (v - minVal) / span));
    const y = height - pad - norm * (height - pad * 2);
    return { x, y };
  });

  ctx.beginPath();
  ctx.moveTo(coords[0].x, height - pad);
  for (const pt of coords) {
    ctx.lineTo(pt.x, pt.y);
  }
  ctx.lineTo(coords[coords.length - 1].x, height - pad);
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.globalAlpha = 0.16;
  ctx.fill();
  ctx.globalAlpha = 1;

  ctx.beginPath();
  coords.forEach((pt, idx) => {
    if (idx === 0) {
      ctx.moveTo(pt.x, pt.y);
    } else {
      ctx.lineTo(pt.x, pt.y);
    }
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.75;
  ctx.stroke();
}

function formatYValue(val, unit) {
  if (unit === "pct") {
    return `${(val * 100).toFixed(1)}%`;
  }
  if (unit === "bytes") {
    return formatBytes(val);
  }
  if (unit === "rate") {
    return formatRate(val);
  }
  return Number(val || 0).toFixed(1);
}

function formatAxisYValue(val, unit) {
  if (unit === "pct") {
    return `${(val * 100).toFixed(0)}%`;
  }
  if (unit === "bytes") {
    return formatBytes(val);
  }
  if (unit === "rate") {
    return formatRate(val);
  }
  return Number(val || 0).toFixed(1);
}

/**
 * Renders a multi-series RRD time-series chart on a <canvas> with optional
 * `options.syncGroup` synchronized crosshair & floating readout tooltip.
 * metrics: [{ key, label, color?, transform?: (pt) => number }]
 */
export function renderRrdChart(canvas, series, metrics, options = {}) {
  if (!canvas) {
    return;
  }

  // Clean up any previous listeners/observers/tooltips attached to this canvas
  destroyRrdChart(canvas);
  if (canvas.isConnected === false) {
    return;
  }

  const unit = options.unit || "pct";
  const syncGroup = options.syncGroup ? String(options.syncGroup) : "";
  canvas.dataset.syncGroup = syncGroup;
  canvas.dataset.hoverIndex = "";

  // Attach XSS-safe floating DOM readout tooltip to the canvas wrapper when available
  let tooltipEl = null;
  const hostWrap = canvas.parentElement;
  if (hostWrap && typeof document !== "undefined") {
    const existing = hostWrap.querySelector(":scope > .chart-sync-tooltip");
    if (existing) existing.remove();
    tooltipEl = el("div", {
      className: "chart-sync-tooltip",
      role: "status",
      "aria-live": "off",
      hidden: true,
    });
    hostWrap.appendChild(tooltipEl);
  }

  let lastHoverIndex = -1;
  let hoverRaf = null;
  let pendingClientX = 0;
  let resizeRaf = null;
  let cachedRect = null;

  const hideTooltip = () => {
    if (tooltipEl) {
      tooltipEl.hidden = true;
    }
  };

  const updateDomTooltip = (hoverIndex, hx, width, padLeft, padTop, extracted) => {
    if (!tooltipEl) return;
    if (hoverIndex < 0 || hoverIndex >= series.length) {
      tooltipEl.hidden = true;
      return;
    }
    clear(tooltipEl);
    tooltipEl.appendChild(
      el("div", {
        className: "chart-sync-tip-time mono",
        text: formatTimestamp(series[hoverIndex]?.time),
      })
    );
    for (const s of extracted) {
      tooltipEl.appendChild(
        el(
          "div",
          { className: "chart-sync-tip-row" },
          el("span", {
            className: "chart-sync-tip-dot",
            style: { background: s.color },
            "aria-hidden": "true",
          }),
          el("span", { className: "chart-sync-tip-label", text: s.label }),
          el("span", {
            className: "chart-sync-tip-val mono",
            text: formatYValue(s.values[hoverIndex], unit),
          })
        )
      );
    }
    tooltipEl.hidden = false;
    const tipW = tooltipEl.offsetWidth || 148;
    const placeLeft = hx + 10 + tipW > width - 4;
    const leftPx = placeLeft ? Math.max(padLeft, hx - tipW - 10) : hx + 10;
    tooltipEl.style.left = `${Math.round(leftPx)}px`;
    tooltipEl.style.top = `${Math.round(padTop + 4)}px`;
  };

  const draw = (hoverIndex = -1) => {
    if (!canvas.isConnected) {
      if (typeof canvas._rrdCleanup === "function") {
        canvas._rrdCleanup();
        canvas._rrdCleanup = null;
      }
      return;
    }
    canvas.dataset.hoverIndex = hoverIndex >= 0 ? String(hoverIndex) : "";

    const palette = readThemePalette();
    const defaultColors = [palette.accent, palette.info, palette.ok, palette.warn];
    const { ctx, width, height, rect } = setupHiDpiCanvas(canvas);
    cachedRect = rect;
    ctx.clearRect(0, 0, width, height);

    if (!Array.isArray(series) || series.length === 0) {
      hideTooltip();
      ctx.fillStyle = palette.muted;
      ctx.font = "12px system-ui, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("No RRD telemetry points available", width / 2, height / 2);
      return;
    }

    const padLeft = 58;
    const padRight = 14;
    const padTop = 22;
    const padBottom = 24;
    const plotW = Math.max(40, width - padLeft - padRight);
    const plotH = Math.max(40, height - padTop - padBottom);

    const extracted = metrics.map((m, idx) => ({
      ...m,
      color: m.color || defaultColors[idx % defaultColors.length],
      values: series.map((pt) => {
        const raw = typeof m.transform === "function" ? m.transform(pt) : Number(pt[m.key]);
        return Number.isFinite(raw) ? raw : 0;
      }),
    }));

    let maxVal = options.max ?? 0;
    if (options.max === undefined) {
      for (const s of extracted) {
        for (const v of s.values) {
          if (v > maxVal) {
            maxVal = v;
          }
        }
      }
      maxVal =
        unit === "pct"
          ? Math.max(0.2, Math.min(1, maxVal * 1.2))
          : Math.max(maxVal * 1.15, 1);
    }

    // Horizontal grid lines + Y labels
    ctx.strokeStyle = palette.border;
    ctx.fillStyle = palette.muted;
    ctx.lineWidth = 1;
    ctx.font = "10.5px ui-monospace, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const ratio = i / ticks;
      const y = padTop + plotH - ratio * plotH;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();
      ctx.fillText(formatAxisYValue(ratio * maxVal, unit), padLeft - 6, y);
    }

    // X-axis time labels
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    const xMarks = Math.min(4, series.length);
    for (let i = 0; i < xMarks; i++) {
      const idx = xMarks === 1 ? 0 : Math.round((i / (xMarks - 1)) * (series.length - 1));
      const x = padLeft + (series.length === 1 ? 0 : (idx / (series.length - 1)) * plotW);
      ctx.fillText(formatTimestamp(series[idx]?.time), x, padTop + plotH + 6);
    }

    // Draw each series area + line
    const seriesCoords = [];
    for (const s of extracted) {
      const pts = s.values.map((v, i) => ({
        x: padLeft + (series.length === 1 ? 0 : (i / (series.length - 1)) * plotW),
        y: padTop + plotH - Math.max(0, Math.min(1, v / maxVal)) * plotH,
      }));
      seriesCoords.push({ s, pts });

      ctx.beginPath();
      ctx.moveTo(pts[0].x, padTop + plotH);
      for (const p of pts) {
        ctx.lineTo(p.x, p.y);
      }
      ctx.lineTo(pts[pts.length - 1].x, padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = s.color;
      ctx.globalAlpha = 0.12;
      ctx.fill();
      ctx.globalAlpha = 1;

      ctx.beginPath();
      pts.forEach((p, idx) => {
        if (idx === 0) {
          ctx.moveTo(p.x, p.y);
        } else {
          ctx.lineTo(p.x, p.y);
        }
      });
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    // Legend at top-left (reflects hovered value when active, else latest)
    let legendX = padLeft;
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.font = "11px system-ui, sans-serif";
    const readIdx =
      hoverIndex >= 0 && hoverIndex < series.length ? hoverIndex : series.length - 1;
    for (const s of extracted) {
      ctx.fillStyle = s.color;
      ctx.fillRect(legendX, 7, 10, 4);
      ctx.fillStyle = palette.text;
      const val = s.values[readIdx] ?? 0;
      const labelText = `${s.label}: ${formatYValue(val, unit)}`;
      ctx.fillText(labelText, legendX + 14, 9);
      legendX += ctx.measureText(labelText).width + 24;
    }

    // Synchronized vertical hairline + active point markers + floating readout tooltip
    if (hoverIndex >= 0 && hoverIndex < series.length) {
      const hx =
        padLeft + (series.length === 1 ? 0 : (hoverIndex / (series.length - 1)) * plotW);
      ctx.strokeStyle = palette.accent;
      ctx.lineWidth = 1.25;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(hx, padTop);
      ctx.lineTo(hx, padTop + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      for (const { s, pts } of seriesCoords) {
        const pt = pts[hoverIndex];
        if (!pt) continue;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 4, 0, Math.PI * 2);
        ctx.fillStyle = palette.surface;
        ctx.fill();
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 3, 0, Math.PI * 2);
        ctx.fillStyle = s.color;
        ctx.fill();
      }

      if (tooltipEl) {
        updateDomTooltip(hoverIndex, hx, width, padLeft, padTop, extracted);
      } else {
        // Fallback canvas tooltip when no parent container exists
        const tipLines = [
          formatTimestamp(series[hoverIndex]?.time),
          ...extracted.map((s) => `${s.label}: ${formatYValue(s.values[hoverIndex], unit)}`),
        ];
        ctx.font = "11px ui-monospace, monospace";
        const boxW = Math.max(...tipLines.map((l) => ctx.measureText(l).width)) + 16;
        const boxH = tipLines.length * 15 + 10;
        const boxX = hx + 10 + boxW > width ? Math.max(padLeft, hx - boxW - 10) : hx + 10;
        const boxY = padTop + 6;
        ctx.fillStyle = palette.surface;
        ctx.strokeStyle = palette.border;
        ctx.lineWidth = 1;
        ctx.fillRect(boxX, boxY, boxW, boxH);
        ctx.strokeRect(boxX, boxY, boxW, boxH);
        ctx.fillStyle = palette.text;
        ctx.textAlign = "left";
        ctx.textBaseline = "top";
        tipLines.forEach((line, idx) => {
          ctx.fillText(line, boxX + 8, boxY + 5 + idx * 15);
        });
      }
    } else {
      hideTooltip();
    }
  };

  draw(-1);

  const onMove = (ev) => {
    if (!Array.isArray(series) || series.length === 0) {
      return;
    }
    pendingClientX = ev.clientX;
    if (hoverRaf !== null) return;
    hoverRaf = requestAnimationFrame(() => {
      hoverRaf = null;
      const rect = cachedRect || canvas.getBoundingClientRect();
      const padLeft = 58;
      const padRight = 14;
      const plotW = Math.max(40, rect.width - padLeft - padRight);
      const relX = pendingClientX - rect.left - padLeft;
      const ratio = Math.max(0, Math.min(1, relX / plotW));
      const idx = Math.round(ratio * (series.length - 1));
      if (idx !== lastHoverIndex) {
        lastHoverIndex = idx;
        draw(idx);
      }
      if (syncGroup) {
        const rawTime = Number(series[idx]?.time);
        broadcastChartSync(syncGroup, {
          timestamp: Number.isFinite(rawTime) ? rawTime : null,
          ratio,
          source: canvas,
        });
      }
    });
  };

  const onLeave = () => {
    if (hoverRaf !== null) {
      cancelAnimationFrame(hoverRaf);
      hoverRaf = null;
    }
    if (lastHoverIndex !== -1) {
      lastHoverIndex = -1;
      draw(-1);
    }
    if (syncGroup) {
      broadcastChartSync(syncGroup, { timestamp: null, ratio: null, source: canvas });
    }
  };

  const onWindowBlur = () => {
    if (hoverRaf !== null) {
      cancelAnimationFrame(hoverRaf);
      hoverRaf = null;
    }
    if (lastHoverIndex !== -1) {
      lastHoverIndex = -1;
      draw(-1);
    }
  };

  const unsubSync = syncGroup
    ? subscribeChartSync(syncGroup, (payload) => {
        if (payload.source === canvas) {
          return;
        }
        const nextIdx =
          payload.timestamp === null && payload.ratio === null
            ? -1
            : findNearestSeriesIndex(series, payload.timestamp, payload.ratio);
        if (nextIdx !== lastHoverIndex) {
          lastHoverIndex = nextIdx;
          draw(nextIdx);
        }
      })
    : () => {};

  const scheduleRedraw = () => {
    if (resizeRaf !== null) return;
    resizeRaf = requestAnimationFrame(() => {
      resizeRaf = null;
      cachedRect = null;
      draw(lastHoverIndex);
    });
  };

  let ro = null;
  if (typeof ResizeObserver === "function") {
    ro = new ResizeObserver(scheduleRedraw);
    ro.observe(canvas);
  }
  window.addEventListener("pve-theme-change", scheduleRedraw);
  window.addEventListener("blur", onWindowBlur);
  canvas.addEventListener("mousemove", onMove);
  canvas.addEventListener("mouseleave", onLeave);

  activeRrdCanvases.add(canvas);
  canvas._rrdCleanup = () => {
    activeRrdCanvases.delete(canvas);
    if (hoverRaf !== null) cancelAnimationFrame(hoverRaf);
    if (resizeRaf !== null) cancelAnimationFrame(resizeRaf);
    if (ro) ro.disconnect();
    unsubSync();
    window.removeEventListener("pve-theme-change", scheduleRedraw);
    window.removeEventListener("blur", onWindowBlur);
    canvas.removeEventListener("mousemove", onMove);
    canvas.removeEventListener("mouseleave", onLeave);
    if (tooltipEl && tooltipEl.parentNode) {
      tooltipEl.parentNode.removeChild(tooltipEl);
    }
    tooltipEl = null;
  };
}

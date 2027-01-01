/**
 * XSS-safe DOM builders and formatting helpers.
 * Never assigns untrusted data to innerHTML; all strings use textContent.
 */

const BLOCKED_DOM_PROPS = new Set(["innerhtml", "outerhtml", "srcdoc"]);
const UNSAFE_URI_RE = /^(?:(?:javascript|vbscript):|data:text\/html\b)/i;
const URI_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href"]);

export function isUnsafeUri(val) {
  const normalized = String(val ?? "").replace(/[\x00-\x20]+/g, "");
  return UNSAFE_URI_RE.test(normalized);
}

export function clear(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  if (props && typeof props === "object") {
    for (const [key, val] of Object.entries(props)) {
      if (val === null || val === undefined || val === false) {
        continue;
      }
      const keyLower = key.toLowerCase();
      if (BLOCKED_DOM_PROPS.has(keyLower)) {
        continue;
      }
      if (URI_ATTRS.has(keyLower) && isUnsafeUri(val)) {
        continue;
      }
      if (key === "className") {
        node.className = String(val);
      } else if (key === "text") {
        node.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) {
            node.dataset[dk] = String(dv);
          }
        }
      } else if (key === "style") {
        if (typeof val === "object") {
          Object.assign(node.style, val);
        }
      } else if (key.startsWith("on")) {
        if (typeof val === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), val);
        }
      } else if (key in node && key !== "list" && key !== "type" && key !== "role") {
        try {
          node[key] = val;
        } catch {
          node.setAttribute(key, String(val));
        }
      } else {
        node.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }

  const appendChild = (child) => {
    if (child === null || child === undefined || child === false) {
      return;
    }
    if (Array.isArray(child)) {
      for (const item of child) {
        appendChild(item);
      }
      return;
    }
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  };

  for (const ch of children) {
    appendChild(ch);
  }
  return node;
}

export function badge(text, variant = "") {
  const cls = variant ? `badge badge-${variant}` : "badge";
  return el("span", { className: cls, text });
}

export function statusBadge(status, { template = false, label = null } = {}) {
  if (template) {
    return badge(label || "template", "muted");
  }
  const raw = String(status || "unknown");
  const lower = raw.toLowerCase();
  let variant = "muted";
  if (
    lower === "running" ||
    lower === "online" ||
    lower === "available" ||
    lower === "ok" ||
    lower === "active" ||
    lower === "quorate" ||
    lower === "health_ok" ||
    lower === "started"
  ) {
    variant = "ok";
  } else if (
    lower === "paused" ||
    lower === "suspended" ||
    lower === "pending" ||
    lower === "degraded" ||
    lower === "reconnecting" ||
    lower === "warn" ||
    lower.startsWith("warn") ||
    lower === "health_warn" ||
    lower === "maintenance"
  ) {
    variant = "warn";
  } else if (
    lower === "offline" ||
    lower === "error" ||
    lower === "err" ||
    lower === "failed" ||
    lower === "health_err"
  ) {
    variant = "err";
  } else if (lower === "connecting" || lower === "syncing" || lower === "migrating") {
    variant = "info";
  }
  return badge(label || raw, variant);
}

export function skeletonBlock({ lines = 3, className = "" } = {}) {
  const widths = ["78%", "94%", "62%", "88%", "70%"];
  const children = [];
  for (let i = 0; i < lines; i++) {
    children.push(
      el("div", {
        className: "skeleton skeleton-line",
        style: { width: widths[i % widths.length] },
      })
    );
  }
  return el(
    "div",
    {
      className: className ? `skeleton-stack ${className}` : "skeleton-stack",
      role: "status",
      "aria-busy": "true",
      "aria-label": "Loading content",
    },
    children
  );
}

export function skeletonTable({ rows = 5, cols = 5 } = {}) {
  const headerCells = [];
  for (let c = 0; c < cols; c++) {
    headerCells.push(el("th", {}, el("div", { className: "skeleton skeleton-cell-hd" })));
  }
  const bodyRows = [];
  for (let r = 0; r < rows; r++) {
    const tds = [];
    for (let c = 0; c < cols; c++) {
      const pct = 52 + ((r * 19 + c * 23) % 42);
      tds.push(
        el(
          "td",
          {},
          el("div", { className: "skeleton skeleton-line", style: { width: `${pct}%` } })
        )
      );
    }
    bodyRows.push(el("tr", {}, tds));
  }
  return el(
    "div",
    {
      className: "dt-wrap skeleton-table-wrap",
      role: "status",
      "aria-busy": "true",
      "aria-label": "Loading table",
    },
    el(
      "div",
      { className: "dt-scroll" },
      el(
        "table",
        { className: "dt-table" },
        el("thead", {}, el("tr", {}, headerCells)),
        el("tbody", {}, bodyRows)
      )
    )
  );
}

export function emptyState({
  title = "No items to display.",
  hint = "",
  actionLabel = "",
  onAction = null,
} = {}) {
  return el(
    "div",
    { className: "empty-state" },
    el("div", { className: "empty-state-title", text: title }),
    hint ? el("div", { className: "empty-state-hint muted", text: hint }) : null,
    actionLabel && typeof onAction === "function"
      ? el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: actionLabel,
          onClick: onAction,
        })
      : null
  );
}

export function errorBanner(message, onRetry = null, { retryLabel = "Retry" } = {}) {
  return el(
    "div",
    { className: "notice error error-retry-banner", role: "alert" },
    el("span", { className: "error-retry-msg", text: String(message || "Operation failed") }),
    typeof onRetry === "function"
      ? el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: retryLabel,
          onClick: () => onRetry(),
        })
      : null
  );
}

export function statusDot(variant = "") {
  return el("span", {
    className: variant ? `status-dot ${variant}` : "status-dot",
    "aria-hidden": "true",
  });
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) {
    return "0 B";
  }
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  const digits = val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(digits)} ${units[idx]}`;
}

export function formatRate(bytesPerSec) {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatPct(ratio) {
  const n = Number(ratio);
  if (!Number.isFinite(n) || n < 0) {
    return "0.0%";
  }
  return `${(n * 100).toFixed(1)}%`;
}

export function formatUptime(secs) {
  const total = Math.max(0, Math.floor(Number(secs) || 0));
  if (total === 0) {
    return "—";
  }
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  if (d > 0) {
    return `${d}d ${h}h ${m}m`;
  }
  if (h > 0) {
    return `${h}h ${m}m`;
  }
  return `${m}m ${total % 60}s`;
}

export function formatTimestamp(unixSecs) {
  const n = Number(unixSecs);
  if (!Number.isFinite(n) || n <= 0) {
    return "—";
  }
  const d = new Date(n * 1000);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatDuration(startSecs, endSecs) {
  const s = Number(startSecs) || 0;
  if (!s) {
    return "—";
  }
  const e = Number(endSecs) || Math.floor(Date.now() / 1000);
  const delta = Math.max(0, Math.floor(e - s));
  if (delta < 60) {
    return `${delta}s`;
  }
  const m = Math.floor(delta / 60);
  const rem = delta % 60;
  return `${m}m ${rem}s`;
}

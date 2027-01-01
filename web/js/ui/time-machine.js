/**
 * Wave 3 (Stage W3-5): Config Time-Machine — Revision Journal, Side-by-Side Diff & 1-Click Rollback.
 * 100% XSS-safe pure DOM builders (zero innerHTML), responsive at 1366x768, 1920x1080 & 390x844,
 * Light/Dark + Comfortable/Compact ready, and Node-importable pure helpers for unit testing.
 */

import { apiGet, apiPost, isAbortError } from "../lib/api.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  skeletonBlock,
} from "../lib/dom.js";
import { confirmModal, openModal, showToast } from "./modal.js";

export const SECRET_MASK = "**********";

const SECRET_EXACT_KEYS = new Set([
  "cipassword",
  "password",
  "passwd",
  "secret",
  "token",
  "apitoken",
  "api_token",
  "api-token",
  "ticket",
  "vncticket",
  "pveapitoken",
  "pveauthcookie",
  "csrf_token",
  "pve_csrf_token",
  "csrfpreventiontoken",
  "tfa-challenge",
  "tfa_ticket",
  "private_key",
  "private-key",
  "ssh_private_key",
  "privkey",
  "bind_pw",
  "bind-pw",
  "acme_account_key",
  "eab-hmac-key",
  "encryption-key",
  "encryption_key",
  "client-key",
  "client_key",
  "client_secret",
  "keyring",
  "totp-secret",
  "totp_secret",
  "totp_uri",
  "gotify-token",
  "gotify_token",
  "webhook-secret",
  "webhook_secret",
]);

const SECRET_SUFFIXES = [
  "_password",
  "-password",
  "_secret",
  "-secret",
  "_token",
  "-token",
  "_apikey",
  "-apikey",
  "_private_key",
  "-private-key",
];

const INLINE_SECRET_PATTERNS = [
  /PVEAPIToken=[^\s,;'"`&]+/gi,
  /PVEAuthCookie=[^\s,;'"`&]+/gi,
  /CSRFPreventionToken[:=]\s*[^\s,;'"`&]+/gi,
  /vncticket=[^\s,;'"`&]+/gi,
  /PVE(?:VNC|SPICE)?:[^\s,;'"`&]+/g,
  /otpauth:\/\/[^\s,;'"`<>)]+/gi,
  /:\/\/[^\s/?#"'<>]+@/g,
  /([A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=)[^\s,;'"`&)>}\]]{6,}/g,
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
];

export function isSecretConfigKey(key) {
  const lower = String(key || "").trim().toLowerCase();
  if (!lower) return false;
  if (SECRET_EXACT_KEYS.has(lower)) return true;
  return SECRET_SUFFIXES.some((sfx) => lower.endsWith(sfx));
}

function scrubInlineSecrets(text) {
  let out = String(text ?? "");
  let scrubbed = false;
  for (const re of INLINE_SECRET_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(out)) {
      re.lastIndex = 0;
      if (re.source.startsWith(":\\/\\/")) {
        out = out.replace(re, "://[REDACTED]@");
      } else if (re.source.startsWith("([A-Za-z0-9")) {
        out = out.replace(re, "$1[REDACTED]");
      } else {
        out = out.replace(re, "[REDACTED]");
      }
      scrubbed = true;
    }
  }
  return { text: out, scrubbed };
}

export function maskConfigValue(key, val) {
  if (val === undefined || val === null) {
    return { value: val, masked: false };
  }
  if (isSecretConfigKey(key)) {
    if (val === "") {
      return { value: "", masked: false };
    }
    return { value: SECRET_MASK, masked: true };
  }
  if (typeof val === "string") {
    const { text, scrubbed } = scrubInlineSecrets(val);
    return { value: text, masked: scrubbed };
  }
  if (typeof val === "object") {
    try {
      const rawJson = JSON.stringify(val);
      const { text, scrubbed } = scrubInlineSecrets(rawJson);
      if (scrubbed) {
        return { value: JSON.parse(text), masked: true };
      }
    } catch {
      // keep structured fallback
    }
  }
  return { value: val, masked: false };
}

export function formatConfigValueForDiff(key, val) {
  if (val === undefined || val === null) {
    return "—";
  }
  const { value } = maskConfigValue(key, val);
  if (typeof value === "string") {
    return value === "" ? '""' : value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "object") {
    const entries = Object.entries(value);
    if (entries.length === 0) return "{}";
    return entries
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
      .join(", ");
  }
  return String(value);
}

function stableEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

export function computeClientConfigDiff(beforeMap = {}, afterMap = {}) {
  const bMap = beforeMap && typeof beforeMap === "object" ? beforeMap : {};
  const aMap = afterMap && typeof afterMap === "object" ? afterMap : {};
  const keys = Array.from(new Set([...Object.keys(bMap), ...Object.keys(aMap)])).sort((a, b) =>
    a.localeCompare(b)
  );
  const rows = [];
  for (const key of keys) {
    const hasBefore = Object.prototype.hasOwnProperty.call(bMap, key);
    const hasAfter = Object.prototype.hasOwnProperty.call(aMap, key);
    if (!hasBefore && hasAfter) {
      const m = maskConfigValue(key, aMap[key]);
      rows.push({
        key,
        op: "added",
        symbol: "+",
        beforeText: "—",
        afterText: formatConfigValueForDiff(key, m.value),
        masked: m.masked,
      });
    } else if (hasBefore && !hasAfter) {
      const m = maskConfigValue(key, bMap[key]);
      rows.push({
        key,
        op: "removed",
        symbol: "-",
        beforeText: formatConfigValueForDiff(key, m.value),
        afterText: "—",
        masked: m.masked,
      });
    } else if (hasBefore && hasAfter && !stableEqual(bMap[key], aMap[key])) {
      const mb = maskConfigValue(key, bMap[key]);
      const ma = maskConfigValue(key, aMap[key]);
      rows.push({
        key,
        op: "modified",
        symbol: "~",
        beforeText: formatConfigValueForDiff(key, mb.value),
        afterText: formatConfigValueForDiff(key, ma.value),
        masked: mb.masked || ma.masked || isSecretConfigKey(key),
      });
    }
  }
  return rows;
}

export function normalizeRevisionDiffRows(entry) {
  if (!entry || typeof entry !== "object") return [];
  const rawChanges = entry.diff?.changes;
  if (Array.isArray(rawChanges) && rawChanges.length > 0) {
    return rawChanges.map((item) => {
      const key = String(item.key || "");
      const op =
        item.op === "added" || item.op === "removed" || item.op === "modified"
          ? item.op
          : item.symbol === "+"
            ? "added"
            : item.symbol === "-"
              ? "removed"
              : "modified";
      const symbol = op === "added" ? "+" : op === "removed" ? "-" : "~";
      const mb = maskConfigValue(key, item.before);
      const ma = maskConfigValue(key, item.after);
      return {
        key,
        op,
        symbol,
        beforeText: op === "added" ? "—" : formatConfigValueForDiff(key, mb.value),
        afterText: op === "removed" ? "—" : formatConfigValueForDiff(key, ma.value),
        masked: Boolean(item.masked) || mb.masked || ma.masked || isSecretConfigKey(key),
      };
    });
  }
  return computeClientConfigDiff(entry.before || {}, entry.after || {});
}

export function countDiffOps(entry) {
  const rows = normalizeRevisionDiffRows(entry);
  let added = 0;
  let modified = 0;
  let removed = 0;
  for (const r of rows) {
    if (r.op === "added") added += 1;
    else if (r.op === "removed") removed += 1;
    else modified += 1;
  }
  return { added, modified, removed, total: rows.length };
}

export function formatRevisionTimestamp(tsSecOrMs) {
  const num = Number(tsSecOrMs);
  if (!Number.isFinite(num) || num <= 0) return "—";
  const ms = num < 1e12 ? num * 1000 : num;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "—";
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function buildJournalPaths(scope, resourceId, revId = null) {
  const s = encodeURIComponent(String(scope || "").trim());
  const id = encodeURIComponent(String(resourceId || "").trim());
  const listUrl = `/api/journal/${s}/${id}`;
  const restoreUrl =
    revId !== null && revId !== undefined && String(revId).trim() !== ""
      ? `/api/journal/${s}/${id}/restore/${encodeURIComponent(String(revId).trim())}`
      : null;
  return { listUrl, restoreUrl };
}

/**
 * Mountable Config Time-Machine panel showing revision timeline (newest first),
 * Side-by-Side Diff (+ / ~ / - with masked secrets), and 1-Click Digest-Verified Rollback.
 */
export function createTimeMachinePanel({
  scope,
  resourceId,
  resourceLabel,
  onRestored = null,
}) {
  let destroyed = false;
  let abortCtrl = null;
  let loading = true;
  let loadError = null;
  let actionError = null;
  let actionConflict = false;
  let restoring = false;
  let revisions = [];
  let currentDigest = null;
  let clusterId = "";
  let resourceKey = `${scope}:${resourceId}`;
  let maxPerResource = 100;
  let selectedRevId = null;

  const { listUrl } = buildJournalPaths(scope, resourceId);
  const label = resourceLabel || `${scope} ${resourceId}`;

  const root = el("div", {
    className: "tm-panel form-stack",
    dataset: {
      timeMachinePanel: "1",
      tmScope: String(scope),
      tmResourceId: String(resourceId),
    },
  });

  function getSelectedRevision() {
    if (!revisions.length) return null;
    if (selectedRevId) {
      const hit = revisions.find((r) => r.rev_id === selectedRevId);
      if (hit) return hit;
    }
    selectedRevId = revisions[0].rev_id;
    return revisions[0];
  }

  async function handleRollback(entry) {
    if (!entry || restoring || destroyed) return;
    const ok = await confirmModal({
      title: `Rollback ${label} to Revision`,
      message: `Restore configuration of ${label} to revision ${entry.rev_id} ("${entry.operation}", recorded ${formatRevisionTimestamp(entry.timestamp_ms || entry.timestamp)} by ${entry.actor})? Current live state will be updated through the Proxmox VE API with digest verification, and a new rollback entry will be recorded in the journal.`,
      confirmLabel: "Rollback to This Revision",
      danger: true,
    });
    if (!ok || destroyed) return;

    restoring = true;
    actionError = null;
    actionConflict = false;
    render();

    try {
      const { restoreUrl } = buildJournalPaths(scope, resourceId, entry.rev_id);
      const body = currentDigest ? { digest: currentDigest } : {};
      const res = await apiPost(restoreUrl, body);
      if (destroyed) return;
      const data = res?.data || {};
      if (data.changed === false) {
        showToast(`${label} already matches revision ${entry.rev_id}`, "info");
      } else {
        showToast(`Rolled back ${label} to ${entry.rev_id}`, "ok");
      }
      if (typeof onRestored === "function") {
        try {
          await onRestored(data);
        } catch {
          // caller refresh error should not block timeline reload
        }
      }
      // Select newest entry (the newly recorded rollback entry) after reload
      selectedRevId = null;
      await refresh(true);
    } catch (err) {
      if (destroyed) return;
      actionError = err?.message || "Rollback failed";
      actionConflict = err?.status === 409;
      showToast(`Rollback failed: ${actionError}`, "err");
      render();
    } finally {
      restoring = false;
      if (!destroyed) render();
    }
  }

  function renderDiffPane(selected) {
    const pane = el("div", {
      className: "tm-diff-pane card",
      dataset: { tmDiffPane: "1" },
    });

    if (!selected) {
      pane.appendChild(
        el("div", {
          className: "tm-empty muted",
          text: "Select a revision from the timeline to inspect its side-by-side configuration diff.",
        })
      );
      return pane;
    }

    const rollbackBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      disabled: restoring,
      dataset: { tmRollback: "1", tmTargetRev: selected.rev_id },
      text: restoring ? "Rolling back..." : "1-Click Rollback to This Revision",
      onClick: () => handleRollback(selected),
    });

    const header = el(
      "div",
      { className: "card-header tm-diff-header" },
      el(
        "div",
        { className: "tm-diff-title-group" },
        el(
          "div",
          { className: "actions-row" },
          el("h4", { className: "card-title", text: selected.operation || "Config Revision" }),
          selected.rollback_of ? badge(`Rollback of ${selected.rollback_of}`, "info") : null
        ),
        el(
          "div",
          { className: "tm-meta-row muted" },
          el("span", { className: "mono", text: selected.rev_id }),
          el("span", { text: "•" }),
          el("span", { text: formatRevisionTimestamp(selected.timestamp_ms || selected.timestamp) }),
          el("span", { text: "•" }),
          el("span", { text: `Actor: ${selected.actor || "system"}` }),
          selected.cluster ? el("span", { text: `• Cluster: ${selected.cluster}` }) : null
        )
      ),
      rollbackBtn
    );
    pane.appendChild(header);

    if (actionError) {
      const errBox = el(
        "div",
        {
          className: `notice ${actionConflict ? "warn" : "error"} tm-action-error`,
          dataset: { tmError: "1" },
        },
        el("div", { text: actionError }),
        actionConflict
          ? el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: "Reload Latest",
              onClick: () => refresh(true),
            })
          : null
      );
      pane.appendChild(errBox);
    }

    const rows = normalizeRevisionDiffRows(selected);
    const counts = countDiffOps(selected);
    const statsBar = el(
      "div",
      { className: "tm-diff-stats pill-row" },
      el("span", { className: "tm-op-pill tm-op-added", text: `+${counts.added} Added` }),
      el("span", { className: "tm-op-pill tm-op-modified", text: `~${counts.modified} Modified` }),
      el("span", { className: "tm-op-pill tm-op-removed", text: `-${counts.removed} Deleted` }),
      selected.digest
        ? badge(`Rev SHA1 ${String(selected.digest).slice(0, 10)}`)
        : null
    );
    pane.appendChild(statsBar);

    if (rows.length === 0) {
      pane.appendChild(
        el("div", {
          className: "tm-empty muted",
          text: "No key-level changes recorded for this revision.",
        })
      );
      return pane;
    }

    const tbody = el("tbody");
    for (const row of rows) {
      const opClass =
        row.op === "added"
          ? "tm-op-added"
          : row.op === "removed"
            ? "tm-op-removed"
            : "tm-op-modified";
      const opLabel =
        row.op === "added" ? "+ Added" : row.op === "removed" ? "- Deleted" : "~ Modified";

      const keyCell = el(
        "td",
        { className: "tm-key-cell mono" },
        el("span", { text: row.key }),
        row.masked ? badge("Masked", "warn") : null
      );

      tbody.appendChild(
        el(
          "tr",
          {
            className: `tm-diff-row tm-row-${row.op}`,
            dataset: { tmDiffKey: row.key, tmDiffOp: row.op },
          },
          el("td", { className: "tm-status-cell" }, el("span", { className: `tm-op-pill ${opClass}`, text: opLabel })),
          keyCell,
          el("td", { className: "tm-val-cell tm-val-before mono", text: row.beforeText }),
          el("td", { className: "tm-val-cell tm-val-after mono", text: row.afterText })
        )
      );
    }

    const table = el(
      "table",
      { className: "tm-diff-table", dataset: { tmDiffTable: "1" } },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", { text: "Change" }),
          el("th", { text: "Key" }),
          el("th", { text: "Before" }),
          el("th", { text: "After" })
        )
      ),
      tbody
    );

    pane.appendChild(el("div", { className: "tm-diff-table-wrap" }, table));
    return pane;
  }

  function render() {
    clear(root);

    const headerCard = el(
      "div",
      { className: "card tm-header-card" },
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", { className: "card-title", text: `Config Time-Machine — ${label}` }),
          badge(resourceKey, "info"),
          clusterId ? badge(clusterId) : null,
          badge(`${revisions.length} / ${maxPerResource} rev(s)`),
          currentDigest ? badge(`Live SHA1 ${String(currentDigest).slice(0, 10)}`) : null
        ),
        el(
          "div",
          { className: "actions-row" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { tmRefresh: "1" },
            disabled: loading || restoring,
            text: loading ? "Loading..." : "Refresh",
            onClick: () => refresh(true),
          })
        )
      )
    );
    root.appendChild(headerCard);

    if (loading && revisions.length === 0) {
      root.appendChild(el("div", { className: "card" }, skeletonBlock({ lines: 6 })));
      return;
    }

    if (loadError) {
      root.appendChild(errorBanner(`Failed to load Time-Machine journal: ${loadError}`, () => refresh(true)));
      return;
    }

    if (revisions.length === 0) {
      root.appendChild(
        el(
          "div",
          { className: "card tm-empty", dataset: { tmEmpty: "1" } },
          el("div", {
            className: "muted",
            text: `No configuration revisions recorded yet for ${label}. Any change made through Hardware, Options, Cloud-Init, Network, or Firewall will appear here automatically.`,
          })
        )
      );
      return;
    }

    const selected = getSelectedRevision();

    const timeline = el("div", {
      className: "tm-timeline card",
      role: "listbox",
      "aria-label": `Revision history for ${label}`,
      dataset: { tmTimeline: "1" },
    });

    revisions.forEach((rev, idx) => {
      const isSelected = selected && rev.rev_id === selected.rev_id;
      const counts = countDiffOps(rev);
      const pills = el("div", { className: "tm-rev-pills" });
      if (counts.added > 0) {
        pills.appendChild(el("span", { className: "tm-op-pill tm-op-added", text: `+${counts.added}` }));
      }
      if (counts.modified > 0) {
        pills.appendChild(el("span", { className: "tm-op-pill tm-op-modified", text: `~${counts.modified}` }));
      }
      if (counts.removed > 0) {
        pills.appendChild(el("span", { className: "tm-op-pill tm-op-removed", text: `-${counts.removed}` }));
      }

      timeline.appendChild(
        el(
          "button",
          {
            type: "button",
            role: "option",
            "aria-selected": String(Boolean(isSelected)),
            className: `tm-rev-item${isSelected ? " is-selected" : ""}`,
            dataset: {
              tmRevId: rev.rev_id,
              tmRevIndex: String(idx),
              tmIsRollback: rev.rollback_of ? "1" : "0",
            },
            onClick: () => {
              if (selectedRevId === rev.rev_id) return;
              selectedRevId = rev.rev_id;
              actionError = null;
              actionConflict = false;
              render();
            },
          },
          el(
            "div",
            { className: "tm-rev-top" },
            el("span", { className: "tm-rev-op", text: rev.operation || "Config Change" }),
            el(
              "div",
              { className: "tm-rev-badges" },
              idx === 0 ? badge("LATEST", "ok") : null,
              rev.rollback_of ? badge("Rollback", "info") : null
            )
          ),
          el(
            "div",
            { className: "tm-rev-meta muted" },
            el("span", { text: formatRevisionTimestamp(rev.timestamp_ms || rev.timestamp) }),
            el("span", { text: "•" }),
            el("span", { text: rev.actor || "system" }),
            rev.cluster ? el("span", { text: `• ${rev.cluster}` }) : null
          ),
          el("div", { className: "tm-rev-summary muted", text: rev.summary || "" }),
          pills
        )
      );
    });

    const layout = el("div", { className: "tm-layout" }, timeline, renderDiffPane(selected));
    root.appendChild(layout);
  }

  async function refresh() {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    loading = true;
    loadError = null;
    if (revisions.length === 0) render();

    try {
      const res = await apiGet(listUrl, { signal: abortCtrl.signal });
      if (destroyed) return;
      const data = res?.data || {};
      revisions = Array.isArray(data.revisions) ? data.revisions : [];
      currentDigest = data.current_digest || null;
      clusterId = data.cluster || "";
      resourceKey = data.resource_key || resourceKey;
      maxPerResource = Number(data.max_per_resource) || 100;
      if (!selectedRevId || !revisions.some((r) => r.rev_id === selectedRevId)) {
        selectedRevId = revisions[0]?.rev_id || null;
      }
      actionError = null;
      actionConflict = false;
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      loadError = err?.message || "Failed to load journal";
    } finally {
      loading = false;
      if (!destroyed) render();
    }
  }

  refresh();

  return {
    element: root,
    refresh,
    destroy() {
      destroyed = true;
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
    },
  };
}

/**
 * Opens Config Time-Machine inside a wide modal drawer (used from Hardware, Options,
 * Node Network, and Firewall toolbars).
 */
export function openTimeMachineModal({
  scope,
  resourceId,
  resourceLabel,
  onRestored = null,
}) {
  const label = resourceLabel || `${scope} ${resourceId}`;
  const panel = createTimeMachinePanel({
    scope,
    resourceId,
    resourceLabel: label,
    onRestored,
  });

  const modal = openModal({
    title: `Config Time-Machine — ${label}`,
    subtitle: "Inspect historical configuration diffs and perform digest-verified 1-click rollback",
    width: 1020,
    renderBody: (bodyEl) => {
      bodyEl.appendChild(panel.element);
    },
    onClose: () => panel.destroy(),
  });

  return { modal, panel };
}

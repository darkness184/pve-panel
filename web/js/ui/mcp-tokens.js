/**
 * Stage M1: In-Panel MCP Agent API Key Manager (XSS-safe Pure DOM).
 *
 * Manages scoped `pvep_<id8>_<secret43>` Bearer keys for Streamable HTTP `/mcp`
 * via `GET/POST /api/mcp/tokens` and `DELETE /api/mcp/tokens/{id}` (protected by
 * `RequirePanelSession` + `X-Panel-CSRF`).
 *
 * Security invariants:
 * - 100% pure DOM via `el()` / `textContent` (zero raw HTML string sinks).
 * - Zero hardcoded ports, IPs, or secrets (endpoint URL derived dynamically from `window.location.origin`).
 * - One-time plaintext token is scrubbed from all DOM nodes and JS objects on modal close.
 */

import { apiDelete, apiGetSwr, apiPost, isAbortError } from "../lib/api.js";
import { badge, clear, el, errorBanner, skeletonTable } from "../lib/dom.js";
import { getState } from "../lib/store.js";
import { createDataTable } from "./data-table.js";
import { confirmModal, openModal, showToast } from "./modal.js";

export const MCP_SCOPES = Object.freeze(["read", "operator", "admin"]);
export const MAX_MCP_TOKEN_NAME_CHARS = 64;
export const MAX_MCP_TOKEN_EXPIRY_DAYS = 3650;

const CLUSTER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
const MCP_TOKEN_REDACT_RE = /pvep_[A-Za-z0-9_-]{4,}/g;

function enc(s) {
  return encodeURIComponent(String(s ?? ""));
}

/**
 * Redacts any `pvep_*` MCP Bearer token fragments from a string.
 */
export function scrubMcpSecretText(raw) {
  return String(raw ?? "").replace(MCP_TOKEN_REDACT_RE, "[REDACTED_MCP_TOKEN]");
}

/**
 * Formats a safe, non-secret display prefix for an MCP key record or prefix string.
 */
export function formatMcpTokenPrefix(prefixOrRecord) {
  const raw =
    typeof prefixOrRecord === "object" && prefixOrRecord !== null
      ? prefixOrRecord.prefix || prefixOrRecord.id || ""
      : prefixOrRecord || "";
  const cleaned = String(raw)
    .trim()
    .replace(/^tok_/, "")
    .replace(/^pvep_/, "")
    .split("_")[0];
  if (!cleaned) return "pvep_••••••••_…";
  return `pvep_${cleaned}_…`;
}

/**
 * Builds a copy-ready 1-command `pve-panel mcp setup` hint using the current panel origin
 * and an environment-variable reference (`PVE_MCP_TOKEN`, never a plaintext secret).
 */
export function buildMcpSetupCliHint({ origin = "", scope = "operator", target = "claude-code" } = {}) {
  const safeTarget = String(target || "claude-code")
    .trim()
    .replace(/[^a-z0-9-]/gi, "") || "claude-code";
  const safeScope = MCP_SCOPES.includes(String(scope || "").toLowerCase())
    ? String(scope).toLowerCase()
    : "operator";
  const rawOrigin =
    String(origin || "").trim() ||
    (typeof window !== "undefined" && window.location ? window.location.origin : "");
  const cleanOrigin = rawOrigin.replace(/\/+$/, "");
  const endpointUrl = cleanOrigin ? `${cleanOrigin}/mcp` : "/mcp";
  const roFlag = safeScope === "read" ? " --read-only" : "";
  return `pve-panel mcp setup ${safeTarget} --transport http --url ${endpointUrl}${roFlag} --print`;
}

/**
 * Pure validator for Create MCP API Key form inputs.
 */
export function validateMcpTokenFormInput({
  name = "",
  scope = "operator",
  expiresDays = "",
  allowedClusters = "",
} = {}) {
  const errors = [];
  const trimmedName = String(name ?? "").trim();
  if (!trimmedName) {
    errors.push("Key name is required.");
  } else if (trimmedName.length > MAX_MCP_TOKEN_NAME_CHARS) {
    errors.push(`Key name must be at most ${MAX_MCP_TOKEN_NAME_CHARS} characters.`);
  } else {
    for (let i = 0; i < trimmedName.length; i++) {
      const code = trimmedName.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) {
        errors.push("Key name cannot contain control characters.");
        break;
      }
    }
  }

  const normScope = String(scope ?? "").trim().toLowerCase();
  if (!MCP_SCOPES.includes(normScope)) {
    errors.push(`Scope must be one of: ${MCP_SCOPES.join(", ")}.`);
  }

  let parsedExpiry = null;
  const rawExp = String(expiresDays ?? "").trim();
  if (rawExp !== "") {
    if (!/^\d+$/.test(rawExp)) {
      errors.push(`Expiry days must be a whole number between 1 and ${MAX_MCP_TOKEN_EXPIRY_DAYS}.`);
    } else {
      const num = Number.parseInt(rawExp, 10);
      if (!Number.isInteger(num) || num < 1 || num > MAX_MCP_TOKEN_EXPIRY_DAYS) {
        errors.push(`Expiry days must be between 1 and ${MAX_MCP_TOKEN_EXPIRY_DAYS}.`);
      } else {
        parsedExpiry = num;
      }
    }
  }

  const clustersList = [];
  const rawClusters = Array.isArray(allowedClusters)
    ? allowedClusters
    : String(allowedClusters ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

  for (const item of rawClusters) {
    const c = String(item ?? "").trim();
    if (!c) continue;
    if (!CLUSTER_ID_RE.test(c)) {
      errors.push(`Invalid cluster ID '${c}': use 1-32 alphanumeric, '-' or '_' characters.`);
      break;
    }
    if (!clustersList.includes(c)) {
      clustersList.push(c);
    }
  }

  const payload = {
    name: trimmedName,
    scope: normScope,
    allowed_clusters: clustersList,
  };
  if (parsedExpiry !== null) {
    payload.expires_days = parsedExpiry;
  }

  return {
    valid: errors.length === 0,
    errors,
    payload,
  };
}

function scopeBadgeVariant(scope) {
  if (scope === "admin") return "warn";
  if (scope === "operator") return "info";
  return "ok";
}

function formatIsoShort(iso) {
  if (!iso) return "—";
  const s = String(iso);
  if (s.length >= 19 && s.includes("T")) {
    return s.slice(0, 19).replace("T", " ") + "Z";
  }
  return s;
}

async function copyText(text) {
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

/**
 * Displays a newly generated MCP API key (`pvep_<id8>_<secret43>`) ONCE and scrubs all
 * secret text from DOM nodes and closure references immediately upon modal close.
 */
export function openOneTimeMcpTokenModal(createdData) {
  let tokenValue = String(createdData?.token || "");
  let bearerHeader = tokenValue ? `Authorization: Bearer ${tokenValue}` : "";
  let tokenBox = null;
  let bearerBox = null;
  const setupCmd = buildMcpSetupCliHint({
    origin: typeof window !== "undefined" && window.location ? window.location.origin : "",
    scope: createdData?.scope || "operator",
  });

  return openModal({
    title: "MCP API Key Created — Copy Secret Now",
    subtitle: `ID: ${createdData?.id || "—"} · Scope: ${createdData?.scope || "operator"}`,
    width: 640,
    closeOnBackdrop: false,
    onClose: () => {
      if (tokenBox) tokenBox.textContent = "";
      if (bearerBox) bearerBox.textContent = "";
      tokenValue = "";
      bearerHeader = "";
      if (createdData && typeof createdData === "object") {
        createdData.token = "";
      }
    },
    renderBody: (bodyEl) => {
      tokenBox = el("div", {
        className: "secret-copy-box mono",
        dataset: { mcpOneTimeSecret: "1" },
        text: tokenValue,
      });
      bearerBox = el("div", {
        className: "secret-copy-box mono",
        dataset: { mcpOneTimeBearer: "1" },
        text: bearerHeader,
      });
      const setupBox = el("div", {
        className: "secret-copy-box mono",
        text: setupCmd,
      });

      bodyEl.append(
        el("div", {
          className: "notice warn",
          text: "IMPORTANT: This MCP Bearer token is shown ONLY ONCE and only its SHA-256 hash is stored on disk. Export it as PVE_PANEL_MCP_TOKEN in your agent environment now.",
        }),
        el(
          "div",
          { className: "field", style: { marginBottom: "10px" } },
          el("label", { text: "One-Time MCP Bearer Token (PVE_PANEL_MCP_TOKEN)" }),
          tokenBox
        ),
        el(
          "div",
          { className: "field", style: { marginBottom: "10px" } },
          el("label", { text: "HTTP Authorization Header" }),
          bearerBox
        ),
        el(
          "div",
          { className: "field" },
          el("label", { text: "1-Command Client Setup Preview (No Plaintext Secret Written)" }),
          setupBox
        )
      );
    },
    actions: [
      {
        label: "Copy Token",
        variant: "primary",
        onClick: async () => {
          const ok = await copyText(tokenValue);
          showToast(
            ok ? "MCP token copied to clipboard" : "Copy failed — select manually",
            ok ? "ok" : "warn"
          );
        },
      },
      {
        label: "Copy Bearer Header",
        variant: "secondary",
        onClick: async () => {
          const ok = await copyText(bearerHeader);
          showToast(
            ok ? "Authorization header copied" : "Copy failed — select manually",
            ok ? "ok" : "warn"
          );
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

/**
 * Opens the Create MCP API Key modal form (`POST /api/mcp/tokens`).
 */
export function openCreateMcpTokenModal({ onCreated = null } = {}) {
  const knownClusters = (getState().clusters || []).map((c) => c.id).filter(Boolean);

  let errorEl = null;
  let nameInput = null;
  let scopeSelect = null;
  let adminWarnEl = null;
  let expiryInput = null;
  let clustersInput = null;

  return openModal({
    title: "Create MCP Agent API Key",
    subtitle: "Generate a scoped Bearer token for AI agents connecting to /mcp",
    width: 560,
    renderBody: (bodyEl) => {
      bodyEl.dataset.mcpCreateModal = "1";

      errorEl = el("div", {
        className: "notice error",
        role: "alert",
        hidden: true,
      });

      nameInput = el("input", {
        id: "mcp-token-name",
        name: "name",
        type: "text",
        maxLength: MAX_MCP_TOKEN_NAME_CHARS,
        placeholder: "claude-code-prod",
        required: true,
      });

      scopeSelect = el(
        "select",
        {
          id: "mcp-token-scope",
          name: "scope",
          onChange: () => {
            if (adminWarnEl) {
              adminWarnEl.hidden = scopeSelect.value !== "admin";
            }
          },
        },
        el("option", { value: "read", text: "read — Inventory, Advisor, Topology, Packet Tracer, IaC" }),
        el("option", {
          value: "operator",
          text: "operator — Day-2 Lifecycle, Snapshots, Backups, Provisioning (dry-run gated)",
          selected: true,
        }),
        el("option", {
          value: "admin",
          text: "admin — Full Control (Delete, Firewall, Network, QGA Exec, Remote Migrate)",
        })
      );

      adminWarnEl = el("div", {
        className: "notice warn",
        hidden: true,
        text: "Admin scope allows destructive deletions, firewall/network changes, QGA exec, and cross-cluster migration (still gated by dry_run + HMAC confirm_token).",
      });

      expiryInput = el("input", {
        id: "mcp-token-expiry",
        name: "expires_days",
        type: "number",
        min: "1",
        max: String(MAX_MCP_TOKEN_EXPIRY_DAYS),
        step: "1",
        placeholder: "Blank = never expires (e.g. 90)",
      });

      clustersInput = el("input", {
        id: "mcp-token-clusters",
        name: "allowed_clusters",
        type: "text",
        className: "mono",
        placeholder: knownClusters.length
          ? `Blank = all (${knownClusters.join(", ")})`
          : "Blank = all clusters",
      });

      bodyEl.append(
        errorEl,
        el(
          "div",
          { className: "field", style: { marginBottom: "10px" } },
          el("label", { htmlFor: "mcp-token-name", text: "Key Name" }),
          nameInput
        ),
        el(
          "div",
          { className: "field", style: { marginBottom: "10px" } },
          el("label", { htmlFor: "mcp-token-scope", text: "Permission Scope" }),
          scopeSelect
        ),
        adminWarnEl,
        el(
          "div",
          { className: "settings-form-grid settings-form-grid-2", style: { marginTop: "10px" } },
          el(
            "div",
            { className: "field" },
            el("label", { htmlFor: "mcp-token-expiry", text: "Expires After (Days, Optional)" }),
            expiryInput
          ),
          el(
            "div",
            { className: "field" },
            el("label", { htmlFor: "mcp-token-clusters", text: "Allowed Clusters (Comma-Separated)" }),
            clustersInput
          )
        )
      );
    },
    actions: [
      { label: "Cancel", variant: "secondary", onClick: (m) => m.close() },
      {
        label: "Generate MCP Key",
        variant: "primary",
        onClick: async (m, btn) => {
          const check = validateMcpTokenFormInput({
            name: nameInput?.value || "",
            scope: scopeSelect?.value || "operator",
            expiresDays: expiryInput?.value || "",
            allowedClusters: clustersInput?.value || "",
          });
          if (!check.valid) {
            if (errorEl) {
              errorEl.textContent = check.errors.join(" ");
              errorEl.hidden = false;
            }
            return;
          }
          if (errorEl) {
            errorEl.hidden = true;
            errorEl.textContent = "";
          }
          btn.disabled = true;
          try {
            const res = await apiPost("/api/mcp/tokens", check.payload);
            const created = res?.data || res;
            showToast(`MCP key '${created?.name || check.payload.name}' created`, "ok");
            m.close();
            if (typeof onCreated === "function") {
              await onCreated(created);
            }
            openOneTimeMcpTokenModal(created);
          } catch (err) {
            if (errorEl) {
              errorEl.textContent = err?.message || "Failed to create MCP API key";
              errorEl.hidden = false;
            }
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

async function confirmAndRevokeMcpToken(row, onDone) {
  if (!row || row.revoked) return;
  const ok = await confirmModal({
    title: `Revoke MCP API Key '${row.name}'`,
    message: `Immediately revoke key ${row.id} (${formatMcpTokenPrefix(row)}, scope=${row.scope})? Any AI agent using this Bearer token on /mcp will be rejected with HTTP 401.`,
    confirmLabel: "Revoke Key",
    danger: true,
  });
  if (!ok) return;
  try {
    await apiDelete(`/api/mcp/tokens/${enc(row.id)}`);
    showToast(`MCP API key '${row.name}' revoked`, "ok");
    if (typeof onDone === "function") {
      await onDone();
    }
  } catch (err) {
    showToast(err?.message || "Failed to revoke MCP key", "err");
  }
}

/**
 * Renders a full-width DataTable for MCP API keys (used in Datacenter -> Access Control -> MCP Keys).
 */
export function renderMcpTokensTable(tokens, { onRefresh } = {}) {
  const rows = Array.isArray(tokens) ? tokens : [];
  const origin = typeof window !== "undefined" && window.location ? window.location.origin : "";
  const setupHint = buildMcpSetupCliHint({ origin, scope: "operator" });

  const table = createDataTable({
    rows,
    rowKey: (t) => t.id,
    selectable: true,
    searchPlaceholder: "Filter MCP API keys...",
    defaultSort: { key: "created_at", dir: "desc" },
    toolbarActions: [
      {
        label: "+ Create MCP Key",
        variant: "primary",
        onClick: () => openCreateMcpTokenModal({ onCreated: () => onRefresh?.(true) }),
      },
      {
        label: "Revoke",
        variant: "danger",
        requiresSelection: true,
        isDisabled: (sel) => sel.length !== 1 || Boolean(sel[0]?.revoked),
        onClick: async (sel) => {
          if (sel[0]) {
            await confirmAndRevokeMcpToken(sel[0], () => onRefresh?.(true));
          }
        },
      },
    ],
    columns: [
      { key: "id", label: "Key ID", mono: true },
      { key: "name", label: "Name" },
      {
        key: "prefix",
        label: "Prefix",
        mono: true,
        render: (t) => formatMcpTokenPrefix(t),
      },
      {
        key: "scope",
        label: "Scope",
        render: (t) => badge(t.scope || "read", scopeBadgeVariant(t.scope)),
      },
      {
        key: "allowed_clusters",
        label: "Clusters",
        mono: true,
        render: (t) =>
          Array.isArray(t.allowed_clusters) && t.allowed_clusters.length > 0
            ? t.allowed_clusters.join(", ")
            : "* (all)",
      },
      {
        key: "created_at",
        label: "Created",
        mono: true,
        render: (t) => formatIsoShort(t.created_at),
      },
      {
        key: "expires_at",
        label: "Expires",
        mono: true,
        render: (t) => (t.expires_at ? formatIsoShort(t.expires_at) : "Never"),
      },
      {
        key: "last_used_at",
        label: "Last Used",
        mono: true,
        render: (t) => (t.last_used_at ? formatIsoShort(t.last_used_at) : "Never"),
      },
      {
        key: "revoked",
        label: "Status",
        render: (t) => (t.revoked ? badge("Revoked", "err") : badge("Active", "ok")),
      },
    ],
  });

  return el(
    "div",
    { className: "mcp-tokens-panel", dataset: { mcpTokensPanel: "1" } },
    el(
      "div",
      { className: "notice", style: { marginBottom: "10px" } },
      el("span", { text: "Streamable HTTP endpoint: " }),
      el("code", { className: "mono", text: origin ? `${origin}/mcp` : "/mcp" }),
      el("span", { text: " · Strict Bearer auth (`Authorization: Bearer pvep_...`). CLI setup: " }),
      el("code", { className: "mono", text: setupHint })
    ),
    table.element
  );
}

/**
 * Mountable MCP Keys section controller (compact mode for Settings Modal).
 */
export function createMcpTokensSection({ compact = true } = {}) {
  let destroyed = false;
  let abortCtrl = null;
  let tokens = [];

  const summaryBadge = el("span", { className: "badge mono", text: "0 active" });
  const bodySlot = el("div", { className: "mcp-keys-compact-list" });
  const createBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary",
    dataset: { mcpCreateKey: "1" },
    text: "+ Create MCP Key",
    onClick: () => openCreateMcpTokenModal({ onCreated: () => refresh(true) }),
  });

  const section = el(
    "section",
    {
      className: "card settings-section",
      dataset: { settingsSection: "mcp-keys" },
    },
    el(
      "div",
      { className: "card-header" },
      el("h3", { className: "card-title", text: "MCP Agent API Keys (/mcp)" }),
      el("div", { className: "actions-row" }, summaryBadge, createBtn)
    ),
    bodySlot
  );

  function render() {
    clear(bodySlot);
    const activeCount = tokens.filter((t) => !t.revoked).length;
    summaryBadge.textContent = `${activeCount} active / ${tokens.length} total`;

    if (!compact) {
      bodySlot.appendChild(renderMcpTokensTable(tokens, { onRefresh: refresh }));
      return;
    }

    const origin = typeof window !== "undefined" && window.location ? window.location.origin : "";
    const hint = buildMcpSetupCliHint({ origin, scope: "operator" });

    if (tokens.length === 0) {
      bodySlot.appendChild(
        el("div", {
          className: "muted",
          text: "No MCP API keys yet. Create a scoped key (read / operator / admin) to connect Claude Code, Cursor, Codex, OpenCode, or Antigravity.",
        })
      );
    } else {
      for (const tok of tokens) {
        const clustersText =
          Array.isArray(tok.allowed_clusters) && tok.allowed_clusters.length > 0
            ? tok.allowed_clusters.join(",")
            : "*";
        const revokeBtn = el("button", {
          type: "button",
          className: "btn btn-sm btn-danger",
          text: tok.revoked ? "Revoked" : "Revoke",
          disabled: Boolean(tok.revoked),
          onClick: () => confirmAndRevokeMcpToken(tok, () => refresh(true)),
        });
        bodySlot.appendChild(
          el(
            "div",
            { className: "mcp-key-row", dataset: { mcpKeyId: tok.id } },
            el(
              "div",
              { className: "mcp-key-row-main" },
              el("strong", { text: tok.name }),
              el("span", { className: "mono muted", text: formatMcpTokenPrefix(tok) }),
              badge(tok.scope || "read", scopeBadgeVariant(tok.scope)),
              tok.revoked ? badge("Revoked", "err") : badge(`clusters: ${clustersText}`, "ok")
            ),
            revokeBtn
          )
        );
      }
    }

    bodySlot.appendChild(
      el(
        "div",
        { className: "settings-field-hint muted mono mcp-setup-hint" },
        el("span", { text: `Setup: ${hint}` })
      )
    );
  }

  async function refresh(force = false) {
    if (destroyed) return;
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    if (tokens.length === 0 && !compact) {
      clear(bodySlot);
      bodySlot.appendChild(skeletonTable({ rows: 3, cols: 6 }));
    }
    try {
      const res = await apiGetSwr("/api/mcp/tokens", {
        freshMs: 2000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          tokens = fresh?.data || [];
          render();
        },
      });
      if (destroyed) return;
      tokens = res?.data || [];
      render();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(bodySlot);
      bodySlot.appendChild(errorBanner(err?.message || "Failed to load MCP keys", () => refresh(true)));
    }
  }

  refresh(false);

  return {
    element: section,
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

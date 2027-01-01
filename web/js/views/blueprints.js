/**
 * Wave 3 (W3-4): Blueprint Studio, Multi-VM Stack Deployer & 4-Format CLI/IaC Exporter.
 *
 * - Pure Vanilla ES Module (zero build, zero /vendor imports, zero unguarded top-level DOM access
 *   so pure Node unit tests can import helpers directly).
 * - 100% XSS-safe pure DOM builders (no raw HTML string injection or unsafe DOM sinks).
 * - Integrates U6 What-If Placement & Capacity Simulator (`../ui/what-if.js`).
 */

import {
  apiDelete,
  apiGet,
  apiGetSwr,
  apiPost,
  isAbortError,
} from "../lib/api.js";
import {
  badge,
  clear,
  el,
  emptyState,
  errorBanner,
  formatBytes,
  skeletonBlock,
} from "../lib/dom.js";
import {
  getGuests,
  getNodes,
  getStorages,
  openTaskInDrawer,
  selectResource,
} from "../lib/store.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { createWhatIfSimulator, GIB_BYTES, MIB_BYTES } from "../ui/what-if.js";

export const REDACTED_PASSWORD_TOKEN = "<REDACTED_PASSWORD>";

export const IAC_EXPORT_TABS = [
  { id: "cli", label: "Proxmox CLI", lang: "bash", filename: "provision.sh" },
  { id: "terraform", label: "Terraform", lang: "hcl", filename: "main.tf" },
  { id: "ansible", label: "Ansible", lang: "yaml", filename: "playbook.yml" },
  { id: "cloud_init", label: "Cloud-Init YAML", lang: "yaml", filename: "cloud-init.yaml" },
];

const HOSTNAME_PREFIX_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,46}[a-zA-Z0-9])?$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// =============================================================================
// 1. Pure Helpers (Unit-Tested in Node via scripts/test-stage10-ux.mjs)
// =============================================================================

export function parseIpv4ToU32(raw) {
  const m = String(raw || "").trim().match(IPV4_RE);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return null;
  }
  return (((octets[0] << 24) >>> 0) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

export function u32ToIpv4(val) {
  const n = val >>> 0;
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

export function parseIpv4Cidr(raw) {
  const trimmed = String(raw || "").trim();
  const slash = trimmed.indexOf("/");
  if (slash <= 0) return null;
  const ipStr = trimmed.slice(0, slash).trim();
  const prefixStr = trimmed.slice(slash + 1).trim();
  if (!/^\d{1,2}$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 8 || prefix > 32) return null;
  const ipU32 = parseIpv4ToU32(ipStr);
  if (ipU32 === null) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipU32 & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { ip: ipStr, ipU32, prefix, mask, network, broadcast };
}

export function allocateSequentialCidrs(cidrStart, count = 1, gateway = "") {
  const n = Number(count) || 1;
  if (n < 1 || n > 32) {
    return { ok: false, error: "Instance count must be between 1 and 32.", ips: [] };
  }
  const parsed = parseIpv4Cidr(cidrStart);
  if (!parsed) {
    return {
      ok: false,
      error: "Start CIDR must be valid IPv4 CIDR notation (e.g. 192.168.10.210/24).",
      ips: [],
    };
  }
  if (parsed.prefix === 32 && n > 1) {
    return { ok: false, error: "Cannot allocate multiple sequential IPs from a /32 CIDR.", ips: [] };
  }
  let gwU32 = null;
  const gwTrimmed = String(gateway || "").trim();
  if (gwTrimmed) {
    gwU32 = parseIpv4ToU32(gwTrimmed);
    if (gwU32 === null) {
      return { ok: false, error: `Invalid IPv4 gateway '${gwTrimmed}'.`, ips: [] };
    }
  }
  const ips = [];
  for (let i = 0; i < n; i++) {
    const next = parsed.ipU32 + i;
    if (next > 0xffffffff) {
      return { ok: false, error: "IPv4 address space overflow.", ips: [] };
    }
    const nextU32 = next >>> 0;
    if (((nextU32 & parsed.mask) >>> 0) !== parsed.network) {
      return {
        ok: false,
        error: `Sequential IP allocation for ${n} guests exceeds /${parsed.prefix} subnet bounds.`,
        ips: [],
      };
    }
    if (parsed.prefix <= 30 && (nextU32 === parsed.network || nextU32 === parsed.broadcast)) {
      return {
        ok: false,
        error: `Allocated IP ${u32ToIpv4(nextU32)} hits network or broadcast address.`,
        ips: [],
      };
    }
    if (gwU32 !== null && nextU32 === gwU32) {
      return {
        ok: false,
        error: `Allocated IP ${u32ToIpv4(nextU32)} collides with gateway ${gwTrimmed}.`,
        ips: [],
      };
    }
    ips.push(`${u32ToIpv4(nextU32)}/${parsed.prefix}`);
  }
  return { ok: true, error: null, ips, gateway: gwTrimmed || null };
}

export function computeClientStackPreview({
  blueprint,
  count = null,
  startVmid = 100,
  usedVmids = [],
  hostnamePrefix = "",
  cidrStart = "",
  gateway = "",
  targetNode = "pve-01",
  storage = "local-nvme",
  bridge = "vmbr0",
} = {}) {
  const tiers = Array.isArray(blueprint?.tiers) && blueprint.tiers.length > 0 ? blueprint.tiers : [];
  if (tiers.length === 0) {
    return { ok: false, error: "Select a blueprint with at least one tier.", instances: [], aggregate: null };
  }
  const defaultCount = tiers.reduce((acc, t) => acc + Math.max(1, Number(t.default_count) || 1), 0);
  const desiredCount = Math.max(1, Math.min(32, Number(count) || defaultCount));

  const expanded = [];
  if (tiers.length === 1) {
    for (let i = 0; i < desiredCount; i++) expanded.push(tiers[0]);
  } else if (count === null || count === undefined) {
    for (const t of tiers) {
      const c = Math.max(1, Number(t.default_count) || 1);
      for (let i = 0; i < c; i++) expanded.push(t);
    }
  } else {
    expanded.push(tiers[0]);
    const secondary = tiers.slice(1);
    for (let i = 0; i < desiredCount - 1; i++) {
      expanded.push(secondary[i % secondary.length]);
    }
  }

  const pfx = String(hostnamePrefix || blueprint?.hostname_prefix || "node").trim().toLowerCase();
  if (!HOSTNAME_PREFIX_RE.test(pfx)) {
    return {
      ok: false,
      error: "Hostname prefix must be 1–48 chars of letters, digits, and interior hyphens.",
      instances: [],
      aggregate: null,
    };
  }

  const usedSet = new Set((usedVmids || []).map((v) => Number(v)));
  const vmids = [];
  let cand = Math.max(100, Number(startVmid) || 100);
  while (vmids.length < expanded.length && cand <= 999999999) {
    if (!usedSet.has(cand)) vmids.push(cand);
    cand += 1;
  }

  let cidrIps = null;
  if (String(cidrStart || "").trim()) {
    const cidrRes = allocateSequentialCidrs(cidrStart, expanded.length, gateway);
    if (!cidrRes.ok) {
      return { ok: false, error: cidrRes.error, instances: [], aggregate: null };
    }
    cidrIps = cidrRes.ips;
  }

  const useSuffix = expanded.length > 1 || blueprint?.kind === "stack";
  let totalCores = 0;
  let totalMemoryMib = 0;
  let totalDiskGib = 0;
  const instances = expanded.map((t, idx) => {
    const cores = Math.max(1, Number(t.cores) || 2);
    const sockets = Math.max(1, Number(t.sockets) || 1);
    const mem = Math.max(16, Number(t.memory_mib) || 2048);
    const disk = Math.max(1, Number(t.disk_gib) || 32);
    totalCores += cores * sockets;
    totalMemoryMib += mem;
    totalDiskGib += disk;
    return {
      index: idx + 1,
      vmid: vmids[idx],
      hostname: useSuffix ? `${pfx}-${idx + 1}` : pfx,
      role: t.role || t.guest_type || "node",
      label: t.label || t.role || "Guest",
      guest_type: t.guest_type || "qemu",
      target_node: targetNode,
      storage,
      bridge,
      ip_cidr: cidrIps ? cidrIps[idx] : null,
      gateway: cidrIps && String(gateway || "").trim() ? String(gateway).trim() : null,
      cores,
      sockets,
      memory_mib: mem,
      disk_gib: disk,
    };
  });

  return {
    ok: true,
    error: null,
    instances,
    aggregate: {
      instance_count: instances.length,
      total_cores: totalCores,
      total_memory_mib: totalMemoryMib,
      total_memory_bytes: totalMemoryMib * MIB_BYTES,
      total_disk_gib: totalDiskGib,
      total_disk_bytes: totalDiskGib * GIB_BYTES,
    },
  };
}

export function validateBlueprintFormClient({
  title = "",
  guestType = "qemu",
  hostnamePrefix = "node",
  cores = 2,
  memoryMib = 2048,
  diskGib = 32,
} = {}) {
  const cleanTitle = String(title || "").trim();
  if (!cleanTitle || cleanTitle.length > 120) {
    return "Blueprint title is required (1–120 characters).";
  }
  if (guestType !== "qemu" && guestType !== "lxc") {
    return "Guest type must be QEMU VM or LXC Container.";
  }
  const cleanPfx = String(hostnamePrefix || "").trim();
  if (!HOSTNAME_PREFIX_RE.test(cleanPfx)) {
    return "Hostname prefix must be 1–48 ASCII letters, digits, or interior hyphens.";
  }
  if (!(Number(cores) >= 1 && Number(cores) <= 256)) {
    return "CPU cores must be between 1 and 256.";
  }
  if (!(Number(memoryMib) >= 16 && Number(memoryMib) <= 4194304)) {
    return "Memory must be between 16 MiB and 4,194,304 MiB.";
  }
  if (!(Number(diskGib) >= 1 && Number(diskGib) <= 65536)) {
    return "Disk size must be between 1 GiB and 65,536 GiB.";
  }
  return "";
}

export function redactIacSnippetClient(code, revealSecrets = false) {
  // Proxmox API tokens, session tickets, cookies, otpauth URIs, URL credentials & PEM keys
  // are ALWAYS redacted even when revealSecrets === true.
  let out = String(code || "")
    .replace(/PVEAPIToken=[^\s,;'"`&]+/gi, "PVEAPIToken=[REDACTED]")
    .replace(/PVEAuthCookie=[^\s,;'"`&]+/gi, "PVEAuthCookie=[REDACTED]")
    .replace(/CSRFPreventionToken[:=]\s*[^\s,;'"`&]+/gi, "CSRFPreventionToken=[REDACTED]")
    .replace(/vncticket=[^\s,;'"`&]+/gi, "vncticket=[REDACTED]")
    .replace(/PVE(?:VNC|SPICE)?:[^\s,;'"`&]+/g, "PVE:[REDACTED]")
    .replace(/otpauth:\/\/[^\s,;'"`<>)]+/gi, "otpauth://[REDACTED]")
    .replace(/:\/\/[^\s/?#"'<>]+@/g, "://[REDACTED]@")
    .replace(
      /([A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=)[^\s,;'"`&)>}\]]{6,}/g,
      "$1[REDACTED]"
    )
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      "[REDACTED PEM PRIVATE KEY]"
    );
  if (revealSecrets) return out;
  return out
    .replace(/(--(?:ci)?password\s+)(?:'[^']*'|"[^"]*"|\S+)/g, `$1'${REDACTED_PASSWORD_TOKEN}'`)
    .replace(/((?:ci)?password\s*[:=]\s*)(?:"[^"]*"|'[^']*')/g, `$1"${REDACTED_PASSWORD_TOKEN}"`);
}

const TOKEN_RE =
  /(<REDACTED_PASSWORD>|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\$\{[^}]+\}|\{\{[^}]+\}\}|--[a-zA-Z0-9_-]+|\b(?:qm|pct|create|set|terraform|required_providers|provider|variable|resource|proxmox_virtual_environment_vm|proxmox_virtual_environment_container|community\.general\.proxmox_kvm|community\.general\.proxmox|hosts|vars|tasks|true|false)\b|\b\d+(?:\.\d+)?\b)/g;

/**
 * Pure XSS-safe syntax tokenizer returning `[{ type, text }]` per line.
 * Never outputs HTML markup; callers MUST render tokens using `.textContent`.
 */
export function tokenizeIacLine(line, lang = "yaml") {
  const text = String(line ?? "");
  const trimmed = text.trimStart();
  if (trimmed.startsWith("#")) {
    return [{ type: "comment", text }];
  }
  if (trimmed === "---") {
    return [{ type: "keyword", text }];
  }

  const tokens = [];
  let body = text;
  let trailingComment = "";
  // Split unquoted trailing comment (# ...)
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble && (i === 0 || text[i - 1] === " ")) {
      body = text.slice(0, i);
      trailingComment = text.slice(i);
      break;
    }
  }

  // Highlight leading YAML/HCL key before ':' or '='
  let cursor = 0;
  if (lang === "yaml") {
    const keyMatch = body.match(/^(\s*(?:-\s+)?)([a-zA-Z0-9_.-]+)(:)/);
    if (keyMatch) {
      if (keyMatch[1]) tokens.push({ type: "plain", text: keyMatch[1] });
      tokens.push({ type: "key", text: keyMatch[2] });
      tokens.push({ type: "plain", text: keyMatch[3] });
      cursor = keyMatch[0].length;
    }
  } else if (lang === "hcl") {
    const keyMatch = body.match(/^(\s*)([a-zA-Z_][a-zA-Z0-9_-]*)(\s*=\s*)/);
    if (keyMatch) {
      if (keyMatch[1]) tokens.push({ type: "plain", text: keyMatch[1] });
      tokens.push({ type: "key", text: keyMatch[2] });
      tokens.push({ type: "plain", text: keyMatch[3] });
      cursor = keyMatch[0].length;
    }
  }

  const rest = body.slice(cursor);
  TOKEN_RE.lastIndex = 0;
  let last = 0;
  let m;
  while ((m = TOKEN_RE.exec(rest)) !== null) {
    if (m.index > last) {
      tokens.push({ type: "plain", text: rest.slice(last, m.index) });
    }
    const val = m[0];
    let type = "plain";
    if (val === REDACTED_PASSWORD_TOKEN || val.includes(REDACTED_PASSWORD_TOKEN)) {
      type = "redacted";
    } else if (val.startsWith("--")) {
      type = "flag";
    } else if (val.startsWith("${") || val.startsWith("{{")) {
      type = "variable";
    } else if (val.startsWith('"') || val.startsWith("'")) {
      type = val.includes(REDACTED_PASSWORD_TOKEN) ? "redacted" : "string";
    } else if (/^\d/.test(val)) {
      type = "number";
    } else {
      type = "keyword";
    }
    tokens.push({ type, text: val });
    last = m.index + val.length;
  }
  if (last < rest.length) {
    tokens.push({ type: "plain", text: rest.slice(last) });
  }
  if (trailingComment) {
    tokens.push({ type: "comment", text: trailingComment });
  }
  return tokens;
}

export function tokenizeIacCode(code, lang = "yaml") {
  return String(code || "")
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => tokenizeIacLine(line, lang));
}

// =============================================================================
// 2. Clipboard & Highlighted Code DOM Builder (100% XSS-Safe)
// =============================================================================

async function copyCodeToClipboard(text) {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall back to hidden textarea below
    }
  }
  if (typeof document === "undefined") return false;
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

function renderHighlightedCodePre(preEl, code, lang) {
  clear(preEl);
  const codeNode = el("code", { className: "iac-code-inner" });
  const lines = tokenizeIacCode(code, lang);
  lines.forEach((lineTokens, idx) => {
    const row = el("span", { className: "iac-code-line" });
    row.appendChild(el("span", { className: "iac-line-num", text: String(idx + 1) }));
    const contentSpan = el("span", { className: "iac-line-content" });
    for (const tok of lineTokens) {
      if (tok.type === "plain") {
        contentSpan.appendChild(document.createTextNode(tok.text));
      } else {
        contentSpan.appendChild(
          el("span", { className: `iac-tok-${tok.type}`, text: tok.text })
        );
      }
    }
    row.appendChild(contentSpan);
    codeNode.appendChild(row);
    if (idx + 1 < lines.length) {
      codeNode.appendChild(document.createTextNode("\n"));
    }
  });
  preEl.appendChild(codeNode);
}

// =============================================================================
// 3. 4-Tab CLI / IaC Code Exporter Modal (Guests & Blueprints)
// =============================================================================

export function openIacExporterModal({ guest = null, blueprint = null, defaultFormat = "cli" } = {}) {
  const isGuest = Boolean(guest);
  const targetTitle = isGuest
    ? `${guest.type === "qemu" ? "VM" : "CT"} ${guest.vmid} (${guest.name || guest.id})`
    : blueprint?.title || blueprint?.id || "Blueprint";

  let activeTab = IAC_EXPORT_TABS.some((t) => t.id === defaultFormat) ? defaultFormat : "cli";
  let revealSecrets = false;
  let bundle = null;
  let abortCtrl = null;
  let copyTimer = null;
  let closed = false;

  openModal({
    title: `Export / IaC — ${targetTitle}`,
    subtitle: "Copy-ready Proxmox CLI, Terraform (bpg/proxmox), Ansible & Cloud-Init YAML",
    width: 860,
    className: "iac-exporter-modal",
    onClose: () => {
      closed = true;
      if (abortCtrl) abortCtrl.abort();
      if (copyTimer) clearTimeout(copyTimer);
    },
    renderBody: (bodyEl) => {
      const tabBar = el("div", {
        className: "iac-tabs",
        role: "tablist",
        "aria-label": "IaC export formats",
      });
      const tabBtns = new Map();

      const revealCheckbox = el("input", {
        type: "checkbox",
        name: "reveal_secrets",
        checked: false,
        dataset: { iacRevealToggle: "1" },
        onChange: (ev) => {
          revealSecrets = Boolean(ev.target.checked);
          loadExport();
        },
      });
      const copyBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        dataset: { iacCopy: "1" },
        text: "Copy Code",
        onClick: async () => {
          const text = bundle?.formats?.[activeTab] || "";
          if (!text) return;
          const ok = await copyCodeToClipboard(text);
          const tabMeta = IAC_EXPORT_TABS.find((t) => t.id === activeTab);
          if (ok) {
            copyBtn.textContent = "✓ Copied";
            showToast(`Copied ${tabMeta?.label || activeTab} snippet to clipboard`, "ok");
            if (copyTimer) clearTimeout(copyTimer);
            copyTimer = setTimeout(() => {
              if (!closed) copyBtn.textContent = "Copy Code";
            }, 1800);
          } else {
            showToast("Clipboard copy unavailable in this browser context", "warn");
          }
        },
      });

      const toolbar = el(
        "div",
        { className: "iac-modal-toolbar" },
        tabBar,
        el(
          "div",
          { className: "iac-toolbar-right" },
          el(
            "label",
            { className: "checkbox-inline iac-reveal-label" },
            revealCheckbox,
            el("span", { text: "Reveal secrets" })
          ),
          copyBtn
        )
      );

      const secretNotice = el("div", {
        className: "notice iac-secret-notice",
        dataset: { iacSecretNotice: "1" },
        text: "Secrets redacted by default (<REDACTED_PASSWORD>). PVE API tokens and session tickets are never included.",
      });
      const errorSlot = el("div");
      const codeWrap = el("div", { className: "iac-code-wrap" });
      const codePre = el("pre", {
        className: "iac-code-pre mono",
        dataset: { iacCode: "1", iacFormat: activeTab },
      });
      codeWrap.appendChild(codePre);

      for (const tab of IAC_EXPORT_TABS) {
        const btn = el("button", {
          type: "button",
          role: "tab",
          className: `btn btn-sm ${tab.id === activeTab ? "btn-primary" : "btn-secondary"}`,
          dataset: { iacTab: tab.id },
          "aria-selected": String(tab.id === activeTab),
          text: tab.label,
          onClick: () => {
            activeTab = tab.id;
            syncTabButtons();
            renderActiveCode();
          },
        });
        tabBtns.set(tab.id, btn);
        tabBar.appendChild(btn);
      }

      function syncTabButtons() {
        for (const [id, btn] of tabBtns.entries()) {
          const isAct = id === activeTab;
          btn.className = `btn btn-sm ${isAct ? "btn-primary" : "btn-secondary"}`;
          btn.setAttribute("aria-selected", String(isAct));
        }
      }

      function renderActiveCode() {
        if (!bundle) return;
        const tabMeta = IAC_EXPORT_TABS.find((t) => t.id === activeTab) || IAC_EXPORT_TABS[0];
        const code = bundle.formats?.[activeTab] || "";
        codePre.dataset.iacFormat = activeTab;
        codePre.dataset.iacRevealed = String(Boolean(bundle.secrets_revealed));
        renderHighlightedCodePre(codePre, code, tabMeta.lang);

        secretNotice.textContent = bundle.secret_notice || "";
        secretNotice.className = bundle.secrets_revealed
          ? "notice warn iac-secret-notice"
          : "notice iac-secret-notice";
      }

      async function loadExport() {
        if (abortCtrl) abortCtrl.abort();
        abortCtrl = new AbortController();
        clear(errorSlot);
        if (!bundle) {
          clear(codePre);
          codePre.appendChild(skeletonBlock({ lines: 6 }));
        }
        try {
          const url = isGuest
            ? `/api/export/guest/${encodeURIComponent(guest.node)}/${encodeURIComponent(guest.type)}/${guest.vmid}?reveal_secrets=${revealSecrets ? "true" : "false"}`
            : `/api/export/blueprint/${encodeURIComponent(blueprint.id)}?reveal_secrets=${revealSecrets ? "true" : "false"}`;
          const res = await apiGet(url, { signal: abortCtrl.signal });
          if (closed) return;
          bundle = res?.data || null;
          renderActiveCode();
        } catch (err) {
          if (isAbortError(err) || closed) return;
          clear(errorSlot);
          errorSlot.appendChild(errorBanner(`Export failed: ${err.message}`, () => loadExport()));
        }
      }

      bodyEl.append(toolbar, secretNotice, errorSlot, codeWrap);
      loadExport();
    },
    actions: [{ label: "Close", variant: "secondary" }],
  });
}

// =============================================================================
// 4. Save Existing Guest as Blueprint Modal (Capture)
// =============================================================================

export function openSaveAsBlueprintModal(initialGuest = null, { onSaved = null } = {}) {
  const allGuests = getGuests();
  let selectedGuest = initialGuest || allGuests[0] || null;
  if (!selectedGuest) {
    showToast("No existing guests available to capture as a blueprint.", "warn");
    return;
  }

  const defaultPrefix = String(selectedGuest.name || `${selectedGuest.type}-${selectedGuest.vmid}`)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40) || "guest";

  const form = {
    title: `${selectedGuest.name || selectedGuest.id} Blueprint`,
    category: "Captured Workloads",
    hostnamePrefix: defaultPrefix,
    tags: String(selectedGuest.tags || ""),
    description: `Captured from ${selectedGuest.type.toUpperCase()} ${selectedGuest.vmid} (${selectedGuest.name || selectedGuest.id}) on ${selectedGuest.node}`,
  };

  let errBanner;
  let titleInput;
  let prefixInput;
  let descInput;
  let tagsInput;
  let catSelect;

  openModal({
    title: "Save Guest as Reusable Blueprint",
    subtitle: "Parameterizes storage, bridge & MACs while scrubbing passwords and tokens",
    width: 580,
    renderBody: (bodyEl) => {
      errBanner = el("div", { className: "notice error", hidden: true });
      const stack = el("div", { className: "form-stack" });

      if (!initialGuest) {
        const guestSel = el("select", {
          name: "capture_guest",
          onChange: (ev) => {
            const g = allGuests.find((item) => item.id === ev.target.value);
            if (!g) return;
            selectedGuest = g;
            form.title = `${g.name || g.id} Blueprint`;
            form.hostnamePrefix =
              String(g.name || `${g.type}-${g.vmid}`)
                .toLowerCase()
                .replace(/[^a-z0-9-]+/g, "-")
                .replace(/^-+|-+$/g, "")
                .slice(0, 40) || "guest";
            form.tags = String(g.tags || "");
            form.description = `Captured from ${g.type.toUpperCase()} ${g.vmid} (${g.name || g.id}) on ${g.node}`;
            titleInput.value = form.title;
            prefixInput.value = form.hostnamePrefix;
            tagsInput.value = form.tags;
            descInput.value = form.description;
          },
        });
        for (const g of allGuests) {
          const opt = el("option", {
            value: g.id,
            text: `${g.type.toUpperCase()} ${g.vmid} — ${g.name || g.id} (${g.node})`,
          });
          if (g.id === selectedGuest.id) opt.selected = true;
          guestSel.appendChild(opt);
        }
        stack.appendChild(
          el("div", { className: "field" }, el("label", { text: "Source Guest" }), guestSel)
        );
      } else {
        stack.appendChild(
          el(
            "div",
            { className: "bp-capture-source" },
            badge(selectedGuest.type.toUpperCase(), "info"),
            el("strong", {
              text: `${selectedGuest.vmid} (${selectedGuest.name || selectedGuest.id})`,
            }),
            el("span", { className: "muted mono", text: `Node: ${selectedGuest.node}` })
          )
        );
      }

      titleInput = el("input", {
        type: "text",
        name: "title",
        value: form.title,
        placeholder: "My Captured Workload Blueprint",
        onInput: (ev) => {
          form.title = ev.target.value;
        },
      });
      catSelect = el("select", {
        name: "category",
        onChange: (ev) => {
          form.category = ev.target.value;
        },
      });
      for (const cat of [
        "Captured Workloads",
        "Kubernetes & Clusters",
        "Containers & DevOps",
        "Microservices & Edge",
        "Databases",
        "Desktop & VDI",
        "Custom Workloads",
      ]) {
        const opt = el("option", { value: cat, text: cat });
        if (cat === form.category) opt.selected = true;
        catSelect.appendChild(opt);
      }
      prefixInput = el("input", {
        type: "text",
        name: "hostname_prefix",
        value: form.hostnamePrefix,
        placeholder: "app-node",
        onInput: (ev) => {
          form.hostnamePrefix = ev.target.value;
        },
      });
      tagsInput = el("input", {
        type: "text",
        name: "tags",
        value: form.tags,
        placeholder: "prod;web",
        onInput: (ev) => {
          form.tags = ev.target.value;
        },
      });
      descInput = el("textarea", {
        name: "description",
        rows: 3,
        value: form.description,
        onInput: (ev) => {
          form.description = ev.target.value;
        },
      });

      stack.append(
        errBanner,
        el("div", { className: "field" }, el("label", { text: "Blueprint Title *" }), titleInput),
        el(
          "div",
          { className: "sf-grid" },
          el("div", { className: "field" }, el("label", { text: "Category" }), catSelect),
          el("div", { className: "field" }, el("label", { text: "Hostname Prefix *" }), prefixInput)
        ),
        el("div", { className: "field" }, el("label", { text: "Tags (semicolon or comma separated)" }), tagsInput),
        el("div", { className: "field" }, el("label", { text: "Description" }), descInput),
        el("div", {
          className: "notice",
          text: "Security: cipassword, root passwords, API tokens, and MAC addresses are scrubbed automatically during capture.",
        })
      );
      bodyEl.appendChild(stack);
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: "Save Blueprint",
        variant: "primary",
        onClick: async (modal, btn) => {
          const title = form.title.trim();
          const pfx = form.hostnamePrefix.trim();
          if (!title) {
            errBanner.textContent = "Blueprint title is required.";
            errBanner.hidden = false;
            return;
          }
          if (!HOSTNAME_PREFIX_RE.test(pfx)) {
            errBanner.textContent =
              "Hostname prefix must be 1–48 ASCII letters, digits, or interior hyphens.";
            errBanner.hidden = false;
            return;
          }
          errBanner.hidden = true;
          btn.disabled = true;
          btn.textContent = "Capturing...";
          try {
            const tags = form.tags
              .split(/[;,]/)
              .map((s) => s.trim())
              .filter(Boolean);
            const res = await apiPost("/api/blueprints", {
              capture: {
                guest_type: selectedGuest.type,
                vmid: Number(selectedGuest.vmid),
                node: selectedGuest.node,
              },
              title,
              category: form.category,
              hostname_prefix: pfx,
              description: form.description.trim(),
              tags,
            });
            showToast(`Saved blueprint "${title}" to Blueprint Studio`, "ok");
            modal.close();
            if (typeof onSaved === "function") {
              onSaved(res?.data);
            }
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            btn.disabled = false;
            btn.textContent = "Save Blueprint";
          }
        },
      },
    ],
  });
}

// =============================================================================
// 5. Create Custom / Clone Blueprint Modal
// =============================================================================

export function openCustomBlueprintModal({ cloneFrom = null, onSaved = null } = {}) {
  const isClone = Boolean(cloneFrom);
  const firstTier = cloneFrom?.tiers?.[0] || {};
  const form = {
    title: isClone ? `${cloneFrom.title} (Custom)` : "",
    category: cloneFrom?.category || "Custom Workloads",
    guestType: firstTier.guest_type || "qemu",
    hostnamePrefix: cloneFrom?.hostname_prefix || "app-node",
    cores: Number(firstTier.cores) || 2,
    memoryMib: Number(firstTier.memory_mib) || 4096,
    diskGib: Number(firstTier.disk_gib) || 32,
    ostype: firstTier.ostype || "l26",
    tags: Array.isArray(cloneFrom?.tags) ? cloneFrom.tags.join(";") : "custom",
    description: isClone ? cloneFrom.description || "" : "Reusable custom Proxmox provisioning blueprint.",
  };

  let errBanner;

  openModal({
    title: isClone ? `Clone Blueprint — ${cloneFrom.title}` : "Create Custom Blueprint",
    subtitle: isClone
      ? "Save an editable custom copy of this blueprint"
      : "Define a reusable parameterized QEMU VM or LXC Container template",
    width: 580,
    renderBody: (bodyEl) => {
      errBanner = el("div", { className: "notice error", hidden: true });
      const stack = el("div", { className: "form-stack" });

      const typeSel = el("select", {
        name: "guest_type",
        disabled: isClone,
        onChange: (ev) => {
          form.guestType = ev.target.value;
          form.ostype = form.guestType === "qemu" ? "l26" : "debian";
        },
      });
      for (const [val, lbl] of [
        ["qemu", "QEMU Virtual Machine"],
        ["lxc", "LXC Container"],
      ]) {
        const o = el("option", { value: val, text: lbl });
        if (val === form.guestType) o.selected = true;
        typeSel.appendChild(o);
      }

      stack.append(
        errBanner,
        el(
          "div",
          { className: "field" },
          el("label", { text: "Blueprint Title *" }),
          el("input", {
            type: "text",
            name: "title",
            value: form.title,
            placeholder: "e.g. Debian 12 Backend API Host",
            onInput: (ev) => {
              form.title = ev.target.value;
            },
          })
        ),
        el(
          "div",
          { className: "sf-grid" },
          el("div", { className: "field" }, el("label", { text: "Guest Type" }), typeSel),
          el(
            "div",
            { className: "field" },
            el("label", { text: "Hostname Prefix *" }),
            el("input", {
              type: "text",
              name: "hostname_prefix",
              value: form.hostnamePrefix,
              onInput: (ev) => {
                form.hostnamePrefix = ev.target.value;
              },
            })
          )
        ),
        !isClone
          ? el(
              "div",
              { className: "sf-grid" },
              el(
                "div",
                { className: "field" },
                el("label", { text: "vCPU Cores" }),
                el("input", {
                  type: "number",
                  name: "cores",
                  min: 1,
                  max: 256,
                  value: form.cores,
                  onInput: (ev) => {
                    form.cores = Number(ev.target.value);
                  },
                })
              ),
              el(
                "div",
                { className: "field" },
                el("label", { text: "Memory (MiB)" }),
                el("input", {
                  type: "number",
                  name: "memory_mib",
                  min: 64,
                  max: 4194304,
                  value: form.memoryMib,
                  onInput: (ev) => {
                    form.memoryMib = Number(ev.target.value);
                  },
                })
              ),
              el(
                "div",
                { className: "field" },
                el("label", { text: "Disk Size (GiB)" }),
                el("input", {
                  type: "number",
                  name: "disk_gib",
                  min: 1,
                  max: 65536,
                  value: form.diskGib,
                  onInput: (ev) => {
                    form.diskGib = Number(ev.target.value);
                  },
                })
              )
            )
          : null,
        el(
          "div",
          { className: "field" },
          el("label", { text: "Tags (semicolon separated)" }),
          el("input", {
            type: "text",
            name: "tags",
            value: form.tags,
            onInput: (ev) => {
              form.tags = ev.target.value;
            },
          })
        ),
        el(
          "div",
          { className: "field" },
          el("label", { text: "Description" }),
          el("textarea", {
            name: "description",
            rows: 3,
            value: form.description,
            onInput: (ev) => {
              form.description = ev.target.value;
            },
          })
        )
      );
      bodyEl.appendChild(stack);
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: isClone ? "Clone Blueprint" : "Create Blueprint",
        variant: "primary",
        onClick: async (modal, btn) => {
          const valErr = validateBlueprintFormClient(form);
          if (valErr) {
            errBanner.textContent = valErr;
            errBanner.hidden = false;
            return;
          }
          errBanner.hidden = true;
          btn.disabled = true;
          btn.textContent = "Saving...";
          try {
            const tags = form.tags
              .split(/[;,]/)
              .map((s) => s.trim())
              .filter(Boolean);
            let payload;
            if (isClone) {
              payload = {
                clone_from_id: cloneFrom.id,
                title: form.title.trim(),
                category: form.category,
                hostname_prefix: form.hostnamePrefix.trim(),
                description: form.description.trim(),
                tags,
              };
            } else {
              const isQemu = form.guestType === "qemu";
              payload = {
                title: form.title.trim(),
                category: form.category,
                hostname_prefix: form.hostnamePrefix.trim(),
                description: form.description.trim(),
                tags,
                tiers: [
                  {
                    role: isQemu ? "vm" : "ct",
                    label: form.title.trim(),
                    guest_type: form.guestType,
                    default_count: 1,
                    hostname_prefix: form.hostnamePrefix.trim(),
                    cores: Number(form.cores),
                    sockets: 1,
                    memory_mib: Number(form.memoryMib),
                    swap_mib: isQemu ? null : 512,
                    disk_gib: Number(form.diskGib),
                    ostype: form.ostype,
                    cpu: isQemu ? "x86-64-v2-AES" : null,
                    scsihw: isQemu ? "virtio-scsi-single" : null,
                    agent: isQemu ? "enabled=1,fstrim_cloned_disks=1" : null,
                    ostemplate: isQemu
                      ? null
                      : "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
                    arch: isQemu ? null : "amd64",
                    unprivileged: isQemu ? null : true,
                    features: isQemu ? null : "nesting=1",
                    disks: isQemu
                      ? {
                          scsi0: `{{storage}}:${Number(form.diskGib)},discard=on,iothread=1,ssd=1`,
                          ide2: "{{storage}}:cloudinit,media=cdrom",
                        }
                      : { rootfs: `{{storage}}:${Number(form.diskGib)}` },
                    nets: isQemu
                      ? { net0: "virtio,bridge={{bridge}},firewall=1" }
                      : { net0: "name=eth0,bridge={{bridge}},ip=dhcp,firewall=1" },
                    ciuser: isQemu ? "ubuntu" : "root",
                    has_cipassword: true,
                    ipconfig0: isQemu ? "ip=dhcp" : null,
                    onboot: true,
                    tags: tags.join(";"),
                  },
                ],
              };
            }
            const res = await apiPost("/api/blueprints", payload);
            showToast(`Saved blueprint "${form.title.trim()}"`, "ok");
            modal.close();
            if (typeof onSaved === "function") onSaved(res?.data);
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            btn.disabled = false;
            btn.textContent = isClone ? "Clone Blueprint" : "Create Blueprint";
          }
        },
      },
    ],
  });
}

// =============================================================================
// 6. Multi-Guest Stack Deployer Wizard (Sequential VMIDs/Hostnames/CIDR + U6 What-If)
// =============================================================================

export function openStackDeployerModal({
  blueprint = null,
  blueprintId = null,
  guest = null,
  onDeployed = null,
} = {}) {
  const nodes = getNodes();
  const guests = getGuests();
  const defaultNode =
    nodes.find((n) => n.node === "pve-02")?.node || nodes[0]?.node || "pve-01";

  let blueprintsList = blueprint ? [blueprint] : [];
  let activeBlueprint = blueprint || null;
  let sourceMode = guest ? "guest" : "blueprint";
  let selectedGuestId = guest?.id || guests[0]?.id || "";

  const cfg = {
    count: blueprint ? blueprint.tiers?.reduce((a, t) => a + Math.max(1, t.default_count || 1), 0) || 1 : 3,
    targetNode: defaultNode,
    storage: "local-nvme",
    bridge: "vmbr0",
    startVmid: "",
    hostnamePrefix: blueprint?.hostname_prefix || (guest?.name ? guest.name : "k3s-node"),
    ipMode: "dhcp", // dhcp | static
    cidrStart: "192.168.10.210/24",
    gateway: "192.168.10.1",
    vlanTag: "",
    startAfterCreate: false,
  };

  let latestPlan = null;
  let planAbort = null;
  let planTimer = null;
  let whatIf = null;
  let closed = false;

  openModal({
    title: "Multi-Guest Stack Deployer",
    subtitle:
      "Auto-allocates sequential VMIDs from /cluster/nextid, sequential hostnames & optional static CIDRs with What-If capacity preview",
    width: 860,
    className: "stack-deployer-modal",
    closeOnBackdrop: false,
    onClose: () => {
      closed = true;
      if (planAbort) planAbort.abort();
      if (planTimer) clearTimeout(planTimer);
      if (whatIf) {
        whatIf.destroy();
        whatIf = null;
      }
    },
    renderBody: (bodyEl, modal) => {
      const errorSlot = el("div", { className: "notice error", hidden: true });
      const formGrid = el("div", { className: "sf-grid bp-deploy-grid" });
      const previewHost = el("div", { className: "stack-plan-host" });
      const whatIfHost = el("div", { className: "wiz-whatif-host" });
      const resultSlot = el("div", { hidden: true });

      const sourceSel = el("select", {
        name: "stack_source",
        dataset: { stackField: "source" },
        onChange: (ev) => {
          const val = ev.target.value;
          if (val.startsWith("bp:")) {
            sourceMode = "blueprint";
            const id = val.slice(3);
            activeBlueprint = blueprintsList.find((b) => b.id === id) || null;
            if (activeBlueprint) {
              cfg.count = activeBlueprint.tiers.reduce(
                (a, t) => a + Math.max(1, Number(t.default_count) || 1),
                0
              );
              cfg.hostnamePrefix = activeBlueprint.hostname_prefix || "node";
              countInput.value = String(cfg.count);
              prefixInput.value = cfg.hostnamePrefix;
            }
          } else if (val.startsWith("guest:")) {
            sourceMode = "guest";
            selectedGuestId = val.slice(6);
            const g = guests.find((item) => item.id === selectedGuestId);
            if (g) {
              cfg.count = 1;
              cfg.hostnamePrefix =
                String(g.name || `${g.type}-${g.vmid}`)
                  .toLowerCase()
                  .replace(/[^a-z0-9-]+/g, "-")
                  .replace(/^-+|-+$/g, "")
                  .slice(0, 40) || "guest";
              countInput.value = String(cfg.count);
              prefixInput.value = cfg.hostnamePrefix;
            }
          }
          schedulePlanRefresh(true);
        },
      });

      const countInput = el("input", {
        type: "number",
        name: "count",
        min: 1,
        max: 32,
        value: cfg.count,
        dataset: { stackField: "count" },
        onInput: (ev) => {
          cfg.count = Math.max(1, Math.min(32, Number(ev.target.value) || 1));
          schedulePlanRefresh(false);
        },
      });

      const nodeSel = el("select", {
        name: "target_node",
        dataset: { stackField: "target_node" },
        onChange: (ev) => {
          cfg.targetNode = ev.target.value;
          syncStorageOptions();
          schedulePlanRefresh(true);
        },
      });
      for (const n of nodes) {
        const o = el("option", {
          value: n.node,
          text: `${n.node} (${n.status || "online"}, ${formatBytes(n.maxmem || 0)} RAM)`,
        });
        if (n.node === cfg.targetNode) o.selected = true;
        nodeSel.appendChild(o);
      }

      const storageSel = el("select", {
        name: "storage",
        dataset: { stackField: "storage" },
        onChange: (ev) => {
          cfg.storage = ev.target.value;
          schedulePlanRefresh(true);
        },
      });

      function syncStorageOptions() {
        const allSt = getStorages().filter(
          (s) =>
            (s.node === cfg.targetNode || s.shared) &&
            String(s.content || "")
              .split(",")
              .some((c) => c.trim() === "images" || c.trim() === "rootdir")
        );
        const unique = [];
        const seen = new Set();
        for (const s of allSt) {
          if (!seen.has(s.storage)) {
            seen.add(s.storage);
            unique.push(s);
          }
        }
        clear(storageSel);
        if (unique.length === 0) {
          storageSel.appendChild(el("option", { value: "local-nvme", text: "local-nvme" }));
          cfg.storage = "local-nvme";
          return;
        }
        if (!unique.some((s) => s.storage === cfg.storage)) {
          cfg.storage = unique[0].storage;
        }
        for (const s of unique) {
          const opt = el("option", {
            value: s.storage,
            text: `${s.storage} (${s.plugintype || "storage"}, ${formatBytes(Math.max(0, (s.maxdisk || 0) - (s.disk || 0)))} free)`,
          });
          if (s.storage === cfg.storage) opt.selected = true;
          storageSel.appendChild(opt);
        }
      }
      syncStorageOptions();

      const bridgeInput = el("input", {
        type: "text",
        name: "bridge",
        value: cfg.bridge,
        placeholder: "vmbr0",
        dataset: { stackField: "bridge" },
        onInput: (ev) => {
          cfg.bridge = ev.target.value.trim() || "vmbr0";
          schedulePlanRefresh(false);
        },
      });

      const prefixInput = el("input", {
        type: "text",
        name: "hostname_prefix",
        value: cfg.hostnamePrefix,
        placeholder: "k3s-node",
        dataset: { stackField: "hostname_prefix" },
        onInput: (ev) => {
          cfg.hostnamePrefix = ev.target.value;
          schedulePlanRefresh(false);
        },
      });

      const startVmidInput = el("input", {
        type: "number",
        name: "start_vmid",
        min: 100,
        max: 999999999,
        placeholder: "Auto (/cluster/nextid)",
        value: cfg.startVmid,
        dataset: { stackField: "start_vmid" },
        onInput: (ev) => {
          cfg.startVmid = ev.target.value;
          schedulePlanRefresh(false);
        },
      });

      const cidrFieldsWrap = el("div", { className: "sf-grid bp-cidr-row", hidden: true });
      const cidrInput = el("input", {
        type: "text",
        name: "cidr_start",
        value: cfg.cidrStart,
        placeholder: "192.168.10.210/24",
        dataset: { stackField: "cidr_start" },
        onInput: (ev) => {
          cfg.cidrStart = ev.target.value;
          schedulePlanRefresh(false);
        },
      });
      const gwInput = el("input", {
        type: "text",
        name: "gateway",
        value: cfg.gateway,
        placeholder: "192.168.10.1",
        dataset: { stackField: "gateway" },
        onInput: (ev) => {
          cfg.gateway = ev.target.value;
          schedulePlanRefresh(false);
        },
      });
      cidrFieldsWrap.append(
        el("div", { className: "field" }, el("label", { text: "Starting Static IPv4 CIDR" }), cidrInput),
        el("div", { className: "field" }, el("label", { text: "Gateway IPv4 (optional)" }), gwInput)
      );

      const ipModeSel = el("select", {
        name: "ip_mode",
        dataset: { stackField: "ip_mode" },
        onChange: (ev) => {
          cfg.ipMode = ev.target.value;
          cidrFieldsWrap.hidden = cfg.ipMode !== "static";
          schedulePlanRefresh(true);
        },
      });
      ipModeSel.append(
        el("option", { value: "dhcp", text: "DHCP (Automatic)", selected: true }),
        el("option", { value: "static", text: "Sequential Static IPv4 CIDR" })
      );

      const startCb = el("input", {
        type: "checkbox",
        checked: cfg.startAfterCreate,
        onChange: (ev) => {
          cfg.startAfterCreate = Boolean(ev.target.checked);
        },
      });

      formGrid.append(
        el("div", { className: "field bp-span-2" }, el("label", { text: "Blueprint or Captured Guest Source" }), sourceSel),
        el("div", { className: "field" }, el("label", { text: "Instances (Count)" }), countInput),
        el("div", { className: "field" }, el("label", { text: "Hostname Prefix" }), prefixInput),
        el("div", { className: "field" }, el("label", { text: "Target Node" }), nodeSel),
        el("div", { className: "field" }, el("label", { text: "Target Storage" }), storageSel),
        el("div", { className: "field" }, el("label", { text: "Network Bridge" }), bridgeInput),
        el("div", { className: "field" }, el("label", { text: "Start VMID (blank = auto nextid)" }), startVmidInput),
        el("div", { className: "field" }, el("label", { text: "IP Addressing Mode" }), ipModeSel),
        el(
          "div",
          { className: "field bp-checkbox-align" },
          el("label", { className: "checkbox-inline" }, startCb, el("span", { text: "Start guests after deploy" }))
        )
      );

      whatIf = createWhatIfSimulator({
        mode: "create",
        getParams: () => {
          const agg = latestPlan?.aggregate;
          if (agg) {
            return {
              targetNode: cfg.targetNode,
              deltaMemBytes: agg.total_memory_bytes,
              deltaCores: agg.total_cores,
              deltaDiskBytes: agg.total_disk_bytes,
              targetStorage: cfg.storage,
              copyCount: agg.instance_count,
            };
          }
          return {
            targetNode: cfg.targetNode,
            deltaMemBytes: 4096 * MIB_BYTES * Math.max(1, cfg.count),
            deltaCores: 2 * Math.max(1, cfg.count),
            deltaDiskBytes: 32 * GIB_BYTES * Math.max(1, cfg.count),
            targetStorage: cfg.storage,
            copyCount: cfg.count,
          };
        },
        onSelectNode: (nextNode) => {
          cfg.targetNode = nextNode;
          nodeSel.value = nextNode;
          syncStorageOptions();
          schedulePlanRefresh(true);
        },
      });
      whatIfHost.appendChild(whatIf.element);

      function buildPlanRequestBody() {
        const req = {
          count: Number(cfg.count) || 1,
          hostname_prefix: cfg.hostnamePrefix.trim() || undefined,
          target_node: cfg.targetNode,
          storage: cfg.storage,
          bridge: cfg.bridge,
          start_after_create: Boolean(cfg.startAfterCreate),
        };
        if (String(cfg.startVmid).trim()) {
          req.start_vmid = Number(cfg.startVmid);
        }
        if (cfg.ipMode === "static" && cfg.cidrStart.trim()) {
          req.cidr_start = cfg.cidrStart.trim();
          if (cfg.gateway.trim()) req.gateway = cfg.gateway.trim();
        }
        if (sourceMode === "blueprint" && activeBlueprint) {
          req.blueprint_id = activeBlueprint.id;
        } else {
          const g = guests.find((item) => item.id === selectedGuestId);
          if (g) {
            req.capture = { guest_type: g.type, vmid: Number(g.vmid), node: g.node };
          }
        }
        return req;
      }

      function renderPlanPreview(plan) {
        clear(previewHost);
        if (!plan || !Array.isArray(plan.instances)) return;
        const agg = plan.aggregate;
        const hdr = el(
          "div",
          { className: "stack-plan-header" },
          el("strong", { text: `Allocation Preview (${plan.instances.length} guest${plan.instances.length > 1 ? "s" : ""})` }),
          el(
            "div",
            { className: "actions-row" },
            badge(`VMIDs: ${plan.instances.map((i) => i.vmid).join(", ")}`, "info"),
            badge(`${agg.total_cores} vCPU · ${formatBytes(agg.total_memory_bytes)} RAM · ${agg.total_disk_gib} GiB`, "ok")
          )
        );
        const tbody = el("tbody");
        for (const inst of plan.instances) {
          tbody.appendChild(
            el(
              "tr",
              { dataset: { stackPlanVmid: String(inst.vmid) } },
              el("td", { className: "mono", text: String(inst.vmid) }),
              el("td", { className: "mono", text: inst.hostname }),
              el("td", {}, badge(inst.guest_type.toUpperCase(), "info"), " ", el("span", { className: "muted", text: inst.role })),
              el("td", { className: "mono", text: `${inst.cores}c · ${inst.memory_mib} MiB · ${inst.disk_gib}G` }),
              el("td", { className: "mono", text: inst.ip_cidr ? `${inst.bridge} · ${inst.ip_cidr}` : `${inst.bridge} · DHCP` })
            )
          );
        }
        const table = el(
          "div",
          { className: "dt-scroll" },
          el(
            "table",
            { className: "dt-table stack-plan-table" },
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", { text: "VMID" }),
                el("th", { text: "Hostname" }),
                el("th", { text: "Role / Type" }),
                el("th", { text: "Resources" }),
                el("th", { text: "Network / IP" })
              )
            ),
            tbody
          )
        );
        previewHost.append(hdr, table);
      }

      async function refreshPlanNow() {
        if (closed) return;
        if (planAbort) planAbort.abort();
        planAbort = new AbortController();
        errorSlot.hidden = true;
        try {
          const body = buildPlanRequestBody();
          if (!body.blueprint_id && !body.capture) return;
          const res = await apiPost("/api/blueprints/stack-plan", body, {
            signal: planAbort.signal,
          });
          if (closed) return;
          latestPlan = res?.data || null;
          renderPlanPreview(latestPlan);
          whatIf?.update();
        } catch (err) {
          if (isAbortError(err) || closed) return;
          errorSlot.textContent = err.message;
          errorSlot.hidden = false;
        }
      }

      function schedulePlanRefresh(immediate = false) {
        if (planTimer) clearTimeout(planTimer);
        if (immediate) {
          refreshPlanNow();
        } else {
          planTimer = setTimeout(refreshPlanNow, 150);
        }
      }

      async function bootstrapSources() {
        try {
          const res = await apiGet("/api/blueprints");
          if (closed) return;
          blueprintsList = res?.data?.blueprints || blueprintsList;
          if (!activeBlueprint) {
            activeBlueprint =
              blueprintsList.find((b) => b.id === blueprintId) ||
              blueprintsList.find((b) => b.id === "builtin-k3s-stack") ||
              blueprintsList[0] ||
              null;
          }
          clear(sourceSel);
          const bpGroup = el("optgroup", { label: "Blueprints" });
          for (const bp of blueprintsList) {
            const o = el("option", {
              value: `bp:${bp.id}`,
              text: `${bp.title}${bp.builtin ? " (Built-in)" : " (Custom)"}`,
            });
            if (sourceMode === "blueprint" && activeBlueprint && bp.id === activeBlueprint.id) {
              o.selected = true;
            }
            bpGroup.appendChild(o);
          }
          sourceSel.appendChild(bpGroup);
          if (guests.length > 0) {
            const gGroup = el("optgroup", { label: "Existing Cluster Guests (Live Capture)" });
            for (const g of guests) {
              const o = el("option", {
                value: `guest:${g.id}`,
                text: `${g.type.toUpperCase()} ${g.vmid} — ${g.name || g.id} (${g.node})`,
              });
              if (sourceMode === "guest" && g.id === selectedGuestId) o.selected = true;
              gGroup.appendChild(o);
            }
            sourceSel.appendChild(gGroup);
          }

          if (sourceMode === "blueprint" && activeBlueprint) {
            cfg.count = activeBlueprint.tiers.reduce(
              (a, t) => a + Math.max(1, Number(t.default_count) || 1),
              0
            );
            cfg.hostnamePrefix = activeBlueprint.hostname_prefix || "node";
            countInput.value = String(cfg.count);
            prefixInput.value = cfg.hostnamePrefix;
          }
          await refreshPlanNow();
        } catch (err) {
          if (!closed) {
            errorSlot.textContent = `Failed to load blueprints: ${err.message}`;
            errorSlot.hidden = false;
          }
        }
      }

      const deployBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        dataset: { stackDeploySubmit: "1" },
        text: "🚀 Deploy Stack",
        onClick: async () => {
          errorSlot.hidden = true;
          deployBtn.disabled = true;
          deployBtn.textContent = "Deploying...";
          try {
            const reqBody = buildPlanRequestBody();
            const endpoint = reqBody.blueprint_id
              ? `/api/blueprints/${encodeURIComponent(reqBody.blueprint_id)}/deploy`
              : "/api/blueprints/deploy";
            const res = await apiPost(endpoint, reqBody);
            const data = res?.data || {};
            const vmids = Array.isArray(data.vmids) ? data.vmids : [];
            const upids = Array.isArray(data.upids) ? data.upids : [];
            showToast(
              `Deployed ${vmids.length} guest(s): VMIDs ${vmids.join(", ")}`,
              "ok",
              4500
            );
            if (upids.length > 0 && typeof upids[0] === "string" && upids[0].startsWith("UPID:")) {
              openTaskInDrawer(upids[upids.length - 1]);
            }
            modal.close();
            if (typeof onDeployed === "function") {
              onDeployed(data);
            }
          } catch (err) {
            errorSlot.textContent = err.message;
            errorSlot.hidden = false;
            deployBtn.disabled = false;
            deployBtn.textContent = "🚀 Deploy Stack";
          }
        },
      });

      const footerActions = el(
        "div",
        { className: "wiz-footer" },
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Cancel",
          onClick: () => modal.close(),
        }),
        deployBtn
      );

      bodyEl.append(
        errorSlot,
        formGrid,
        cidrFieldsWrap,
        previewHost,
        whatIfHost,
        resultSlot,
        footerActions
      );
      bootstrapSources();
    },
  });
}

// =============================================================================
// 7. Blueprint Studio Workspace View (`Datacenter -> Blueprints` & `#/blueprints`)
// =============================================================================

export function mountBlueprintsStudio(container) {
  let destroyed = false;
  let abortCtrl = null;
  let blueprints = [];
  let activeFilter = "all"; // all | builtin | custom | stack | qemu | lxc
  let searchQuery = "";

  clear(container);
  const root = el("div", {
    className: "bp-studio-root",
    dataset: { blueprintsStudio: "1" },
  });
  container.appendChild(root);

  const kpiStrip = el("div", { className: "kpi-grid bp-kpi-grid" });
  const filterBar = el("div", { className: "bp-toolbar card" });
  const errorSlot = el("div");
  const gridSlot = el("div", { className: "bp-grid" });
  root.append(kpiStrip, filterBar, errorSlot, gridSlot);

  const filterDefs = [
    { id: "all", label: "All" },
    { id: "builtin", label: "Built-in" },
    { id: "custom", label: "Captured & Custom" },
    { id: "stack", label: "Multi-VM Stacks" },
    { id: "qemu", label: "QEMU" },
    { id: "lxc", label: "LXC" },
  ];
  const filterBtns = new Map();
  const pillsWrap = el("div", { className: "bp-filter-pills" });
  for (const fd of filterDefs) {
    const b = el("button", {
      type: "button",
      className: `btn btn-sm ${fd.id === activeFilter ? "btn-primary" : "btn-secondary"}`,
      dataset: { bpFilter: fd.id },
      text: fd.label,
      onClick: () => {
        activeFilter = fd.id;
        syncFilterBtns();
        renderCards();
      },
    });
    filterBtns.set(fd.id, b);
    pillsWrap.appendChild(b);
  }

  const searchInput = el("input", {
    type: "search",
    className: "bp-search-input",
    placeholder: "Search blueprints, OS, tags...",
    "aria-label": "Search blueprints",
    onInput: (ev) => {
      searchQuery = String(ev.target.value || "").trim().toLowerCase();
      renderCards();
    },
  });

  const actionBtns = el(
    "div",
    { className: "actions-row" },
    el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      dataset: { bpOpenStackDeployer: "1" },
      text: "🚀 Stack Deployer...",
      onClick: () => openStackDeployerModal({}),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { bpCaptureGuest: "1" },
      text: "+ Capture Guest...",
      onClick: () => openSaveAsBlueprintModal(null, { onSaved: () => loadBlueprints(true) }),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { bpCreateCustom: "1" },
      text: "+ Custom Blueprint...",
      onClick: () => openCustomBlueprintModal({ onSaved: () => loadBlueprints(true) }),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      dataset: { bpRefresh: "1" },
      text: "↻ Refresh",
      onClick: () => loadBlueprints(true),
    })
  );

  filterBar.append(pillsWrap, searchInput, actionBtns);

  function syncFilterBtns() {
    for (const [id, btn] of filterBtns.entries()) {
      btn.className = `btn btn-sm ${id === activeFilter ? "btn-primary" : "btn-secondary"}`;
    }
  }

  function renderKpis() {
    clear(kpiStrip);
    const builtinsCount = blueprints.filter((b) => b.builtin).length;
    const customCount = blueprints.filter((b) => !b.builtin).length;
    const stackCount = blueprints.filter((b) => b.kind === "stack").length;
    kpiStrip.append(
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Blueprint Library" }),
        el("div", { className: "kpi-value", text: String(blueprints.length) }),
        el("div", { className: "kpi-sub", text: `${builtinsCount} built-in · ${customCount} captured/custom` })
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "Multi-VM Stacks" }),
        el("div", { className: "kpi-value", text: String(stackCount) }),
        el("div", { className: "kpi-sub", text: "Sequential VMIDs, hostnames & static CIDRs" })
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label", text: "CLI / IaC Export Formats" }),
        el("div", { className: "kpi-value", text: "4" }),
        el("div", { className: "kpi-sub", text: "Proxmox CLI · Terraform · Ansible · Cloud-Init" })
      )
    );
  }

  function matchesFilter(bp) {
    if (activeFilter === "builtin" && !bp.builtin) return false;
    if (activeFilter === "custom" && bp.builtin) return false;
    if (activeFilter === "stack" && bp.kind !== "stack") return false;
    if (activeFilter === "qemu" && !bp.tiers?.some((t) => t.guest_type === "qemu")) return false;
    if (activeFilter === "lxc" && !bp.tiers?.some((t) => t.guest_type === "lxc")) return false;
    if (searchQuery) {
      const hay = `${bp.id} ${bp.title} ${bp.description} ${bp.category} ${(bp.tags || []).join(" ")}`.toLowerCase();
      if (!hay.includes(searchQuery)) return false;
    }
    return true;
  }

  function renderCards() {
    clear(gridSlot);
    const filtered = blueprints.filter(matchesFilter);
    if (filtered.length === 0) {
      gridSlot.appendChild(
        emptyState({
          title: "No blueprints match this filter.",
          hint: "Capture an existing VM/CT from its header or create a custom blueprint.",
          actionLabel: "Reset Filter",
          onAction: () => {
            activeFilter = "all";
            searchQuery = "";
            searchInput.value = "";
            syncFilterBtns();
            renderCards();
          },
        })
      );
      return;
    }

    for (const bp of filtered) {
      const tiers = bp.tiers || [];
      const totalInstances = tiers.reduce((a, t) => a + Math.max(1, Number(t.default_count) || 1), 0);
      const totalCores = tiers.reduce(
        (a, t) => a + Math.max(1, Number(t.default_count) || 1) * (Number(t.cores) || 2),
        0
      );
      const totalMemMib = tiers.reduce(
        (a, t) => a + Math.max(1, Number(t.default_count) || 1) * (Number(t.memory_mib) || 2048),
        0
      );
      const totalDiskGib = tiers.reduce(
        (a, t) => a + Math.max(1, Number(t.default_count) || 1) * (Number(t.disk_gib) || 32),
        0
      );
      const primaryType = tiers[0]?.guest_type === "lxc" ? "LXC" : "QEMU";

      const badgeRow = el(
        "div",
        { className: "bp-card-badges" },
        bp.builtin ? badge("Built-in", "ok") : badge(bp.captured_from ? "Captured" : "Custom", "info"),
        bp.kind === "stack"
          ? badge(`Stack (${totalInstances} Guests)`, "warn")
          : badge(primaryType, "muted"),
        badge(bp.category || "Workload")
      );

      const tierList = el("div", { className: "bp-tiers-summary mono" });
      for (const t of tiers) {
        tierList.appendChild(
          el("div", {
            className: "bp-tier-line",
            text: `${t.default_count || 1}× ${t.label || t.role} (${t.guest_type.toUpperCase()} · ${t.cores} vCPU · ${t.memory_mib} MiB · ${t.disk_gib} GiB)`,
          })
        );
      }

      const varsRow = el("div", { className: "bp-vars-row" });
      for (const v of bp.variables || []) {
        varsRow.appendChild(
          badge(v.secret ? `🔒 ${v.name}` : `{{${v.name}}}=${v.default_value || "auto"}`, v.secret ? "warn" : "")
        );
      }

      const actionsRow = el(
        "div",
        { className: "bp-card-actions actions-row" },
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          dataset: { bpDeploy: bp.id },
          text: bp.kind === "stack" ? "🚀 Deploy Stack..." : "🚀 Deploy...",
          onClick: () => openStackDeployerModal({ blueprint: bp }),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          dataset: { bpExport: bp.id },
          text: "⟨/⟩ Export / IaC",
          onClick: () => openIacExporterModal({ blueprint: bp }),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          dataset: { bpClone: bp.id },
          text: "Clone",
          onClick: () => openCustomBlueprintModal({ cloneFrom: bp, onSaved: () => loadBlueprints(true) }),
        }),
        !bp.builtin
          ? el("button", {
              type: "button",
              className: "btn btn-sm btn-danger",
              dataset: { bpDelete: bp.id },
              text: "Delete",
              onClick: async () => {
                const ok = await confirmModal({
                  title: `Delete Blueprint "${bp.title}"`,
                  message: `Permanently remove custom blueprint '${bp.title}' (${bp.id})? Existing deployed guests are unaffected.`,
                  confirmLabel: "Delete Blueprint",
                  danger: true,
                });
                if (!ok) return;
                try {
                  await apiDelete(`/api/blueprints/${encodeURIComponent(bp.id)}`);
                  showToast(`Deleted blueprint "${bp.title}"`, "ok");
                  loadBlueprints(true);
                } catch (err) {
                  showToast(`Delete failed: ${err.message}`, "err");
                }
              },
            })
          : null
      );

      const card = el(
        "article",
        {
          className: `card bp-card${bp.kind === "stack" ? " is-stack" : ""}`,
          dataset: { blueprintCard: bp.id, blueprintBuiltin: bp.builtin ? "1" : "0" },
        },
        el(
          "div",
          { className: "bp-card-head" },
          el("h3", { className: "bp-card-title", text: bp.title }),
          badgeRow
        ),
        el("p", { className: "bp-card-desc muted", text: bp.description || "Parameterized provisioning blueprint." }),
        el("div", {
          className: "bp-card-totals mono",
          text: `Total: ${totalCores} vCPU · ${formatBytes(totalMemMib * MIB_BYTES)} RAM · ${totalDiskGib} GiB · Prefix: ${bp.hostname_prefix}`,
        }),
        tierList,
        bp.captured_from
          ? el("div", {
              className: "bp-captured-meta muted mono",
              text: `Captured from ${bp.captured_from.guest_type}/${bp.captured_from.vmid} (${bp.captured_from.source_name}) on ${bp.captured_from.node}`,
            })
          : null,
        varsRow,
        actionsRow
      );
      gridSlot.appendChild(card);
    }
  }

  async function loadBlueprints(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    clear(errorSlot);
    if (blueprints.length === 0) {
      clear(gridSlot);
      gridSlot.appendChild(skeletonBlock({ lines: 5 }));
    }
    try {
      const res = await apiGetSwr("/api/blueprints", {
        freshMs: 3000,
        force,
        signal: abortCtrl.signal,
        onRevalidate: (fresh) => {
          if (destroyed) return;
          blueprints = fresh?.data?.blueprints || [];
          renderKpis();
          renderCards();
        },
      });
      if (destroyed) return;
      blueprints = res?.data?.blueprints || [];
      renderKpis();
      renderCards();
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(errorSlot);
      errorSlot.appendChild(
        errorBanner(`Failed to load Blueprint Studio: ${err.message}`, () => loadBlueprints(true))
      );
    }
  }

  loadBlueprints(false);

  return {
    update() {},
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

export function openBlueprintsStudioView() {
  selectResource("datacenter", "blueprints");
}

/**
 * Wave 2 (U4): Command Snippets & 1-Click Playbook Drawer.
 *
 * Features:
 * - 10 curated built-in operator snippets (full coverage of all 8 spec playbooks)
 * - Full user CRUD (Create / Edit / Delete / Reset Built-ins / Export JSON / Import JSON)
 *   persisted in localStorage with strict schema validation and XSS-safe DOM rendering
 * - Dynamic template variable interpolation ({{vmid}}, {{name}}, {{node}}, {{ip}})
 *   with graceful fallbacks while preserving unrelated Go/Docker {{.Names}} syntax
 * - 1-click "Send to Active Console" (xterm.js JSON input / noVNC Auto-Typer queue)
 *   with persisted optional confirmation before appending "\r"
 * - Broadcast Mode support: send interpolated snippet simultaneously to all participating panes
 *
 * Pure ES module with zero /vendor imports and zero unguarded top-level DOM side effects
 * so pure Node unit tests can import it directly.
 */

import { apiGetSwr, peekApiCache } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import { PropString } from "../lib/pve-propstring.js";
import { getGuests, getNodes, getState } from "../lib/store.js";
import { confirmModal, openModal, showToast } from "./modal.js";

export const SNIPPETS_STORAGE_KEY = "pve_panel_snippets_v1";
export const SNIPPETS_SETTINGS_KEY = "pve_panel_snippets_settings_v1";

const MAX_IMPORT_BYTES = 512 * 1024;
const MAX_IMPORT_SNIPPETS = 200;
const TEMPLATE_VAR_RE = /\{\{\s*(vmid|name|node|ip)\s*\}\}/gi;

export const BUILTIN_SNIPPETS = Object.freeze([
  Object.freeze({
    id: "builtin-qemu-guest-agent",
    title: "Install & Enable qemu-guest-agent",
    category: "Guest Setup",
    description:
      "Installs and activates qemu-guest-agent on Debian/Ubuntu guests so Proxmox reports live IPs and clean snapshot fs-freeze.",
    command:
      "apt-get update && apt-get install -y qemu-guest-agent && systemctl enable --now qemu-guest-agent && systemctl is-active qemu-guest-agent",
    tags: Object.freeze(["qemu", "agent", "apt", "setup"]),
  }),
  Object.freeze({
    id: "builtin-resource-triage",
    title: "System Resource & Load Triage",
    category: "Diagnostics",
    description:
      "Prints target identity, uptime/load averages, memory breakdown, vmstat sample, and top memory processes.",
    command:
      'echo "=== {{name}} (VMID={{vmid}} Node={{node}} IP={{ip}}) ===" && uptime && free -h && vmstat 1 2 && ps aux --sort=-%mem | head -n 10',
    tags: Object.freeze(["cpu", "ram", "load", "triage"]),
  }),
  Object.freeze({
    id: "builtin-listening-ports",
    title: "Check Listening Ports (ss -tulpn)",
    category: "Networking",
    description: "Lists all listening TCP and UDP sockets along with owning process names and PIDs.",
    command: "ss -tulpn",
    tags: Object.freeze(["ports", "ss", "network", "sockets"]),
  }),
  Object.freeze({
    id: "builtin-disk-zfs-lvm",
    title: "Disk & ZFS/LVM Space Check",
    category: "Storage",
    description:
      "Inspects mounted filesystems, inode usage, block layout, ZFS pool health, and LVM logical volumes.",
    command:
      "df -hT && df -ih / && lsblk -o NAME,SIZE,FSTYPE,TYPE,MOUNTPOINTS && (command -v zpool >/dev/null && zpool list || true) && (command -v lvs >/dev/null && lvs || true)",
    tags: Object.freeze(["disk", "df", "zfs", "lvm", "storage"]),
  }),
  Object.freeze({
    id: "builtin-systemd-errors",
    title: "Recent Systemd Errors (journalctl -p 3 -xb)",
    category: "Logs",
    description:
      "Displays recent priority-3 (err/crit/alert/emerg) systemd journal messages from the current boot.",
    command: "journalctl -p 3 -xb --no-pager -n 50",
    tags: Object.freeze(["systemd", "journalctl", "errors", "logs"]),
  }),
  Object.freeze({
    id: "builtin-apt-dpkg-logs",
    title: "Tail APT/DPKG Logs",
    category: "Packages",
    description: "Shows the latest package installation, upgrade, and dpkg activity history.",
    command: "tail -n 40 /var/log/apt/history.log /var/log/dpkg.log 2>/dev/null",
    tags: Object.freeze(["apt", "dpkg", "packages", "logs"]),
  }),
  Object.freeze({
    id: "builtin-dns-routes",
    title: "Flush DNS & Check Routes",
    category: "Networking",
    description:
      "Flushes local DNS resolver caches and prints concise interface addresses, routing table, and resolv.conf.",
    command:
      "(resolvectl flush-caches 2>/dev/null || systemd-resolve --flush-caches 2>/dev/null || true) && ip -br addr && ip route show && cat /etc/resolv.conf",
    tags: Object.freeze(["dns", "routes", "ip", "resolvectl"]),
  }),
  Object.freeze({
    id: "builtin-docker-health",
    title: "Docker Containers Health",
    category: "Containers",
    description:
      "Lists all Docker containers with status/ports and captures a non-streaming CPU/RAM snapshot.",
    command:
      'docker ps -a --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}" && docker stats --no-stream',
    tags: Object.freeze(["docker", "containers", "health", "stats"]),
  }),
  Object.freeze({
    id: "builtin-target-banner",
    title: "Target Identity & Network Summary",
    category: "Diagnostics",
    description:
      "Verifies interpolated target metadata ({{vmid}}, {{name}}, {{node}}, {{ip}}) and active kernel version.",
    command: 'echo "Target={{name}} VMID={{vmid}} Node={{node}} IP={{ip}}" && uname -a',
    tags: Object.freeze(["identity", "template", "uname"]),
  }),
  Object.freeze({
    id: "builtin-pve-cluster-status",
    title: "Proxmox Cluster & HA Triage",
    category: "Cluster",
    description:
      "Checks Proxmox VE package version, corosync cluster quorum status, and HA manager state on a host shell.",
    command: "pveversion && pvecm status && ha-manager status",
    tags: Object.freeze(["proxmox", "pvecm", "ha", "cluster"]),
  }),
]);

// =============================================================================
// 1. Safe Storage Helpers
// =============================================================================

function safeGetItem(key) {
  try {
    if (typeof localStorage !== "undefined") {
      return localStorage.getItem(key);
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function safeSetItem(key, value) {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(key, value);
      return true;
    }
  } catch {
    // ignore storage errors
  }
  return false;
}

// =============================================================================
// 2. Pure Template Variable Resolution & Interpolation
// =============================================================================

/**
 * Strips CIDR suffix (e.g. "192.168.10.100/24" -> "192.168.10.100") and rejects
 * non-address placeholders or loopback addresses.
 */
export function stripCidrPrefix(rawIp) {
  if (rawIp === null || rawIp === undefined) return null;
  const s = String(rawIp).trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  if (
    lower === "dhcp" ||
    lower === "manual" ||
    lower === "auto" ||
    lower === "none" ||
    lower === "unknown"
  ) {
    return null;
  }
  const slashIdx = s.indexOf("/");
  const addr = (slashIdx >= 0 ? s.slice(0, slashIdx) : s).trim();
  if (!addr || addr === "127.0.0.1" || addr === "::1" || addr.startsWith("127.")) {
    return null;
  }
  return addr;
}

function extractIpFromInterfaces(interfacesData) {
  const list = Array.isArray(interfacesData?.interfaces)
    ? interfacesData.interfaces
    : Array.isArray(interfacesData)
      ? interfacesData
      : [];
  const nonLoop = list.filter((i) => i && !i.loopback && i.name !== "lo");
  const candidates = nonLoop.length > 0 ? nonLoop : list;
  for (const iface of candidates) {
    for (const ip of iface?.ipv4 || []) {
      const clean = stripCidrPrefix(ip);
      if (clean) return clean;
    }
  }
  for (const iface of candidates) {
    for (const ip of iface?.ipv6 || []) {
      const clean = stripCidrPrefix(ip);
      if (clean && !clean.toLowerCase().startsWith("fe80:")) return clean;
    }
  }
  return null;
}

function extractIpFromGuestConfig(guestConfig) {
  if (!guestConfig || typeof guestConfig !== "object") return null;
  for (let i = 0; i <= 7; i++) {
    const ci = guestConfig[`ipconfig${i}`];
    if (typeof ci === "string" && ci.trim()) {
      const ps = PropString.parse(ci);
      const clean = stripCidrPrefix(ps.get("ip")) || stripCidrPrefix(ps.get("ip6"));
      if (clean) return clean;
    }
  }
  for (let i = 0; i <= 7; i++) {
    const net = guestConfig[`net${i}`];
    if (typeof net === "string" && net.trim()) {
      const ps = PropString.parse(net);
      const clean = stripCidrPrefix(ps.get("ip")) || stripCidrPrefix(ps.get("ip6"));
      if (clean) return clean;
    }
  }
  return null;
}

/**
 * Resolves {{vmid}}, {{name}}, {{node}}, and {{ip}} from an active console target descriptor.
 * Falls back gracefully to "unknown" (or "host" for node vmid) when metadata is unavailable.
 */
export function resolveTargetTemplateVars(
  targetMeta,
  { clusterStatus = [], interfacesData = null, guestConfig = null } = {}
) {
  if (!targetMeta || typeof targetMeta !== "object") {
    return { vmid: "unknown", name: "unknown", node: "unknown", ip: "unknown" };
  }

  const isNode = targetMeta.targetType === "node";
  const node =
    targetMeta.node !== undefined && targetMeta.node !== null && String(targetMeta.node).trim()
      ? String(targetMeta.node).trim()
      : "unknown";
  const vmid = isNode
    ? "host"
    : targetMeta.vmid !== undefined &&
        targetMeta.vmid !== null &&
        String(targetMeta.vmid).trim() !== ""
      ? String(targetMeta.vmid).trim()
      : "unknown";
  const name =
    targetMeta.name !== undefined && targetMeta.name !== null && String(targetMeta.name).trim()
      ? String(targetMeta.name).trim()
      : isNode && node !== "unknown"
        ? node
        : vmid !== "unknown"
          ? `${targetMeta.targetType || "guest"}-${vmid}`
          : "unknown";

  let ip = stripCidrPrefix(targetMeta.ip);
  if (!ip && isNode && node !== "unknown" && Array.isArray(clusterStatus)) {
    const row = clusterStatus.find(
      (r) => r && r.type === "node" && (r.name === node || r.id === `node/${node}`)
    );
    ip = stripCidrPrefix(row?.ip);
  }
  if (!ip && !isNode) {
    ip = extractIpFromInterfaces(interfacesData) || extractIpFromGuestConfig(guestConfig);
  }

  return {
    vmid,
    name,
    node,
    ip: ip || "unknown",
  };
}

/**
 * Interpolates ONLY supported template variables ({{vmid}}, {{name}}, {{node}}, {{ip}}),
 * falling back gracefully to "unknown" when missing while leaving Docker/Go syntax
 * like {{.Names}} untouched.
 */
export function interpolateSnippetTemplate(commandTemplate, vars = {}) {
  const src = String(commandTemplate ?? "");
  const map = {
    vmid:
      vars?.vmid !== undefined && vars?.vmid !== null && String(vars.vmid).trim() !== ""
        ? String(vars.vmid).trim()
        : "unknown",
    name:
      vars?.name !== undefined && vars?.name !== null && String(vars.name).trim() !== ""
        ? String(vars.name).trim()
        : "unknown",
    node:
      vars?.node !== undefined && vars?.node !== null && String(vars.node).trim() !== ""
        ? String(vars.node).trim()
        : "unknown",
    ip:
      vars?.ip !== undefined && vars?.ip !== null && String(vars.ip).trim() !== ""
        ? String(vars.ip).trim()
        : "unknown",
  };
  return src.replace(TEMPLATE_VAR_RE, (_match, rawKey) => {
    const key = String(rawKey || "").toLowerCase();
    return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : "unknown";
  });
}

// =============================================================================
// 3. Pure Validation, CRUD, Settings & Export/Import JSON
// =============================================================================

function normalizeTags(rawTags) {
  let parts = [];
  if (Array.isArray(rawTags)) {
    parts = rawTags.map((t) => String(t ?? ""));
  } else if (typeof rawTags === "string") {
    parts = rawTags.split(/[,;]+/);
  }
  const seen = new Set();
  const out = [];
  for (const p of parts) {
    const clean = p.replace(/\0/g, "").trim().toLowerCase().slice(0, 32);
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
      if (out.length >= 12) break;
    }
  }
  return out;
}

export function validateSnippetInput(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { valid: false, error: "Snippet must be an object." };
  }
  const title = String(raw.title ?? "").replace(/\0/g, "").trim();
  if (!title) {
    return { valid: false, error: "Snippet title is required." };
  }
  if (title.length > 120) {
    return { valid: false, error: "Snippet title must be 120 characters or fewer." };
  }

  const command = String(raw.command ?? "").replace(/\0/g, "").trim();
  if (!command) {
    return { valid: false, error: "Snippet command is required." };
  }
  if (command.length > 16384) {
    return { valid: false, error: "Snippet command exceeds 16 KiB limit." };
  }

  const category = String(raw.category ?? "").replace(/\0/g, "").trim() || "Custom";
  if (category.length > 48) {
    return { valid: false, error: "Category must be 48 characters or fewer." };
  }

  const description = String(raw.description ?? "").replace(/\0/g, "").trim();
  if (description.length > 400) {
    return { valid: false, error: "Description must be 400 characters or fewer." };
  }

  const tags = normalizeTags(raw.tags);

  return {
    valid: true,
    value: { title, category, description, command, tags },
  };
}

function emptySnippetsState() {
  return { custom: [], overrides: {}, deletedBuiltins: [] };
}

export function loadSnippetsState() {
  const raw = safeGetItem(SNIPPETS_STORAGE_KEY);
  if (!raw) return emptySnippetsState();
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return emptySnippetsState();
    }
    const custom = [];
    if (Array.isArray(parsed.custom)) {
      for (const item of parsed.custom) {
        const res = validateSnippetInput(item);
        if (res.valid) {
          custom.push({
            id:
              typeof item.id === "string" && item.id.trim()
                ? item.id.trim()
                : generateSnippetId(),
            ...res.value,
            createdAt: Number(item.createdAt) || Date.now(),
            updatedAt: Number(item.updatedAt) || Date.now(),
          });
        }
      }
    }
    const overrides = {};
    if (parsed.overrides && typeof parsed.overrides === "object" && !Array.isArray(parsed.overrides)) {
      for (const [id, val] of Object.entries(parsed.overrides)) {
        if (!BUILTIN_SNIPPETS.some((b) => b.id === id)) continue;
        const res = validateSnippetInput(val);
        if (res.valid) {
          overrides[id] = {
            ...res.value,
            updatedAt: Number(val.updatedAt) || Date.now(),
          };
        }
      }
    }
    const deletedBuiltins = Array.isArray(parsed.deletedBuiltins)
      ? parsed.deletedBuiltins.filter(
          (id) => typeof id === "string" && BUILTIN_SNIPPETS.some((b) => b.id === id)
        )
      : [];
    return { custom, overrides, deletedBuiltins };
  } catch {
    return emptySnippetsState();
  }
}

export function saveSnippetsState(nextState) {
  const payload = {
    custom: Array.isArray(nextState?.custom) ? nextState.custom : [],
    overrides:
      nextState?.overrides && typeof nextState.overrides === "object"
        ? nextState.overrides
        : {},
    deletedBuiltins: Array.isArray(nextState?.deletedBuiltins)
      ? nextState.deletedBuiltins
      : [],
  };
  safeSetItem(SNIPPETS_STORAGE_KEY, JSON.stringify(payload));
  return payload;
}

function generateSnippetId() {
  const rand = Math.random().toString(36).slice(2, 8);
  return `snip-${Date.now().toString(36)}-${rand}`;
}

export function getAllSnippets() {
  const st = loadSnippetsState();
  const deletedSet = new Set(st.deletedBuiltins);
  const builtins = [];
  for (const b of BUILTIN_SNIPPETS) {
    if (deletedSet.has(b.id)) continue;
    const ov = st.overrides[b.id];
    builtins.push(
      ov
        ? {
            id: b.id,
            title: ov.title,
            category: ov.category,
            description: ov.description,
            command: ov.command,
            tags: [...ov.tags],
            builtin: true,
            modified: true,
          }
        : {
            id: b.id,
            title: b.title,
            category: b.category,
            description: b.description,
            command: b.command,
            tags: [...b.tags],
            builtin: true,
            modified: false,
          }
    );
  }
  const customs = st.custom.map((c) => ({
    ...c,
    tags: [...(c.tags || [])],
    builtin: false,
    modified: false,
  }));
  return [...customs, ...builtins];
}

export function createSnippet(input) {
  const checked = validateSnippetInput(input);
  if (!checked.valid) {
    throw new Error(checked.error);
  }
  const st = loadSnippetsState();
  const now = Date.now();
  const entry = {
    id: generateSnippetId(),
    ...checked.value,
    createdAt: now,
    updatedAt: now,
  };
  st.custom.unshift(entry);
  saveSnippetsState(st);
  return { ...entry, builtin: false, modified: false };
}

export function updateSnippet(id, input) {
  const checked = validateSnippetInput(input);
  if (!checked.valid) {
    throw new Error(checked.error);
  }
  const st = loadSnippetsState();
  const now = Date.now();
  const isBuiltin = BUILTIN_SNIPPETS.some((b) => b.id === id);
  if (isBuiltin) {
    st.deletedBuiltins = st.deletedBuiltins.filter((d) => d !== id);
    st.overrides[id] = { ...checked.value, updatedAt: now };
    saveSnippetsState(st);
    return { id, ...checked.value, builtin: true, modified: true };
  }
  const idx = st.custom.findIndex((c) => c.id === id);
  if (idx < 0) {
    throw new Error("Snippet not found.");
  }
  const updated = {
    ...st.custom[idx],
    ...checked.value,
    updatedAt: now,
  };
  st.custom[idx] = updated;
  saveSnippetsState(st);
  return { ...updated, builtin: false, modified: false };
}

export function deleteSnippet(id) {
  const st = loadSnippetsState();
  const isBuiltin = BUILTIN_SNIPPETS.some((b) => b.id === id);
  if (isBuiltin) {
    if (!st.deletedBuiltins.includes(id)) {
      st.deletedBuiltins.push(id);
    }
    delete st.overrides[id];
    saveSnippetsState(st);
    return true;
  }
  const before = st.custom.length;
  st.custom = st.custom.filter((c) => c.id !== id);
  if (st.custom.length === before) {
    return false;
  }
  saveSnippetsState(st);
  return true;
}

export function resetBuiltinSnippets() {
  const st = loadSnippetsState();
  st.overrides = {};
  st.deletedBuiltins = [];
  saveSnippetsState(st);
  return getAllSnippets();
}

export function exportSnippetsJson({ includeBuiltins = false } = {}) {
  const all = getAllSnippets();
  const selected = includeBuiltins ? all : all.filter((s) => !s.builtin || s.modified);
  const payload = {
    version: 1,
    app: "pve-panel",
    exportedAt: new Date().toISOString(),
    snippets: selected.map((s) => ({
      id: s.id,
      title: s.title,
      category: s.category,
      description: s.description,
      command: s.command,
      tags: [...(s.tags || [])],
    })),
  };
  return JSON.stringify(payload, null, 2);
}

export function parseAndValidateSnippetsImport(rawJsonText) {
  if (typeof rawJsonText !== "string" || !rawJsonText.trim()) {
    return { valid: false, error: "Import JSON cannot be empty." };
  }
  if (rawJsonText.length > MAX_IMPORT_BYTES) {
    return { valid: false, error: "Import payload exceeds 512 KiB maximum size." };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJsonText);
  } catch (err) {
    return { valid: false, error: `Invalid JSON: ${err.message}` };
  }

  let list = null;
  if (Array.isArray(parsed)) {
    list = parsed;
  } else if (parsed && typeof parsed === "object" && Array.isArray(parsed.snippets)) {
    list = parsed.snippets;
  } else {
    return {
      valid: false,
      error: 'Expected a JSON array of snippets or an object with a "snippets" array.',
    };
  }

  if (list.length === 0) {
    return { valid: false, error: "Import contains zero snippets." };
  }
  if (list.length > MAX_IMPORT_SNIPPETS) {
    return {
      valid: false,
      error: `Import contains ${list.length} snippets (maximum is ${MAX_IMPORT_SNIPPETS}).`,
    };
  }

  const validated = [];
  for (let i = 0; i < list.length; i++) {
    const rawItem = list[i];
    const checked = validateSnippetInput(rawItem);
    if (!checked.valid) {
      return { valid: false, error: `Snippet #${i + 1}: ${checked.error}` };
    }
    const rawId =
      typeof rawItem?.id === "string" && rawItem.id.trim() && !rawItem.id.startsWith("builtin-")
        ? rawItem.id.trim().slice(0, 64)
        : null;
    validated.push({
      id: rawId,
      ...checked.value,
    });
  }
  return { valid: true, snippets: validated };
}

export function importSnippetsJson(rawJsonText, { mode = "merge" } = {}) {
  const checked = parseAndValidateSnippetsImport(rawJsonText);
  if (!checked.valid) {
    throw new Error(checked.error);
  }
  const st = loadSnippetsState();
  const now = Date.now();
  if (mode === "replace") {
    st.custom = checked.snippets.map((s) => ({
      id: s.id || generateSnippetId(),
      title: s.title,
      category: s.category,
      description: s.description,
      command: s.command,
      tags: [...s.tags],
      createdAt: now,
      updatedAt: now,
    }));
  } else {
    for (const s of checked.snippets) {
      const existingIdx = st.custom.findIndex(
        (c) =>
          (s.id && c.id === s.id) ||
          c.title.toLowerCase() === s.title.toLowerCase()
      );
      if (existingIdx >= 0) {
        st.custom[existingIdx] = {
          ...st.custom[existingIdx],
          title: s.title,
          category: s.category,
          description: s.description,
          command: s.command,
          tags: [...s.tags],
          updatedAt: now,
        };
      } else {
        st.custom.push({
          id: s.id || generateSnippetId(),
          title: s.title,
          category: s.category,
          description: s.description,
          command: s.command,
          tags: [...s.tags],
          createdAt: now,
          updatedAt: now,
        });
      }
    }
  }
  saveSnippetsState(st);
  return { importedCount: checked.snippets.length, totalCustom: st.custom.length };
}

export function loadSnippetSettings() {
  const defaults = { appendEnter: true, confirmBeforeEnter: false };
  const raw = safeGetItem(SNIPPETS_SETTINGS_KEY);
  if (!raw) return defaults;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return defaults;
    return {
      appendEnter: parsed.appendEnter !== false,
      confirmBeforeEnter: Boolean(parsed.confirmBeforeEnter),
    };
  } catch {
    return defaults;
  }
}

export function saveSnippetSettings(patch) {
  const current = loadSnippetSettings();
  const next = {
    appendEnter:
      patch && Object.prototype.hasOwnProperty.call(patch, "appendEnter")
        ? Boolean(patch.appendEnter)
        : current.appendEnter,
    confirmBeforeEnter:
      patch && Object.prototype.hasOwnProperty.call(patch, "confirmBeforeEnter")
        ? Boolean(patch.confirmBeforeEnter)
        : current.confirmBeforeEnter,
  };
  safeSetItem(SNIPPETS_SETTINGS_KEY, JSON.stringify(next));
  return next;
}

// =============================================================================
// 4. Console Target Provider Registry & Live IP Hydration
// =============================================================================

let consoleTargetProvider = null;
const guestIpHydrationInFlight = new Set();

/**
 * Called by `console-dock.js` to supply the active console target and optional
 * Multi-Console broadcast target list without creating circular ES module imports.
 */
export function registerConsoleTargetProvider(providerFn) {
  consoleTargetProvider = typeof providerFn === "function" ? providerFn : null;
}

function getFallbackTargetMetaFromStore() {
  const st = getState();
  const id = st.selectedId || "";
  if (id.startsWith("node/")) {
    const nodeName = id.slice(5);
    return { targetType: "node", node: nodeName, vmid: null, name: nodeName };
  }
  const guest = getGuests().find((g) => g.id === id);
  if (guest) {
    return {
      targetType: guest.type,
      node: guest.node,
      vmid: guest.vmid,
      name: guest.name || guest.id,
    };
  }
  const firstNode = getNodes()[0];
  if (firstNode) {
    return { targetType: "node", node: firstNode.node, vmid: null, name: firstNode.node };
  }
  return null;
}

function resolveVarsForTargetMeta(targetMeta) {
  const st = getState();
  const clusterStatus = st.snapshot?.cluster_status || [];
  let interfacesData = null;
  let guestConfig = null;

  if (
    targetMeta &&
    (targetMeta.targetType === "qemu" || targetMeta.targetType === "lxc") &&
    targetMeta.node &&
    targetMeta.vmid !== undefined &&
    targetMeta.vmid !== null
  ) {
    const base = `/api/nodes/${encodeURIComponent(targetMeta.node)}/guests/${targetMeta.targetType}/${targetMeta.vmid}`;
    const ifaceHit = peekApiCache(`${base}/interfaces`, { freshMs: 60000, staleMs: 300000 });
    if (ifaceHit.hit) {
      interfacesData = ifaceHit.data?.data || ifaceHit.data || null;
    }
    const cfgHit = peekApiCache(`${base}/config`, { freshMs: 60000, staleMs: 300000 });
    if (cfgHit.hit) {
      guestConfig = cfgHit.data?.data?.config || cfgHit.data?.config || null;
    }
  }

  return resolveTargetTemplateVars(targetMeta, {
    clusterStatus,
    interfacesData,
    guestConfig,
  });
}

function hydrateGuestIpAsync(targetMeta, onHydrated) {
  if (
    !targetMeta ||
    (targetMeta.targetType !== "qemu" && targetMeta.targetType !== "lxc") ||
    !targetMeta.node ||
    targetMeta.vmid === undefined ||
    targetMeta.vmid === null
  ) {
    return;
  }
  const base = `/api/nodes/${encodeURIComponent(targetMeta.node)}/guests/${targetMeta.targetType}/${targetMeta.vmid}`;
  const ifaceUrl = `${base}/interfaces`;
  const cfgUrl = `${base}/config`;

  const hasIface = peekApiCache(ifaceUrl, { freshMs: 15000, staleMs: 60000 }).hit;
  const hasCfg = peekApiCache(cfgUrl, { freshMs: 15000, staleMs: 60000 }).hit;
  if (hasIface && hasCfg) return;

  const key = `${targetMeta.node}:${targetMeta.targetType}:${targetMeta.vmid}`;
  if (guestIpHydrationInFlight.has(key)) return;
  guestIpHydrationInFlight.add(key);

  Promise.allSettled([
    hasIface ? Promise.resolve() : apiGetSwr(ifaceUrl, { freshMs: 10000 }),
    hasCfg ? Promise.resolve() : apiGetSwr(cfgUrl, { freshMs: 10000 }),
  ])
    .then(() => {
      if (typeof onHydrated === "function") {
        onHydrated();
      }
    })
    .finally(() => {
      guestIpHydrationInFlight.delete(key);
    });
}

// =============================================================================
// 5. Slide-Out Drawer UI & CRUD / Import / Export Modals
// =============================================================================

let drawerOpen = false;
let searchQuery = "";
let selectedCategory = "All";
let highlightedSnippetId = null;

function ensureDrawerRoot() {
  if (typeof document === "undefined") return null;
  let root = document.getElementById("snippets-drawer-root");
  if (!root) {
    root = el("aside", {
      id: "snippets-drawer-root",
      className: "snippets-drawer-root",
      "aria-label": "Command Snippets Drawer",
      hidden: true,
    });
    document.body.appendChild(root);
  }
  return root;
}

function getTargetSnapshot() {
  if (typeof consoleTargetProvider === "function") {
    const info = consoleTargetProvider() || {};
    return {
      activeTarget: info.activeTarget || null,
      broadcastEnabled: Boolean(info.broadcastEnabled),
      broadcastTargets: Array.isArray(info.broadcastTargets) ? info.broadcastTargets : [],
    };
  }
  return { activeTarget: null, broadcastEnabled: false, broadcastTargets: [] };
}

function openSnippetEditorModal(existing = null, onSaved = null) {
  const isEdit = Boolean(existing);
  let titleInput;
  let catInput;
  let descInput;
  let tagsInput;
  let cmdInput;
  let errEl;

  openModal({
    title: isEdit ? `Edit Snippet — ${existing.title}` : "Create Command Snippet",
    subtitle:
      "Supports dynamic template variables: {{vmid}}, {{name}}, {{node}}, {{ip}} (persisted in localStorage).",
    width: 560,
    renderBody: (bodyEl) => {
      titleInput = el("input", {
        type: "text",
        name: "title",
        placeholder: "e.g. Restart Nginx & Verify Config",
        value: existing?.title || "",
        required: true,
      });
      catInput = el("input", {
        type: "text",
        name: "category",
        placeholder: "e.g. Diagnostics, Networking, Custom",
        value: existing?.category || "Custom",
      });
      descInput = el("input", {
        type: "text",
        name: "description",
        placeholder: "Short explanation of what this command checks or changes",
        value: existing?.description || "",
      });
      tagsInput = el("input", {
        type: "text",
        name: "tags",
        placeholder: "comma-separated tags (e.g. nginx, tls, web)",
        value: Array.isArray(existing?.tags) ? existing.tags.join(", ") : "",
      });
      cmdInput = el("textarea", {
        name: "command",
        rows: 5,
        className: "mono",
        placeholder: 'echo "Checking {{name}} ({{ip}}) on {{node}}" && uptime',
        value: existing?.command || "",
        required: true,
      });
      errEl = el("div", { className: "notice error", hidden: true });

      bodyEl.append(
        errEl,
        el(
          "div",
          { className: "form-stack" },
          el("div", { className: "field" }, el("label", { text: "Title *" }), titleInput),
          el("div", { className: "field" }, el("label", { text: "Category" }), catInput),
          el("div", { className: "field" }, el("label", { text: "Description" }), descInput),
          el("div", { className: "field" }, el("label", { text: "Tags" }), tagsInput),
          el(
            "div",
            { className: "field" },
            el("label", { text: "Command Template * (variables: {{vmid}}, {{name}}, {{node}}, {{ip}})" }),
            cmdInput
          )
        )
      );
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: isEdit ? "Save Snippet" : "Create Snippet",
        variant: "primary",
        onClick: (modal) => {
          const payload = {
            title: titleInput.value,
            category: catInput.value,
            description: descInput.value,
            tags: tagsInput.value,
            command: cmdInput.value,
          };
          const checked = validateSnippetInput(payload);
          if (!checked.valid) {
            errEl.textContent = checked.error;
            errEl.hidden = false;
            return;
          }
          try {
            if (isEdit) {
              updateSnippet(existing.id, payload);
              showToast(`Updated snippet '${checked.value.title}'`, "ok");
            } else {
              createSnippet(payload);
              showToast(`Created snippet '${checked.value.title}'`, "ok");
            }
            modal.close();
            if (typeof onSaved === "function") onSaved();
          } catch (err) {
            errEl.textContent = err.message;
            errEl.hidden = false;
          }
        },
      },
    ],
  });
}

function openExportSnippetsModal() {
  let includeBuiltinsCheck;
  let previewTa;

  const refreshJson = () => {
    previewTa.value = exportSnippetsJson({
      includeBuiltins: Boolean(includeBuiltinsCheck?.checked),
    });
  };

  openModal({
    title: "Export Command Snippets (JSON)",
    subtitle: "Download a portable JSON backup or copy it to your clipboard.",
    width: 580,
    renderBody: (bodyEl) => {
      includeBuiltinsCheck = el("input", {
        type: "checkbox",
        checked: true,
        onChange: () => refreshJson(),
      });
      previewTa = el("textarea", {
        rows: 12,
        readOnly: true,
        className: "mono",
      });
      refreshJson();
      bodyEl.append(
        el(
          "div",
          { className: "form-stack" },
          el(
            "label",
            { className: "sf-checkbox-row" },
            includeBuiltinsCheck,
            "Include built-in curated snippets"
          ),
          previewTa
        )
      );
    },
    actions: [
      { label: "Close", variant: "secondary" },
      {
        label: "Copy JSON",
        variant: "secondary",
        onClick: async () => {
          try {
            if (navigator.clipboard?.writeText) {
              await navigator.clipboard.writeText(previewTa.value);
              showToast("Copied snippets JSON to clipboard", "ok");
              return;
            }
          } catch {
            // fallback below
          }
          previewTa.select();
          showToast("Select and press Ctrl+C to copy JSON", "info");
        },
      },
      {
        label: "Download .json",
        variant: "primary",
        onClick: (modal) => {
          const blob = new Blob([previewTa.value], { type: "application/json;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = el("a", {
            href: url,
            download: "pve-panel-snippets.json",
          });
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          showToast("Downloaded pve-panel-snippets.json", "ok");
          modal.close();
        },
      },
    ],
  });
}

function openImportSnippetsModal(onImported) {
  let jsonTa;
  let modeSelect;
  let errEl;

  openModal({
    title: "Import Command Snippets (JSON)",
    subtitle: "Upload a .json file or paste snippet JSON to merge or replace custom snippets.",
    width: 580,
    renderBody: (bodyEl) => {
      errEl = el("div", { className: "notice error", hidden: true });
      const fileInput = el("input", {
        type: "file",
        accept: ".json,application/json",
        onChange: async () => {
          const f = fileInput.files?.[0];
          if (!f) return;
          if (f.size > MAX_IMPORT_BYTES) {
            errEl.textContent = "Selected file exceeds 512 KiB limit.";
            errEl.hidden = false;
            return;
          }
          const txt = await f.text();
          jsonTa.value = txt;
          errEl.hidden = true;
        },
      });
      modeSelect = el(
        "select",
        { name: "mode" },
        el("option", { value: "merge", text: "Merge with existing custom snippets (upsert by title/id)" }),
        el("option", { value: "replace", text: "Replace all custom snippets" })
      );
      jsonTa = el("textarea", {
        name: "json",
        rows: 10,
        className: "mono",
        placeholder: '{"version": 1, "snippets": [{"title": "My Check", "command": "uptime"}]}',
      });
      bodyEl.append(
        errEl,
        el(
          "div",
          { className: "form-stack" },
          el("div", { className: "field" }, el("label", { text: "Load from JSON File (optional)" }), fileInput),
          el("div", { className: "field" }, el("label", { text: "Import Mode" }), modeSelect),
          el("div", { className: "field" }, el("label", { text: "Snippets JSON" }), jsonTa)
        )
      );
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: "Validate & Import",
        variant: "primary",
        onClick: (modal) => {
          const checked = parseAndValidateSnippetsImport(jsonTa.value);
          if (!checked.valid) {
            errEl.textContent = checked.error;
            errEl.hidden = false;
            return;
          }
          try {
            const res = importSnippetsJson(jsonTa.value, { mode: modeSelect.value });
            showToast(`Imported ${res.importedCount} snippet(s)`, "ok");
            modal.close();
            if (typeof onImported === "function") onImported();
          } catch (err) {
            errEl.textContent = err.message;
            errEl.hidden = false;
          }
        },
      },
    ],
  });
}

async function executeSnippetSend(snippet, { broadcast = false } = {}) {
  const settings = loadSnippetSettings();
  const snap = getTargetSnapshot();

  if (broadcast) {
    const targets = snap.broadcastTargets.filter((t) => t && typeof t.sendText === "function");
    if (targets.length === 0) {
      showToast("No participating connected panes in Broadcast Mode.", "warn");
      return;
    }
    const perPane = targets.map((t) => {
      const vars = resolveVarsForTargetMeta(t.targetMeta);
      return {
        target: t,
        cmd: interpolateSnippetTemplate(snippet.command, vars),
      };
    });

    if (settings.appendEnter && settings.confirmBeforeEnter) {
      const ok = await confirmModal({
        title: `Broadcast Snippet to ${perPane.length} Panes?`,
        message: `Execute "${snippet.title}" with Enter (\\r) across ${perPane.length} participating pane(s)?\n\nPreview: ${perPane[0].cmd}`,
        confirmLabel: `Broadcast (${perPane.length})`,
      });
      if (!ok) return;
    }

    for (const item of perPane) {
      item.target.sendText(item.cmd, { appendEnter: settings.appendEnter });
    }
    showToast(
      `Broadcasted '${snippet.title}' to ${perPane.length} pane(s)${settings.appendEnter ? "" : " (without Enter)"}`,
      "ok"
    );
    return;
  }

  const active = snap.activeTarget;
  if (!active || typeof active.sendText !== "function") {
    showToast(
      "No active console connected. Open a Node Shell, LXC/QEMU Console, PiP, or Multi-Console first (or click Copy).",
      "warn"
    );
    return;
  }
  const vars = resolveVarsForTargetMeta(active.targetMeta);
  const cmd = interpolateSnippetTemplate(snippet.command, vars);

  if (settings.appendEnter && settings.confirmBeforeEnter) {
    const ok = await confirmModal({
      title: `Send Snippet with Enter (\\r)?`,
      message: `Target: ${active.label || vars.name}\n\nCommand:\n${cmd}`,
      confirmLabel: "Send & Execute",
    });
    if (!ok) return;
  }

  active.sendText(cmd, { appendEnter: settings.appendEnter });
  active.focus?.();
  showToast(
    `Sent '${snippet.title}' to ${active.label || vars.name}${settings.appendEnter ? "" : " (staged without Enter)"}`,
    "ok"
  );
}

function renderDrawer() {
  const root = ensureDrawerRoot();
  if (!root) return;
  root.hidden = !drawerOpen;
  if (!drawerOpen) {
    clear(root);
    return;
  }

  const settings = loadSnippetSettings();
  const snap = getTargetSnapshot();
  const activeMeta = snap.activeTarget?.targetMeta || getFallbackTargetMetaFromStore();
  const activeVars = resolveVarsForTargetMeta(activeMeta);

  // Hydrate guest IP in background if not yet cached
  if (activeMeta && (activeMeta.targetType === "qemu" || activeMeta.targetType === "lxc")) {
    hydrateGuestIpAsync(activeMeta, () => {
      if (drawerOpen) renderDrawer();
    });
  }
  for (const bt of snap.broadcastTargets) {
    if (bt?.targetMeta && (bt.targetMeta.targetType === "qemu" || bt.targetMeta.targetType === "lxc")) {
      hydrateGuestIpAsync(bt.targetMeta, () => {
        if (drawerOpen) renderDrawer();
      });
    }
  }

  const allSnippets = getAllSnippets();
  const rawState = loadSnippetsState();
  const hasBuiltinChanges =
    Object.keys(rawState.overrides).length > 0 || rawState.deletedBuiltins.length > 0;

  const categories = ["All"];
  const catSet = new Set();
  for (const s of allSnippets) {
    if (s.category && !catSet.has(s.category)) {
      catSet.add(s.category);
      categories.push(s.category);
    }
  }
  if (!categories.includes(selectedCategory)) {
    selectedCategory = "All";
  }

  const q = searchQuery.trim().toLowerCase();
  const filtered = allSnippets.filter((s) => {
    if (selectedCategory !== "All" && s.category !== selectedCategory) {
      return false;
    }
    if (!q) return true;
    return (
      s.title.toLowerCase().includes(q) ||
      s.command.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q) ||
      (s.tags || []).some((t) => t.toLowerCase().includes(q))
    );
  });

  // Preserve search input focus/selection across re-renders
  const prevSearchEl = root.querySelector(".snippets-search-input");
  const hadSearchFocus = prevSearchEl && document.activeElement === prevSearchEl;
  const selStart = hadSearchFocus ? prevSearchEl.selectionStart : null;
  const selEnd = hadSearchFocus ? prevSearchEl.selectionEnd : null;

  clear(root);

  const header = el(
    "div",
    { className: "snippets-drawer-header" },
    el(
      "div",
      { className: "snippets-title-group" },
      el("h2", { className: "snippets-drawer-title", text: "Command Snippets & Playbook" }),
      badge(`${allSnippets.length}`, "info")
    ),
    el("button", {
      type: "button",
      className: "icon-btn",
      "aria-label": "Close Snippets Drawer",
      text: "✕",
      onClick: () => closeSnippetsDrawer(),
    })
  );

  // Target + Template Variables + Persisted Execution Toggles
  const targetBadge = snap.broadcastEnabled && snap.broadcastTargets.length > 0
    ? badge(`⚡ Broadcast: ${snap.broadcastTargets.length} pane(s)`, "warn")
    : snap.activeTarget
      ? badge(
          `Active: ${snap.activeTarget.label || activeVars.name} (${snap.activeTarget.kind === "novnc" ? "noVNC Auto-Type" : "xterm.js"})`,
          "ok"
        )
      : badge("No active console connected", "muted");

  const appendEnterCb = el("input", {
    type: "checkbox",
    checked: settings.appendEnter,
    dataset: { snippetAppendEnter: "1" },
    onChange: () => {
      saveSnippetSettings({ appendEnter: appendEnterCb.checked });
      renderDrawer();
    },
  });
  const confirmEnterCb = el("input", {
    type: "checkbox",
    checked: settings.confirmBeforeEnter,
    disabled: !settings.appendEnter,
    dataset: { snippetConfirmEnter: "1" },
    onChange: () => {
      saveSnippetSettings({ confirmBeforeEnter: confirmEnterCb.checked });
      renderDrawer();
    },
  });

  const targetBar = el(
    "div",
    { className: "snippets-target-bar" },
    el("div", { className: "actions-row" }, targetBadge),
    el(
      "div",
      { className: "snippets-vars-bar" },
      badge(`{{node}}=${activeVars.node}`),
      badge(`{{vmid}}=${activeVars.vmid}`),
      badge(`{{name}}=${activeVars.name}`),
      badge(`{{ip}}=${activeVars.ip}`)
    ),
    el(
      "div",
      { className: "snippets-exec-toggles" },
      el("label", { className: "sf-checkbox-row" }, appendEnterCb, "Append Enter (\\r)"),
      el("label", { className: "sf-checkbox-row" }, confirmEnterCb, "Confirm before \\r")
    )
  );

  // Search + CRUD Toolbar + Category Pills
  const searchInput = el("input", {
    type: "search",
    className: "snippets-search-input",
    placeholder: "Search snippets, commands, or tags...",
    "aria-label": "Filter command snippets",
    value: searchQuery,
    onInput: (ev) => {
      searchQuery = ev.target.value;
      renderDrawer();
    },
  });

  const crudRow = el(
    "div",
    { className: "actions-row snippets-crud-row" },
    el("button", {
      type: "button",
      className: "btn btn-sm btn-primary",
      dataset: { snippetNew: "1" },
      text: "+ New Snippet",
      onClick: () => openSnippetEditorModal(null, () => renderDrawer()),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Import JSON",
      onClick: () => openImportSnippetsModal(() => renderDrawer()),
    }),
    el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "Export JSON",
      onClick: () => openExportSnippetsModal(),
    }),
    hasBuiltinChanges
      ? el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Reset Built-ins",
          onClick: async () => {
            const ok = await confirmModal({
              title: "Reset Built-in Snippets",
              message:
                "Restore all curated built-in operator snippets to their defaults? Your custom snippets will be preserved.",
              confirmLabel: "Reset Built-ins",
            });
            if (!ok) return;
            resetBuiltinSnippets();
            showToast("Built-in snippets restored", "ok");
            renderDrawer();
          },
        })
      : null
  );

  const catRow = el("div", { className: "pill-row snippets-cat-row" });
  for (const cat of categories) {
    catRow.appendChild(
      el("button", {
        type: "button",
        className: `btn btn-sm ${selectedCategory === cat ? "btn-primary" : "btn-secondary"}`,
        text: cat,
        onClick: () => {
          selectedCategory = cat;
          renderDrawer();
        },
      })
    );
  }

  const controls = el("div", { className: "snippets-controls" }, searchInput, crudRow, catRow);

  // Snippets List
  const listEl = el("div", { className: "snippets-list" });
  if (filtered.length === 0) {
    listEl.appendChild(
      el(
        "div",
        { className: "empty-state" },
        el("div", { className: "empty-state-title", text: "No matching snippets." }),
        el("div", {
          className: "empty-state-hint muted",
          text: "Adjust your search filter or create a new custom playbook snippet.",
        })
      )
    );
  } else {
    for (const s of filtered) {
      const interpolated = interpolateSnippetTemplate(s.command, activeVars);
      const isHighlighted = highlightedSnippetId && highlightedSnippetId === s.id;
      const card = el(
        "article",
        {
          className: `snippet-card${isHighlighted ? " is-highlighted" : ""}`,
          dataset: { snippetId: s.id },
        },
        el(
          "div",
          { className: "snippet-card-head" },
          el("strong", { className: "snippet-card-title", text: s.title }),
          el(
            "div",
            { className: "actions-row" },
            badge(s.category || "Custom"),
            s.builtin ? badge(s.modified ? "edited" : "built-in", "info") : badge("custom", "ok")
          )
        ),
        s.description
          ? el("div", { className: "snippet-card-desc muted", text: s.description })
          : null,
        el("pre", {
          className: "snippet-cmd-preview mono",
          text: interpolated,
          title: s.command !== interpolated ? `Template: ${s.command}` : s.command,
        }),
        el(
          "div",
          { className: "actions-row snippet-card-actions" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            dataset: { snippetSend: s.id },
            text: "Send to Active Console",
            onClick: () => executeSnippetSend(s, { broadcast: false }),
          }),
          snap.broadcastEnabled && snap.broadcastTargets.length > 0
            ? el("button", {
                type: "button",
                className: "btn btn-sm btn-warn",
                dataset: { snippetBroadcast: s.id },
                text: `Broadcast (${snap.broadcastTargets.length})`,
                onClick: () => executeSnippetSend(s, { broadcast: true }),
              })
            : null,
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Copy",
            onClick: async () => {
              try {
                if (navigator.clipboard?.writeText) {
                  await navigator.clipboard.writeText(interpolated);
                  showToast(`Copied '${s.title}'`, "ok");
                  return;
                }
              } catch {
                // fallback
              }
              showToast("Clipboard unavailable in this context", "warn");
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { snippetEdit: s.id },
            text: "Edit",
            onClick: () => openSnippetEditorModal(s, () => renderDrawer()),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-danger",
            dataset: { snippetDelete: s.id },
            text: "Delete",
            onClick: async () => {
              const ok = await confirmModal({
                title: `Delete Snippet`,
                message: `Delete "${s.title}"?${s.builtin ? " (Built-in snippets can be restored anytime via Reset Built-ins.)" : ""}`,
                confirmLabel: "Delete",
                danger: true,
              });
              if (!ok) return;
              deleteSnippet(s.id);
              showToast(`Deleted snippet '${s.title}'`, "ok");
              renderDrawer();
            },
          })
        )
      );
      listEl.appendChild(card);
    }
  }

  const drawerPanel = el(
    "div",
    {
      className: "snippets-drawer",
      role: "complementary",
      "aria-label": "Command Snippets & Playbook Drawer",
    },
    header,
    targetBar,
    controls,
    listEl
  );
  root.appendChild(drawerPanel);

  if (hadSearchFocus) {
    searchInput.focus();
    if (selStart !== null && selEnd !== null) {
      try {
        searchInput.setSelectionRange(selStart, selEnd);
      } catch {
        // ignore
      }
    }
  } else if (highlightedSnippetId) {
    const hiCard = listEl.querySelector(`[data-snippet-id="${highlightedSnippetId}"]`);
    hiCard?.scrollIntoView?.({ block: "nearest" });
  }
}

export function openSnippetsDrawer({ initialSearch = undefined, highlightSnippetId = null } = {}) {
  if (initialSearch !== undefined) {
    searchQuery = String(initialSearch || "");
  }
  highlightedSnippetId = highlightSnippetId || null;
  drawerOpen = true;
  renderDrawer();
}

export function closeSnippetsDrawer() {
  if (!drawerOpen) return;
  drawerOpen = false;
  highlightedSnippetId = null;
  renderDrawer();
}

export function toggleSnippetsDrawer(opts = {}) {
  if (drawerOpen) {
    closeSnippetsDrawer();
  } else {
    openSnippetsDrawer(opts);
  }
}

export function isSnippetsDrawerOpen() {
  return drawerOpen;
}

export function refreshSnippetsDrawerTarget() {
  if (drawerOpen) {
    renderDrawer();
  }
}

export function destroySnippetsDrawer() {
  drawerOpen = false;
  searchQuery = "";
  selectedCategory = "All";
  highlightedSnippetId = null;
  const root = typeof document !== "undefined" ? document.getElementById("snippets-drawer-root") : null;
  if (root) {
    root.hidden = true;
    clear(root);
  }
}

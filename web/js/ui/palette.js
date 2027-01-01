/**
 * Phase 8: Global Ctrl+K Command Palette
 * - Instant multi-token fuzzy search across Datacenter, Nodes, Guests, Storages, Pools, Tags & Commands
 * - Slash & direct commands with argument parsing:
 *   start <vmid>, stop <vmid>, shutdown <vmid>, reboot <vmid>, console <vmid|node>,
 *   snap <vmid> [name], migrate <vmid> <target-node>, new vm, new ct, top, repos [node],
 *   #<tag> / tag <tag>, pool <name>, ? / help
 * - Keyboard-first navigation (↑/↓, Ctrl+N/P, Tab autocomplete, Enter run, Esc close + focus restore)
 * - 100% XSS-safe pure DOM builders (zero innerHTML).
 */

import { apiPost } from "../lib/api.js";
import { openAdvisorModal } from "../lib/advisor.js";
import { badge, clear, el } from "../lib/dom.js";
import {
  getFleetClusters,
  getGuests,
  getNodes,
  getPools,
  getState,
  getStorages,
  openTaskInDrawer,
  requestFirewallTracerOpen,
  requestNodeNetworkSubTab,
  requestNodeSummary3dOpen,
  selectResource,
  setDrawerOpen,
  setTreeView,
  toggleDensity,
  toggleTheme,
} from "../lib/store.js";
import { openMultiConsoleWorkspace } from "./console-dock.js";
import {
  openFleetGalaxyView,
  openManageClustersModal,
  switchActiveCluster,
} from "./fleet-switcher.js";
import { confirmModal, openModal, showToast } from "./modal.js";
import { toggleTaskNotifications } from "./pwa-notify.js";
import { openSettingsModal } from "./settings-modal.js";
import { openSnippetsDrawer } from "./snippets-drawer.js";
import { runGuestPower } from "../views/guest.js";
import {
  openIacExporterModal,
  openStackDeployerModal,
} from "../views/blueprints.js";
import { openBackupNowModal, openTemplateCatalogModal } from "../views/storage.js";
import {
  openCreateLxcWizard,
  openCreateVmWizard,
  openMigrateGuestModal,
} from "../views/wizards.js";

const WORD_BOUNDARY_CHARS = new Set([" ", "/", "-", "_", ".", "#", ":", "(", ")"]);
const SNAPNAME_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,39}$/;

export const COMMAND_HELP_ITEMS = [
  {
    syntax: "start <vmid>",
    example: "start 103",
    description: "Start a stopped QEMU VM or LXC container",
  },
  {
    syntax: "stop <vmid>",
    example: "stop 103",
    description: "Force-stop a running guest (prompts confirmation)",
  },
  {
    syntax: "shutdown <vmid>",
    example: "shutdown 100",
    description: "Graceful ACPI shutdown (prompts confirmation)",
  },
  {
    syntax: "reboot <vmid>",
    example: "reboot 100",
    description: "Reboot a running guest (prompts confirmation)",
  },
  {
    syntax: "console <vmid|node>",
    example: "console 200",
    description: "Open noVNC / xterm.js console for a guest or node shell",
  },
  {
    syntax: "snap <vmid> [name]",
    example: "snap 100 pre-upgrade",
    description: "Create a snapshot (auto-names when [name] is omitted)",
  },
  {
    syntax: "migrate <vmid> <node>",
    example: "migrate 100 pve-02",
    description: "Live/offline migrate a guest to another cluster node",
  },
  {
    syntax: "new vm",
    example: "new vm",
    description: "Launch the 6-Step Create QEMU VM Wizard",
  },
  {
    syntax: "new ct",
    example: "new ct",
    description: "Launch the 5-Step Create LXC Container Wizard",
  },
  {
    syntax: "top",
    example: "top",
    description: "Jump to Datacenter Overview & Top-10 CPU/RAM/IO Consumers",
  },
  {
    syntax: "repos [node]",
    example: "repos pve-01",
    description: "Jump to Node 1-Click APT Repo Switcher & Updates",
  },
  {
    syntax: "topology [node]",
    example: "topology",
    description: "Open Interactive Network & SDN Topology Map (cluster or node)",
  },
  {
    syntax: "3d / matrix [node]",
    example: "matrix",
    description: "Open Basalt 3D Prism Datacenter Matrix (cluster or node preview)",
  },
  {
    syntax: "galaxy / fleet",
    example: "galaxy",
    description: "Open Fleet Galaxy multi-cluster overview & 3D Archipelagos",
  },
  {
    syntax: "cluster <id|manage>",
    example: "cluster edge-vn",
    description: "Switch active Proxmox VE cluster or open Manage Clusters modal",
  },
  {
    syntax: "grid [1x1|1x2|2x2] / multiconsole",
    example: "grid 2x2",
    description: "Open Multi-Console Split Grid & Broadcast Keystrokes Workspace",
  },
  {
    syntax: "snippets / playbook [query]",
    example: "snippets",
    description: "Open Command Snippets & 1-Click Playbook Drawer",
  },
  {
    syntax: "advisor / health [node]",
    example: "advisor",
    description: "Open Proactive Cluster Health & Misconfiguration Advisor",
  },
  {
    syntax: "trace [vmid|node|dc]",
    example: "trace 100",
    description: "Open Visual Firewall Packet Tracer / Dry-Run Simulator",
  },
  {
    syntax: "blueprints",
    example: "blueprints",
    description: "Open Blueprint Studio (4 built-ins + captured templates)",
  },
  {
    syntax: "stack deploy [blueprint-id]",
    example: "stack deploy builtin-k3s-stack",
    description: "Launch Multi-Guest Stack Deployer with sequential VMIDs & What-If",
  },
  {
    syntax: "export iac [vmid]",
    example: "export iac 100",
    description: "Export Guest or Blueprint to CLI, Terraform, Ansible & Cloud-Init YAML",
  },
  {
    syntax: "timemachine / journal [vmid|node]",
    example: "timemachine 100",
    description: "Open Config Time-Machine revision journal, side-by-side diff & 1-click rollback",
  },
  {
    syntax: "settings / preferences",
    example: "settings",
    description: "Open Settings & Preferences modal (server profile, advisor thresholds, console, theme & density)",
  },
  {
    syntax: "#<tag> / pool <name>",
    example: "#prod",
    description: "Jump directly to a Tag or Resource Pool view",
  },
];

let activePaletteSession = null;

function isWordBoundary(str, idx) {
  if (idx <= 0) return true;
  return WORD_BOUNDARY_CHARS.has(str[idx - 1]);
}

/**
 * Pure case-insensitive fuzzy scorer returning `{ score, matches }` or `null`.
 */
export function fuzzyScore(query, candidate) {
  const q = String(query || "").trim().toLowerCase();
  const text = String(candidate || "");
  if (!q) {
    return { score: 1, matches: [] };
  }
  if (!text) {
    return null;
  }
  const lower = text.toLowerCase();

  if (lower === q) {
    return {
      score: 1000,
      matches: Array.from({ length: q.length }, (_, i) => i),
    };
  }

  if (lower.startsWith(q)) {
    return {
      score: 700 - text.length * 0.25,
      matches: Array.from({ length: q.length }, (_, i) => i),
    };
  }

  const subIdx = lower.indexOf(q);
  if (subIdx >= 0) {
    const base = isWordBoundary(lower, subIdx) ? 520 : 420;
    return {
      score: base - subIdx * 1.5 - text.length * 0.1,
      matches: Array.from({ length: q.length }, (_, i) => subIdx + i),
    };
  }

  // Character-by-character subsequence match
  let qi = 0;
  let score = 120;
  let prevIdx = -1;
  const matches = [];

  for (let ti = 0; ti < lower.length && qi < q.length; ti++) {
    if (lower[ti] === q[qi]) {
      matches.push(ti);
      if (prevIdx === ti - 1) {
        score += 24;
      } else if (prevIdx >= 0) {
        score -= Math.min(30, (ti - prevIdx - 1) * 2);
      }
      if (isWordBoundary(lower, ti)) {
        score += 18;
      }
      prevIdx = ti;
      qi += 1;
    }
  }

  if (qi < q.length) {
    return null;
  }
  return { score: score - text.length * 0.1, matches };
}

/**
 * Scores a palette catalog item against a multi-token search query.
 */
export function scorePaletteItem(query, item) {
  const cleaned = String(query || "").trim().replace(/^\/+/, "");
  if (!cleaned) {
    return 10 + (item.boost || 0);
  }
  const tokens = cleaned.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return 10 + (item.boost || 0);
  }

  let total = item.boost || 0;
  for (const tok of tokens) {
    const candidates = [
      [item.title || "", 2.5],
      [item.id || "", 2.0],
      [item.keywords || "", 1.5],
      [item.subtitle || "", 1.0],
    ];
    let best = null;
    for (const [field, weight] of candidates) {
      if (!field) continue;
      const res = fuzzyScore(tok, field);
      if (res) {
        const weighted = res.score * weight;
        if (best === null || weighted > best) {
          best = weighted;
        }
      }
    }
    if (best === null) {
      return null;
    }
    total += best;
  }
  return total;
}

/**
 * Generates a valid Proxmox snapshot name matching `validate_snapname`.
 */
export function generateAutoSnapName(now = new Date()) {
  const d = now instanceof Date && !Number.isNaN(now.getTime()) ? now : new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return (
    `snap-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}` +
    `-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

/**
 * Mirrors backend `validate_snapname` rules (src/routes/guest.rs).
 */
export function isValidSnapName(name) {
  return (
    typeof name === "string" &&
    name.length >= 1 &&
    name.length <= 40 &&
    name.toLowerCase() !== "current" &&
    SNAPNAME_RE.test(name)
  );
}

/**
 * Returns true if the event target is an interactive text/terminal control
 * where global single-key shortcuts like `?` must not intercept input.
 */
export function isEditableTarget(target) {
  if (!target || typeof target !== "object") {
    return false;
  }
  const tag = String(target.tagName || "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  if (target.isContentEditable) {
    return true;
  }
  if (typeof target.closest === "function") {
    return Boolean(target.closest(".xterm, canvas, [contenteditable='true']"));
  }
  return false;
}

function parseGuestTags(tagStr) {
  if (!tagStr || typeof tagStr !== "string") {
    return [];
  }
  return tagStr
    .split(/[;,]/)
    .map((t) => t.trim())
    .filter(Boolean);
}

function resolveGuestArg(arg, guests) {
  if (!arg) return null;
  const raw = String(arg).trim();
  if (/^\d+$/.test(raw)) {
    const idNum = Number(raw);
    return (guests || []).find((g) => Number(g.vmid) === idNum) || null;
  }
  const lower = raw.toLowerCase();
  return (
    (guests || []).find(
      (g) =>
        String(g.name || "").toLowerCase() === lower ||
        String(g.id || "").toLowerCase() === lower
    ) || null
  );
}

function resolveNodeArg(arg, nodes) {
  if (!arg) return null;
  const lower = String(arg).trim().toLowerCase();
  return (nodes || []).find((n) => String(n.node || "").toLowerCase() === lower) || null;
}

/**
 * Pure slash / direct command parser for the Command Palette.
 * Returns a structured command descriptor, or `null` when the input is a general fuzzy search query.
 */
export function parsePaletteCommand(rawInput, context = {}) {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed) {
    return null;
  }

  const guests = Array.isArray(context.guests) ? context.guests : [];
  const nodes = Array.isArray(context.nodes) ? context.nodes : [];
  const pools = Array.isArray(context.pools) ? context.pools : [];
  const tags = Array.isArray(context.tags) ? context.tags : [];
  const clusters = Array.isArray(context.clusters) ? context.clusters : [];
  const defaultNode = context.selectedNode || nodes[0]?.node || "pve-01";

  // Quick #tag jump
  if (trimmed.startsWith("#")) {
    const tag = trimmed.slice(1).trim();
    return {
      kind: "tag",
      tag,
      matchedTags: tags.filter((t) => !tag || t.toLowerCase().includes(tag.toLowerCase())),
      valid: Boolean(tag),
      error: tag ? null : "Specify a tag name after '#' (e.g. #prod)",
    };
  }

  const isSlash = trimmed.startsWith("/");
  const body = isSlash ? trimmed.slice(1).trim() : trimmed;
  if (!body) {
    return { kind: "help", raw: rawInput, valid: true };
  }

  const parts = body.split(/\s+/);
  const verb = parts[0].toLowerCase();
  const arg1 = parts[1] || "";
  const arg2 = parts[2] || "";

  if (verb === "?" || verb === "help") {
    return { kind: "help", raw: rawInput, valid: true };
  }

  // settings / preferences / prefs
  if (
    (verb === "settings" || verb === "preferences" || verb === "prefs") &&
    parts.length === 1
  ) {
    return {
      kind: "settings",
      label: "⚙ Settings & Preferences",
      valid: true,
      error: null,
    };
  }

  // new vm / new ct (and create vm / create ct)
  if (verb === "new" || verb === "create") {
    const sub = arg1.toLowerCase();
    if (sub === "vm" || sub === "qemu") {
      return { kind: "wizard", target: "vm", node: defaultNode, valid: true, error: null };
    }
    if (sub === "ct" || sub === "lxc" || sub === "container") {
      return { kind: "wizard", target: "ct", node: defaultNode, valid: true, error: null };
    }
    if (isSlash || parts.length >= 2) {
      return {
        kind: "wizard-choice",
        node: defaultNode,
        valid: false,
        error: "Use 'new vm' or 'new ct'",
      };
    }
    return null;
  }

  // top / consumers / hogs
  if ((verb === "top" || verb === "consumers" || verb === "hogs") && parts.length === 1) {
    return {
      kind: "nav",
      resourceId: "datacenter",
      tab: "summary",
      scrollTopConsumers: true,
      label: "Datacenter Overview & Top-10 Consumers",
      valid: true,
      error: null,
    };
  }

  // galaxy / fleet
  if (
    verb === "galaxy" ||
    (verb === "fleet" && (!arg1 || arg1.toLowerCase() === "galaxy" || arg1.toLowerCase() === "all"))
  ) {
    return {
      kind: "nav",
      resourceId: "datacenter",
      tab: "galaxy",
      label: "🌐 Fleet Galaxy — All Clusters Overview & 3D Archipelagos",
      valid: true,
      error: null,
    };
  }

  // cluster <id|manage|galaxy> / clusters / switch <id>
  if (verb === "cluster" || verb === "clusters" || verb === "switch" || (verb === "fleet" && arg1)) {
    const sub = arg1.toLowerCase();
    if (!sub) {
      if (verb === "clusters") {
        return {
          kind: "fleet-manage",
          label: "Manage Proxmox VE Clusters",
          valid: true,
          error: null,
        };
      }
      if (!isSlash) return null;
      return {
        kind: "fleet-switch-candidates",
        clusters,
        valid: clusters.length > 0,
        error: clusters.length > 0 ? null : "Usage: cluster <cluster-id>",
      };
    }
    if (sub === "manage" || sub === "add" || sub === "config") {
      return {
        kind: "fleet-manage",
        label: "Manage Proxmox VE Clusters",
        valid: true,
        error: null,
      };
    }
    if (sub === "galaxy" || sub === "all") {
      return {
        kind: "nav",
        resourceId: "datacenter",
        tab: "galaxy",
        label: "🌐 Fleet Galaxy — All Clusters Overview & 3D Archipelagos",
        valid: true,
        error: null,
      };
    }
    const targetArg = parts.slice(1).join(" ").trim().toLowerCase();
    const matched = clusters.find(
      (c) =>
        String(c.id || "").toLowerCase() === targetArg ||
        String(c.name || "").toLowerCase() === targetArg
    );
    if (!matched && clusters.length > 0) {
      return {
        kind: "fleet-switch",
        clusterId: arg1,
        clusterName: null,
        valid: false,
        error: `Unknown cluster '${parts.slice(1).join(" ")}'. Available: ${clusters.map((c) => c.id).join(", ")}`,
      };
    }
    const resolvedId = matched ? matched.id : arg1;
    const resolvedName = matched ? matched.name : arg1;
    return {
      kind: "fleet-switch",
      clusterId: resolvedId,
      clusterName: resolvedName,
      label: `Switch Active Cluster → ${resolvedName} (${resolvedId})`,
      valid: true,
      error: null,
    };
  }

  // grid [1x1|1x2|2x2] / multiconsole / split
  if (
    verb === "grid" ||
    verb === "multiconsole" ||
    verb === "multi-console" ||
    verb === "split"
  ) {
    const rawLayout = arg1.toLowerCase();
    let layout = "2x2";
    if (rawLayout === "1" || rawLayout === "1x1") {
      layout = "1x1";
    } else if (rawLayout === "2" || rawLayout === "1x2" || rawLayout === "2x1") {
      layout = "1x2";
    } else if (!rawLayout || rawLayout === "4" || rawLayout === "2x2") {
      layout = "2x2";
    } else {
      return {
        kind: "multiconsole",
        layout: null,
        valid: false,
        error: `Unknown grid layout '${arg1}'. Use 1x1, 1x2, or 2x2.`,
      };
    }
    return {
      kind: "multiconsole",
      layout,
      label: `Multi-Console Split Grid (${layout}) & Broadcast`,
      valid: true,
      error: null,
    };
  }

  // snippets / playbook [query]
  if (
    verb === "snippets" ||
    verb === "snippet" ||
    verb === "playbook" ||
    verb === "playbooks"
  ) {
    const query = parts.slice(1).join(" ").trim();
    return {
      kind: "snippets",
      query,
      label: query
        ? `Command Snippets Drawer (filter: "${query}")`
        : "Command Snippets & 1-Click Playbook Drawer",
      valid: true,
      error: null,
    };
  }

  // blueprints / blueprint / studio
  if (verb === "blueprints" || verb === "blueprint" || verb === "studio") {
    return {
      kind: "nav",
      resourceId: "datacenter",
      tab: "blueprints",
      label: "Blueprint Studio — Built-in & Captured Templates",
      valid: true,
      error: null,
    };
  }

  // stack [deploy] [blueprint-id]
  if (verb === "stack" || verb === "stack-deploy") {
    const bpArg = arg1.toLowerCase() === "deploy" ? arg2 : arg1;
    return {
      kind: "stack-deploy",
      blueprintId: bpArg || null,
      label: bpArg
        ? `Multi-Guest Stack Deployer — ${bpArg}`
        : "Multi-Guest Stack Deployer Wizard",
      valid: true,
      error: null,
    };
  }

  // export [iac] [vmid|blueprint-id] / iac [vmid|blueprint-id]
  if (verb === "export" || verb === "iac") {
    const targetArg = verb === "export" && arg1.toLowerCase() === "iac" ? arg2 : arg1;
    if (!targetArg) {
      return {
        kind: "export-iac",
        guest: null,
        blueprintId: null,
        label: "CLI / IaC Code Exporter (Current Guest or Blueprint)",
        valid: true,
        error: null,
      };
    }
    const matchedGuest = resolveGuestArg(targetArg, guests);
    if (matchedGuest) {
      return {
        kind: "export-iac",
        guest: matchedGuest,
        blueprintId: null,
        label: `Export / IaC — ${matchedGuest.type === "qemu" ? "VM" : "CT"} ${matchedGuest.vmid} (${matchedGuest.name || matchedGuest.id})`,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "export-iac",
      guest: null,
      blueprintId: targetArg,
      label: `Export / IaC — Blueprint ${targetArg}`,
      valid: true,
      error: null,
    };
  }

  // trace [vmid|node|dc] / fwsim / packet-tracer
  if (verb === "trace" || verb === "fwsim" || verb === "packet-tracer") {
    if (!arg1) {
      return {
        kind: "firewall-trace",
        targetScope: "current",
        resourceId: null,
        node: null,
        guest: null,
        label: "Visual Firewall Packet Tracer (Current Context)",
        valid: true,
        error: null,
      };
    }
    const sub = arg1.toLowerCase();
    if (sub === "dc" || sub === "datacenter" || sub === "cluster" || sub === "all") {
      return {
        kind: "firewall-trace",
        targetScope: "datacenter",
        resourceId: "datacenter",
        node: null,
        guest: null,
        label: "Firewall Packet Tracer — Datacenter",
        valid: true,
        error: null,
      };
    }
    const matchedNode = resolveNodeArg(arg1, nodes);
    if (matchedNode) {
      return {
        kind: "firewall-trace",
        targetScope: "node",
        resourceId: `node/${matchedNode.node}`,
        node: matchedNode.node,
        guest: null,
        label: `Firewall Packet Tracer — Node ${matchedNode.node}`,
        valid: true,
        error: null,
      };
    }
    const matchedGuest = resolveGuestArg(arg1, guests);
    if (matchedGuest) {
      if (matchedGuest.template) {
        return {
          kind: "firewall-trace",
          targetScope: "guest",
          resourceId: null,
          node: matchedGuest.node,
          guest: matchedGuest,
          valid: false,
          error: `Template ${matchedGuest.vmid} does not support live firewall packet tracing`,
        };
      }
      return {
        kind: "firewall-trace",
        targetScope: "guest",
        resourceId: matchedGuest.id || `${matchedGuest.type}/${matchedGuest.vmid}`,
        node: matchedGuest.node,
        guest: matchedGuest,
        label: `Firewall Packet Tracer — ${matchedGuest.type === "qemu" ? "VM" : "CT"} ${matchedGuest.vmid} (${matchedGuest.name || matchedGuest.id})`,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "firewall-trace",
      targetScope: null,
      resourceId: null,
      node: null,
      guest: null,
      valid: false,
      error: `Unknown trace target '${arg1}'. Use a VMID, node name, or 'dc'.`,
    };
  }

  // advisor / health / doctor [node]
  if (verb === "advisor" || verb === "health" || verb === "doctor") {
    if (arg1) {
      const matched = resolveNodeArg(arg1, nodes);
      if (!matched && nodes.length > 0) {
        return {
          kind: "advisor",
          node: arg1,
          valid: false,
          error: `Unknown node '${arg1}'. Available nodes: ${nodes.map((n) => n.node).join(", ")}`,
        };
      }
      const targetNode = matched ? matched.node : arg1;
      return {
        kind: "advisor",
        node: targetNode,
        label: `Proactive Health Advisor — ${targetNode}`,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "advisor",
      node: null,
      label: "Proactive Cluster Health & Misconfiguration Advisor",
      valid: true,
      error: null,
    };
  }

  // 3d / matrix [node] / prism [node] / basalt [node]
  if (verb === "3d" || verb === "matrix" || verb === "prism" || verb === "basalt") {
    if (!arg1 || arg1.toLowerCase() === "cluster" || arg1.toLowerCase() === "all") {
      return {
        kind: "nav",
        resourceId: "datacenter",
        tab: "matrix",
        label: "Basalt 3D Prism Datacenter Matrix",
        valid: true,
        error: null,
      };
    }
    const matched = resolveNodeArg(arg1, nodes);
    if (!matched && nodes.length > 0) {
      return {
        kind: "nav",
        resourceId: null,
        tab: "matrix",
        node: arg1,
        valid: false,
        error: `Unknown node '${arg1}'. Available nodes: ${nodes.map((n) => n.node).join(", ")}`,
      };
    }
    const targetNode = matched ? matched.node : arg1;
    return {
      kind: "nav",
      resourceId: `node/${targetNode}`,
      tab: "summary",
      openNode3d: true,
      node: targetNode,
      label: `Basalt 3D Node Preview — ${targetNode}`,
      valid: true,
      error: null,
    };
  }

  // timemachine / time-machine / journal [vmid|node]
  if (
    verb === "timemachine" ||
    verb === "time-machine" ||
    verb === "journal" ||
    (verb === "time" && arg1.toLowerCase() === "machine")
  ) {
    const targetArg = verb === "time" ? arg2 : arg1;
    if (targetArg) {
      const matchedGuest = resolveGuestArg(targetArg, guests);
      if (matchedGuest) {
        const prefix = matchedGuest.type === "qemu" ? "VM" : "CT";
        return {
          kind: "nav",
          resourceId: matchedGuest.id,
          tab: "timemachine",
          label: `Config Time-Machine — ${prefix} ${matchedGuest.vmid} (${matchedGuest.name || matchedGuest.id})`,
          valid: true,
          error: null,
        };
      }
      const matchedNode = resolveNodeArg(targetArg, nodes);
      if (matchedNode) {
        return {
          kind: "nav",
          resourceId: `node/${matchedNode.node}`,
          tab: "network",
          networkSubTab: "timemachine",
          node: matchedNode.node,
          label: `Config Time-Machine — Node ${matchedNode.node} Network`,
          valid: true,
          error: null,
        };
      }
      if (guests.length > 0 || nodes.length > 0) {
        return {
          kind: "nav",
          resourceId: null,
          tab: "timemachine",
          valid: false,
          error: `Unknown guest or node '${targetArg}' for Time-Machine`,
        };
      }
    }
    const selId = String(context.selectedId || "");
    if (selId.startsWith("qemu/") || selId.startsWith("lxc/")) {
      return {
        kind: "nav",
        resourceId: selId,
        tab: "timemachine",
        label: `Config Time-Machine — ${selId}`,
        valid: true,
        error: null,
      };
    }
    if (selId.startsWith("node/")) {
      const nodeName = selId.slice(5);
      return {
        kind: "nav",
        resourceId: selId,
        tab: "network",
        networkSubTab: "timemachine",
        node: nodeName,
        label: `Config Time-Machine — Node ${nodeName} Network`,
        valid: true,
        error: null,
      };
    }
    const fallbackGuest = guests.find((g) => Number(g.vmid) === 100) || guests[0];
    if (fallbackGuest) {
      const prefix = fallbackGuest.type === "qemu" ? "VM" : "CT";
      return {
        kind: "nav",
        resourceId: fallbackGuest.id,
        tab: "timemachine",
        label: `Config Time-Machine — ${prefix} ${fallbackGuest.vmid} (${fallbackGuest.name || fallbackGuest.id})`,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "nav",
      resourceId: `node/${defaultNode}`,
      tab: "network",
      networkSubTab: "timemachine",
      node: defaultNode,
      label: `Config Time-Machine — Node ${defaultNode} Network`,
      valid: true,
      error: null,
    };
  }

  // topology [node] / topo [node] / netmap [node]
  if (verb === "topology" || verb === "topo" || verb === "netmap") {
    if (!arg1 || arg1.toLowerCase() === "cluster" || arg1.toLowerCase() === "all") {
      return {
        kind: "nav",
        resourceId: "datacenter",
        tab: "topology",
        label: "Cluster Network & SDN Topology Map",
        valid: true,
        error: null,
      };
    }
    const matched = resolveNodeArg(arg1, nodes);
    if (!matched && nodes.length > 0) {
      return {
        kind: "nav",
        resourceId: null,
        tab: "topology",
        node: arg1,
        valid: false,
        error: `Unknown node '${arg1}'. Available nodes: ${nodes.map((n) => n.node).join(", ")}`,
      };
    }
    const targetNode = matched ? matched.node : arg1;
    return {
      kind: "nav",
      resourceId: `node/${targetNode}`,
      tab: "network",
      networkSubTab: "topology",
      node: targetNode,
      label: `Node Network Topology Map — ${targetNode}`,
      valid: true,
      error: null,
    };
  }

  // repos [node] / apt [node]
  if (verb === "repos" || verb === "repo" || verb === "apt") {
    if (arg1) {
      const matched = resolveNodeArg(arg1, nodes);
      if (!matched && nodes.length > 0) {
        return {
          kind: "nav",
          resourceId: null,
          tab: "apt",
          node: arg1,
          valid: false,
          error: `Unknown node '${arg1}'. Available nodes: ${nodes.map((n) => n.node).join(", ")}`,
        };
      }
      const targetNode = matched ? matched.node : arg1;
      return {
        kind: "nav",
        resourceId: `node/${targetNode}`,
        tab: "apt",
        node: targetNode,
        label: `1-Click APT Repo Switcher — ${targetNode}`,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "nav",
      resourceId: `node/${defaultNode}`,
      tab: "apt",
      node: defaultNode,
      label: `1-Click APT Repo Switcher — ${defaultNode}`,
      valid: true,
      error: null,
    };
  }

  // tag <name>
  if (verb === "tag") {
    if (!arg1 && !isSlash) {
      return null;
    }
    return {
      kind: "tag",
      tag: arg1,
      matchedTags: tags.filter((t) => !arg1 || t.toLowerCase().includes(arg1.toLowerCase())),
      valid: Boolean(arg1),
      error: arg1 ? null : "Usage: tag <tag-name>",
    };
  }

  // pool <name>
  if (verb === "pool") {
    if (!arg1 && !isSlash) {
      return null;
    }
    const poolNames = pools.map((p) => (typeof p === "string" ? p : p.pool)).filter(Boolean);
    return {
      kind: "pool",
      pool: arg1,
      matchedPools: poolNames.filter((p) => !arg1 || p.toLowerCase().includes(arg1.toLowerCase())),
      valid: Boolean(arg1),
      error: arg1 ? null : "Usage: pool <pool-name>",
    };
  }

  // Guest power commands: start / stop / shutdown / reboot
  if (verb === "start" || verb === "stop" || verb === "shutdown" || verb === "reboot") {
    if (!arg1) {
      if (!isSlash) return null;
      return {
        kind: "guest-power",
        action: verb,
        guest: null,
        destructive: verb !== "start",
        valid: false,
        error: `Usage: ${verb} <vmid>`,
      };
    }
    const guest = resolveGuestArg(arg1, guests);
    if (!guest) {
      return {
        kind: "guest-power",
        action: verb,
        arg: arg1,
        guest: null,
        destructive: verb !== "start",
        valid: false,
        error: `Guest '${arg1}' not found in cluster`,
      };
    }
    if (guest.template) {
      return {
        kind: "guest-power",
        action: verb,
        guest,
        destructive: verb !== "start",
        valid: false,
        error: `Cannot ${verb} template ${guest.vmid} (${guest.name || guest.id})`,
      };
    }
    return {
      kind: "guest-power",
      action: verb,
      guest,
      destructive: verb !== "start",
      valid: true,
      error: null,
    };
  }

  // console / term / shell / vnc <vmid|node>
  if (verb === "console" || verb === "term" || verb === "shell" || verb === "vnc") {
    if (!arg1) {
      if (!isSlash) return null;
      return {
        kind: "guest-console",
        guest: null,
        valid: false,
        error: `Usage: ${verb} <vmid|node>`,
      };
    }
    const matchedNode = resolveNodeArg(arg1, nodes);
    if (matchedNode) {
      return {
        kind: "node-shell",
        node: matchedNode.node,
        valid: true,
        error: null,
      };
    }
    const guest = resolveGuestArg(arg1, guests);
    if (!guest) {
      return {
        kind: "guest-console",
        arg: arg1,
        guest: null,
        valid: false,
        error: `Guest or node '${arg1}' not found`,
      };
    }
    if (guest.template) {
      return {
        kind: "guest-console",
        guest,
        valid: false,
        error: `Template ${guest.vmid} does not have an interactive console`,
      };
    }
    return {
      kind: "guest-console",
      guest,
      valid: true,
      error: null,
    };
  }

  // snap / snapshot <vmid> [name]
  if (verb === "snap" || verb === "snapshot") {
    if (!arg1) {
      if (!isSlash) return null;
      return {
        kind: "guest-snap",
        guest: null,
        snapname: null,
        autoNamed: false,
        valid: false,
        error: "Usage: snap <vmid> [snapshot-name]",
      };
    }
    const guest = resolveGuestArg(arg1, guests);
    if (!guest) {
      return {
        kind: "guest-snap",
        arg: arg1,
        guest: null,
        snapname: arg2 || null,
        autoNamed: !arg2,
        valid: false,
        error: `Guest '${arg1}' not found in cluster`,
      };
    }
    if (guest.template) {
      return {
        kind: "guest-snap",
        guest,
        snapname: arg2 || null,
        autoNamed: !arg2,
        valid: false,
        error: `Cannot snapshot template ${guest.vmid}`,
      };
    }
    if (arg2) {
      if (!isValidSnapName(arg2)) {
        return {
          kind: "guest-snap",
          guest,
          snapname: arg2,
          autoNamed: false,
          valid: false,
          error:
            "Snapshot name must start with a letter, max 40 chars, only [a-zA-Z0-9_-], and not 'current'",
        };
      }
      return {
        kind: "guest-snap",
        guest,
        snapname: arg2,
        autoNamed: false,
        valid: true,
        error: null,
      };
    }
    return {
      kind: "guest-snap",
      guest,
      snapname: generateAutoSnapName(context.now),
      autoNamed: true,
      valid: true,
      error: null,
    };
  }

  // migrate <vmid> [target-node]
  if (verb === "migrate") {
    if (!arg1) {
      if (!isSlash) return null;
      return {
        kind: "guest-migrate",
        guest: null,
        targetNode: null,
        valid: false,
        error: "Usage: migrate <vmid> <target-node>",
      };
    }
    const guest = resolveGuestArg(arg1, guests);
    if (!guest) {
      return {
        kind: "guest-migrate",
        arg: arg1,
        guest: null,
        targetNode: arg2 || null,
        valid: false,
        error: `Guest '${arg1}' not found in cluster`,
      };
    }
    if (!arg2) {
      const candidateNodes = nodes.filter((n) => n.node !== guest.node);
      return {
        kind: "guest-migrate-candidates",
        guest,
        candidateNodes,
        valid: candidateNodes.length > 0,
        error:
          candidateNodes.length > 0
            ? null
            : `No other cluster nodes available to migrate ${guest.vmid} from ${guest.node}`,
      };
    }
    const target = resolveNodeArg(arg2, nodes);
    if (!target) {
      return {
        kind: "guest-migrate",
        guest,
        targetNode: arg2,
        valid: false,
        error: `Target node '${arg2}' not found. Available: ${nodes.map((n) => n.node).join(", ")}`,
      };
    }
    if (target.node === guest.node) {
      return {
        kind: "guest-migrate",
        guest,
        targetNode: target.node,
        valid: false,
        error: `Guest ${guest.vmid} is already running on ${guest.node}`,
      };
    }
    return {
      kind: "guest-migrate",
      guest,
      targetNode: target.node,
      valid: true,
      error: null,
    };
  }

  return null;
}

function getSelectedNodeName() {
  const st = getState();
  if (st.selectedId?.startsWith("node/")) {
    return st.selectedId.slice(5);
  }
  const guest = getGuests().find((g) => g.id === st.selectedId);
  if (guest?.node) return guest.node;
  const storage = getStorages().find((s) => s.id === st.selectedId);
  if (storage?.node) return storage.node;
  return getNodes()[0]?.node || "pve-01";
}

function collectClusterTags(guests) {
  const set = new Set();
  for (const g of guests) {
    for (const tag of parseGuestTags(g.tags)) {
      set.add(tag);
    }
  }
  return Array.from(set).sort((a, b) => a.localeCompare(b));
}

async function executeConfirmedGuestPower(guest, action) {
  await runGuestPower(guest, action);
}

async function executeSnapshotCreate(guest, snapname) {
  try {
    const res = await apiPost(
      `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/snapshots`,
      {
        snapname,
        description: "Created via Command Palette",
        vmstate: false,
      }
    );
    showToast(`Created snapshot '${snapname}' on ${guest.type}/${guest.vmid}`, "ok");
    const upid = res?.data;
    if (typeof upid === "string" && upid.startsWith("UPID:")) {
      openTaskInDrawer(upid);
    }
    selectResource(guest.id, "snapshots");
  } catch (err) {
    showToast(`Snapshot failed for ${guest.vmid}: ${err.message}`, "err");
  }
}

async function executeDirectMigrate(guest, targetNode) {
  const modeLabel = guest.status === "running" ? "online" : "offline";
  const ok = await confirmModal({
    title: `Migrate ${guest.type.toUpperCase()} ${guest.vmid}`,
    message: `Migrate ${guest.name || guest.vmid} from ${guest.node} to ${targetNode} (${modeLabel}, with local disks)?`,
    confirmLabel: "Migrate Now",
  });
  if (!ok) return;
  try {
    const res = await apiPost(
      `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/migrate`,
      {
        target: targetNode,
        online: guest.status === "running",
        with_local_disks: true,
      }
    );
    showToast(
      `Migrated ${guest.type}/${guest.vmid} from ${guest.node} → ${targetNode}`,
      "ok"
    );
    const upid = res?.data?.upid;
    if (typeof upid === "string" && upid.startsWith("UPID:")) {
      openTaskInDrawer(upid);
    }
  } catch (err) {
    showToast(`Migration failed for ${guest.vmid}: ${err.message}`, "err");
  }
}

function buildCatalogItems({ onElevateTicket } = {}) {
  const state = getState();
  const nodes = getNodes();
  const guests = getGuests();
  const storages = getStorages();
  const pools = getPools();
  const clusters = getFleetClusters();
  const tags = collectClusterTags(guests);
  const activeNode = getSelectedNodeName();
  const items = [];

  for (const c of clusters) {
    items.push({
      id: `fleet/switch/${c.id}`,
      category: "Fleet",
      title: `Switch Cluster → ${c.name} (${c.id})`,
      subtitle: c.health?.online
        ? `${c.health.online_nodes}/${c.health.total_nodes} nodes · ${c.health.running_guests}/${c.health.total_guests} guests`
        : "Offline / pending auth",
      keywords: `cluster switch fleet ${c.id} ${c.name}`,
      badgeText: c.active ? "active" : "switch",
      badgeVariant: c.active ? "ok" : "info",
      autocompleteText: `cluster ${c.id}`,
      boost: 21,
      run: () => switchActiveCluster(c.id),
    });
  }

  // 1. High-value Commands & Wizards
  items.push(
    {
      id: "cmd/new-vm",
      category: "Commands",
      title: "+ New VM — Create QEMU Virtual Machine",
      subtitle: `6-Step Wizard (default node: ${activeNode})`,
      keywords: "new vm create qemu wizard win11 iso",
      badgeText: "new vm",
      autocompleteText: "new vm",
      boost: 25,
      run: () => openCreateVmWizard({ defaultNode: activeNode }),
    },
    {
      id: "cmd/new-ct",
      category: "Commands",
      title: "+ New CT — Create LXC Container",
      subtitle: `5-Step Wizard (default node: ${activeNode})`,
      keywords: "new ct lxc container create wizard template",
      badgeText: "new ct",
      autocompleteText: "new ct",
      boost: 24,
      run: () => openCreateLxcWizard({ defaultNode: activeNode }),
    },
    {
      id: "cmd/top",
      category: "Commands",
      title: "Top Consumers — Datacenter Overview & Top-10 CPU/RAM/IO",
      subtitle: "Cluster gauges and busiest VMs & containers",
      keywords: "top consumers hogs overview datacenter cpu ram io",
      badgeText: "top",
      autocompleteText: "top",
      boost: 22,
      run: () => {
        selectResource("datacenter", "summary");
        requestAnimationFrame(() => {
          document
            .querySelector(".top-consumers-list")
            ?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
      },
    },
    {
      id: "cmd/repos",
      category: "Commands",
      title: `1-Click APT Repo Switcher & Updates (${activeNode})`,
      subtitle: "Enterprise ↔ No-Subscription ↔ Ceph repositories",
      keywords: "repos apt updates subscription enterprise nosubscription ceph",
      badgeText: "repos",
      autocompleteText: `repos ${activeNode}`,
      boost: 22,
      run: () => selectResource(`node/${activeNode}`, "apt"),
    },
    {
      id: "cmd/matrix-3d",
      category: "Commands",
      title: "◈ 3D Matrix — Basalt 3D Prism Datacenter Twin",
      subtitle: "60 FPS Canvas 3D Node Islands, Hex/Oct Guest Prisms, Particle Arcs & Drag-to-Migrate",
      keywords: "3d matrix prism basalt twin xmap islands columns particles drag migrate",
      badgeText: "3d",
      autocompleteText: "matrix",
      boost: 25,
      run: () => selectResource("datacenter", "matrix"),
    },
    {
      id: "cmd/fleet-galaxy",
      category: "Fleet",
      title: "🌐 Fleet Galaxy — All Clusters Overview & 3D Archipelagos",
      subtitle: "Global nodes, quorum, CPU/RAM/Storage, cross-cluster Advisor & Top-10 consumers",
      keywords: "galaxy fleet clusters all multi-cluster archipelago overview global",
      badgeText: "galaxy",
      autocompleteText: "galaxy",
      boost: 26,
      run: () => openFleetGalaxyView(),
    },
    {
      id: "cmd/fleet-manage",
      category: "Fleet",
      title: "⚙ Manage Clusters — Switch / Add / Remove Runtime Profiles",
      subtitle: "Inspect registered Proxmox clusters or attach a new runtime cluster",
      keywords: "clusters manage fleet add runtime switch profile",
      badgeText: "clusters",
      autocompleteText: "clusters",
      boost: 22,
      run: () => openManageClustersModal(),
    },
    {
      id: "cmd/topology",
      category: "Commands",
      title: "Network & SDN Topology Map (Cluster)",
      subtitle: "Interactive SVG graph: Physical NICs → Bonds → Bridges/SDN → VLANs → Guests",
      keywords: "topology topo netmap network sdn vmbr bond vlan graph map",
      badgeText: "topology",
      autocompleteText: "topology",
      boost: 23,
      run: () => selectResource("datacenter", "topology"),
    },
    {
      id: "cmd/multiconsole",
      category: "Commands",
      title: "⊞ Multi-Console Split Grid (1×1 / 1×2 / 2×2) & Broadcast",
      subtitle: "Run simultaneous Node Shells, LXC terminals & QEMU noVNC with Broadcast Keystrokes",
      keywords: "grid multiconsole multi-console split broadcast pip console terminal vnc",
      badgeText: "grid",
      autocompleteText: "grid 2x2",
      boost: 24,
      run: () => openMultiConsoleWorkspace({ layout: "2x2" }),
    },
    {
      id: "cmd/snippets",
      category: "Commands",
      title: ">_ Command Snippets & 1-Click Playbook Drawer",
      subtitle: "Curated operator playbooks with {{vmid}}/{{name}}/{{node}}/{{ip}} interpolation & CRUD",
      keywords: "snippets snippet playbook commands scripts qemu-guest-agent triage docker",
      badgeText: "snippets",
      autocompleteText: "snippets",
      boost: 23,
      run: () => openSnippetsDrawer(),
    },
    {
      id: "cmd/advisor",
      category: "Commands",
      title: "Proactive Health Advisor — Cluster Findings & 1-Click Fixes",
      subtitle: "Memory overcommit, unprotected guests, aged snapshots, agent mismatch & repo checks",
      keywords: "advisor health doctor overcommit backup snapshots agent enterprise repo warnings",
      badgeText: "advisor",
      autocompleteText: "advisor",
      boost: 24,
      run: () => openAdvisorModal(),
    },
    {
      id: "cmd/time-machine",
      category: "Commands",
      title: "⏱ Config Time-Machine — Revision Journal, Diff & 1-Click Rollback",
      subtitle: "Inspect before/after config history for Guests, Node Networks & Firewall rules",
      keywords: "timemachine time-machine journal history revision diff rollback undo audit",
      badgeText: "journal",
      autocompleteText: "timemachine 100",
      boost: 24,
      run: () => {
        const selId = String(getState().selectedId || "");
        if (selId.startsWith("qemu/") || selId.startsWith("lxc/")) {
          selectResource(selId, "timemachine");
        } else if (selId.startsWith("node/")) {
          requestNodeNetworkSubTab("timemachine");
          selectResource(selId, "network");
        } else {
          const g = guests.find((item) => Number(item.vmid) === 100) || guests[0];
          if (g) {
            selectResource(g.id, "timemachine");
          } else {
            requestNodeNetworkSubTab("timemachine");
            selectResource(`node/${activeNode}`, "network");
          }
        }
      },
    },
    {
      id: "cmd/firewall-trace",
      category: "Commands",
      title: "Firewall Packet Tracer — Dry-Run Simulator",
      subtitle: "Trace IN/OUT packets through Datacenter -> Node -> Guest -> NIC -> IPSets/Groups -> Policy",
      keywords: "trace firewall packet tracer simulator dry-run accept drop reject ipset security group",
      badgeText: "trace",
      autocompleteText: "trace",
      boost: 25,
      run: () => openFirewallTraceTarget({ targetScope: "current" }),
    },
    {
      id: "cmd/blueprints",
      category: "Commands",
      title: "Blueprint Studio — Built-in & Captured Templates",
      subtitle: "Ubuntu Docker, Alpine LXC, 3-Node K3s Stack, Windows 11 OVMF + Captured Guests",
      keywords: "blueprints blueprint studio templates k3s docker alpine win11 capture",
      badgeText: "blueprints",
      autocompleteText: "blueprints",
      boost: 26,
      run: () => selectResource("datacenter", "blueprints"),
    },
    {
      id: "cmd/stack-deploy",
      category: "Commands",
      title: "🚀 Stack Deployer — Multi-VM Sequential Provisioning",
      subtitle: "Auto-allocate sequential VMIDs, hostnames & static CIDRs with U6 What-If preview",
      keywords: "stack deploy multi-vm k3s cluster deployer nextid cidr what-if",
      badgeText: "stack",
      autocompleteText: "stack deploy builtin-k3s-stack",
      boost: 25,
      run: () => openStackDeployerModal({}),
    },
    {
      id: "cmd/export-iac",
      category: "Commands",
      title: "⟨/⟩ Export / IaC — Proxmox CLI, Terraform, Ansible & Cloud-Init",
      subtitle: "Copy-ready syntax-highlighted code with default <REDACTED_PASSWORD> scrubbing",
      keywords: "export iac terraform ansible cloud-init qm pct cli hcl yaml code",
      badgeText: "iac",
      autocompleteText: "export iac 100",
      boost: 25,
      run: () => {
        const st = getState();
        const selected = getGuests().find((g) => g.id === st.selectedId) || getGuests()[0];
        if (selected) {
          openIacExporterModal({ guest: selected });
        } else {
          selectResource("datacenter", "blueprints");
        }
      },
    },
    {
      id: "cmd/backup-now",
      category: "Commands",
      title: "Backup Guest Now (vzdump)...",
      subtitle: "Run immediate backup with retention notes & protection",
      keywords: "backup vzdump archive pbs snapshot",
      badgeText: "backup",
      boost: 10,
      run: () => openBackupNowModal({ defaultNode: activeNode }),
    },
    {
      id: "cmd/aplinfo",
      category: "Commands",
      title: "CT Template Catalog (/aplinfo)...",
      subtitle: "Download Official Proxmox & TurnKey Linux container templates",
      keywords: "templates aplinfo turnkey lxc download",
      badgeText: "templates",
      boost: 10,
      run: () => openTemplateCatalogModal({ node: activeNode }),
    },
    {
      id: "open-settings",
      category: "Settings",
      title: "⚙ Settings & Preferences",
      subtitle: "Server profile, advisor thresholds, console font/scrollback, theme & density",
      keywords: "settings preferences prefs theme density console font scrollback advisor thresholds profile",
      badgeText: "settings",
      badgeVariant: "info",
      autocompleteText: "settings",
      boost: 26,
      run: () => openSettingsModal(),
    },
    {
      id: "cmd/toggle-theme",
      category: "Settings",
      title: `Toggle Theme (currently ${state.theme})`,
      subtitle: "Switch between Dark and Light operator themes",
      keywords: "theme dark light appearance settings",
      badgeText: "theme",
      run: () => toggleTheme(),
    },
    {
      id: "cmd/toggle-density",
      category: "Settings",
      title: `Toggle UI Density (currently ${state.density})`,
      subtitle: "Switch between Comfortable and Compact table/tree density",
      keywords: "density compact comfortable cozy spacing table rows settings",
      badgeText: "density",
      boost: 14,
      run: () => toggleDensity(),
    },
    {
      id: "cmd/notifications",
      category: "Settings",
      title: "Toggle Desktop Task Notifications (UPID Bell)",
      subtitle: "Opt in or mute OS desktop alerts when background UPID tasks finish or fail",
      keywords: "notifications notify bell desktop pwa upid alerts tasks settings",
      badgeText: "notify",
      boost: 12,
      run: () => toggleTaskNotifications(),
    },
    {
      id: "cmd/toggle-tasks",
      category: "Settings",
      title: state.drawerOpen ? "Collapse Bottom UPID Tasks Drawer" : "Expand Bottom UPID Tasks Drawer",
      subtitle: "View live Proxmox cluster task logs",
      keywords: "tasks upid logs drawer bottom settings",
      badgeText: "tasks",
      run: () => setDrawerOpen(!getState().drawerOpen),
    },
    {
      id: "cmd/tree-server",
      category: "Settings",
      title: "Resource Tree: Server View",
      subtitle: "Group guests and storages under their cluster nodes",
      keywords: "tree view server nodes settings",
      badgeText: "view",
      run: () => setTreeView("server"),
    },
    {
      id: "cmd/tree-tag",
      category: "Settings",
      title: "Resource Tree: Tag View",
      subtitle: "Group guests by Proxmox tags",
      keywords: "tree view tag tags settings",
      badgeText: "view",
      run: () => setTreeView("tag"),
    },
    {
      id: "cmd/tree-pool",
      category: "Settings",
      title: "Resource Tree: Pool View",
      subtitle: "Group guests by Resource Pools",
      keywords: "tree view pool pools settings",
      badgeText: "view",
      run: () => setTreeView("pool"),
    }
  );

  if (typeof onElevateTicket === "function" && (state.auth.mode === "appliance" || !state.auth.has_ticket)) {
    items.push({
      id: "cmd/elevate-ticket",
      category: "Settings",
      title: "Elevate Proxmox Ticket (JIT Shell Auth)...",
      subtitle: "Cache a 2h PVEAuthCookie for Node Shell & LXC Console",
      keywords: "elevate ticket auth shell termproxy appliance settings",
      badgeText: "auth",
      run: () => onElevateTicket(),
    });
  }

  // 2. Datacenter Targets
  const dcTabs = [
    ["summary", "Datacenter Summary & Overview", "cluster quorum overview top"],
    ["matrix", "Datacenter Basalt 3D Prism Matrix", "3d matrix basalt prism twin islands columns xmap"],
    ["blueprints", "Datacenter Blueprint Studio & IaC Exporter", "blueprints studio stack deploy iac terraform ansible cloud-init"],
    ["advisor", "Datacenter Proactive Health Advisor", "advisor health warnings overcommit backup snapshots agent repo"],
    ["bulk", "Datacenter Bulk Guest Operations", "bulk start stop migrate snapshot tags"],
    ["storage", "Datacenter Storage Plugins (/cluster/storage)", "storage nfs cifs pbs rbd zfs lvm"],
    ["backup", "Datacenter Backup Jobs & ZFS Replication", "backup replication schedule zfssync"],
    ["ha", "Datacenter High Availability (HA)", "ha resources groups maintenance"],
    ["sdn", "Datacenter SDN (Zones, VNets, Subnets, Apply)", "sdn zone vnet subnet evpn vxlan"],
    ["topology", "Datacenter Network & SDN Topology Map", "topology topo network sdn graph vmbr bond vlan map"],
    ["firewall", "Datacenter Firewall & Anti-Lockout Guard", "firewall rules ipset alias security group lockout"],
    ["access", "Access Control (Users, API Tokens, ACLs, Roles, 2FA)", "rbac users tokens acl roles realms tfa"],
    ["notifications", "Datacenter Notifications & ACME", "notifications smtp gotify webhook acme"],
    ["compat", "Cluster Status & PVE 6–9 Compatibility Matrix", "cluster compat capabilities version"],
  ];
  for (const [tabId, title, keywords] of dcTabs) {
    items.push({
      id: `datacenter/${tabId}`,
      category: "Datacenter",
      title,
      subtitle: `Datacenter · ${tabId}`,
      keywords,
      badgeText: "DC",
      run: () => selectResource("datacenter", tabId),
    });
  }

  // 3. Nodes & Node Admin Sub-targets
  for (const n of nodes) {
    items.push(
      {
        id: n.id || `node/${n.node}`,
        category: "Nodes",
        title: `Node ${n.node}`,
        subtitle: `${n.status || "online"} · Summary, RRD & Bulk Ops`,
        keywords: `node host ${n.node} summary`,
        badgeText: n.status || "node",
        boost: 16,
        run: () => selectResource(`node/${n.node}`, "summary"),
      },
      {
        id: `node/${n.node}/shell`,
        category: "Nodes",
        title: `>_ Shell — Node ${n.node}`,
        subtitle: `Open embedded xterm.js terminal on ${n.node}`,
        keywords: `shell terminal console xterm ${n.node}`,
        badgeText: "shell",
        autocompleteText: `console ${n.node}`,
        run: () => selectResource(`node/${n.node}`, "shell"),
      },
      {
        id: `node/${n.node}/network`,
        category: "Nodes",
        title: `Network & Pending Diff — ${n.node}`,
        subtitle: "Bridges, Bonds, VLANs & /etc/network/interfaces diff",
        keywords: `network vmbr bond vlan interfaces diff ${n.node}`,
        badgeText: "net",
        run: () => selectResource(`node/${n.node}`, "network"),
      },
      {
        id: `node/${n.node}/topology`,
        category: "Nodes",
        title: `Network Topology Map — ${n.node}`,
        subtitle: "Interactive SVG NIC → Bond → Bridge/SDN → VLAN → Guest graph",
        keywords: `topology topo netmap network sdn graph vmbr bond vlan ${n.node}`,
        badgeText: "topo",
        autocompleteText: `topology ${n.node}`,
        run: () => {
          requestNodeNetworkSubTab("topology");
          selectResource(`node/${n.node}`, "network");
        },
      },
      {
        id: `node/${n.node}/disks`,
        category: "Nodes",
        title: `Disks, SMART & ZFS — ${n.node}`,
        subtitle: "Physical disks, SMART health, ZFS pools, LVM & Directory",
        keywords: `disks smart zfs lvm directory storage ${n.node}`,
        badgeText: "disks",
        run: () => selectResource(`node/${n.node}`, "disks"),
      },
      {
        id: `node/${n.node}/apt`,
        category: "Nodes",
        title: `APT / Updates & Repo Switcher — ${n.node}`,
        subtitle: "1-Click Enterprise / No-Subscription / Ceph switcher",
        keywords: `apt repos updates packages upgrade ${n.node}`,
        badgeText: "apt",
        autocompleteText: `repos ${n.node}`,
        run: () => selectResource(`node/${n.node}`, "apt"),
      },
      {
        id: `node/${n.node}/certificates`,
        category: "Nodes",
        title: `Certificates & ACME — ${n.node}`,
        subtitle: "Custom PEM certificates & Let's Encrypt ACME",
        keywords: `certs pem tls acme letsencrypt ${n.node}`,
        badgeText: "tls",
        run: () => selectResource(`node/${n.node}`, "certificates"),
      }
    );
  }

  // 4. Guests (QEMU VMs & LXC Containers)
  for (const g of guests) {
    const kindLabel = g.type === "qemu" ? "VM" : "CT";
    const statusLabel = g.template ? "template" : g.status || "unknown";
    const tagList = parseGuestTags(g.tags).join(" ");
    items.push({
      id: g.id,
      category: "Guests",
      title: `${kindLabel} ${g.vmid} — ${g.name || g.id}`,
      subtitle: `${g.node} · ${statusLabel}${g.pool ? ` · pool:${g.pool}` : ""}${tagList ? ` · #${tagList}` : ""}`,
      keywords: `${g.type} ${kindLabel} ${g.vmid} ${g.name || ""} ${g.node} ${statusLabel} ${g.pool || ""} ${tagList}`,
      badgeText: statusLabel,
      badgeVariant: g.status === "running" ? "ok" : "",
      boost: 18,
      run: () => selectResource(g.id, "summary"),
    });

    if (!g.template) {
      items.push({
        id: `${g.id}/console`,
        category: "Guests",
        title: `Console — ${kindLabel} ${g.vmid} (${g.name || g.id})`,
        subtitle: g.type === "qemu" ? `noVNC / Serial on ${g.node}` : `xterm.js terminal on ${g.node}`,
        keywords: `console vnc term shell ${g.vmid} ${g.name || ""} ${g.node}`,
        badgeText: "console",
        autocompleteText: `console ${g.vmid}`,
        boost: 4,
        run: () => selectResource(g.id, "console"),
      });
    }
  }

  // 5. Storages
  for (const s of storages) {
    items.push({
      id: s.id,
      category: "Storage",
      title: `Storage ${s.storage} (${s.node})`,
      subtitle: `${s.plugintype || "dir"} · ${s.content || "content"}`,
      keywords: `storage ${s.storage} ${s.node} ${s.plugintype || ""} ${s.content || ""}`,
      badgeText: s.plugintype || "storage",
      boost: 8,
      run: () => selectResource(s.id, "content"),
    });
  }

  // 6. Pools & Tags
  for (const p of pools) {
    items.push({
      id: `pool/${p.pool}`,
      category: "Pools & Tags",
      title: `Pool: ${p.pool}`,
      subtitle: "Jump to Resource Pool members",
      keywords: `pool ${p.pool}`,
      badgeText: "pool",
      autocompleteText: `pool ${p.pool}`,
      boost: 6,
      run: () => {
        setTreeView("pool");
        selectResource(`pool/${p.pool}`, "summary");
      },
    });
  }

  for (const tag of tags) {
    items.push({
      id: `tag/${tag}`,
      category: "Pools & Tags",
      title: `Tag: #${tag}`,
      subtitle: "Jump to tagged guests",
      keywords: `tag #${tag} ${tag}`,
      badgeText: `#${tag}`,
      autocompleteText: `#${tag}`,
      boost: 6,
      run: () => {
        setTreeView("tag");
        selectResource(`tag/${tag}`, "summary");
      },
    });
  }

  return items;
}

function openFirewallTraceTarget(parsed) {
  const st = getState();
  let targetResourceId = parsed?.resourceId || null;
  let openDetail = { focus: true };

  if (!targetResourceId || parsed?.targetScope === "current") {
    const sel = st.selectedId || "datacenter";
    if (sel.startsWith("qemu/") || sel.startsWith("lxc/") || sel.startsWith("node/")) {
      targetResourceId = sel;
    } else {
      targetResourceId = "datacenter";
    }
  }

  if (parsed?.guest) {
    openDetail = {
      focus: true,
      node: parsed.guest.node,
      vmid: parsed.guest.vmid,
      guestType: parsed.guest.type,
    };
  } else if (parsed?.node) {
    openDetail = { focus: true, node: parsed.node, targetScope: "node" };
  }

  const alreadyOnTargetFirewall = st.selectedId === targetResourceId && st.activeTab === "firewall";
  if (alreadyOnTargetFirewall) {
    if (typeof window !== "undefined" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("pve-open-firewall-tracer", { detail: openDetail }));
    }
    return;
  }

  requestFirewallTracerOpen(openDetail);
  selectResource(targetResourceId, "firewall");
}

function buildCommandItems(parsed, modal) {
  if (!parsed || parsed.kind === "help") {
    return [];
  }

  if (!parsed.valid && parsed.error) {
    return [
      {
        id: "cmd-error",
        category: "Command",
        title: parsed.error,
        subtitle: "Check command syntax or type '?' for all commands",
        badgeText: "invalid",
        badgeVariant: "err",
        isError: true,
        run: () => {
          showToast(parsed.error, "warn");
        },
      },
    ];
  }

  switch (parsed.kind) {
    case "guest-power": {
      const g = parsed.guest;
      const kindLabel = g.type === "qemu" ? "VM" : "CT";
      const verbTitle = parsed.action.charAt(0).toUpperCase() + parsed.action.slice(1);
      return [
        {
          id: `exec/${parsed.action}/${g.vmid}`,
          category: "Command",
          title: `${verbTitle} ${kindLabel} ${g.vmid} (${g.name || g.id})`,
          subtitle: parsed.destructive
            ? `On ${g.node} · Status: ${g.status} · Prompts confirmation`
            : `On ${g.node} · Status: ${g.status} · Executes immediately`,
          badgeText: parsed.destructive ? `${parsed.action} ⚠` : parsed.action,
          badgeVariant: parsed.destructive ? "warn" : "ok",
          run: () => {
            modal.close();
            executeConfirmedGuestPower(g, parsed.action);
          },
        },
      ];
    }

    case "guest-console": {
      const g = parsed.guest;
      const kindLabel = g.type === "qemu" ? "VM" : "CT";
      return [
        {
          id: `exec/console/${g.vmid}`,
          category: "Command",
          title: `Open Console — ${kindLabel} ${g.vmid} (${g.name || g.id})`,
          subtitle: `Node ${g.node} · ${g.type === "qemu" ? "noVNC / Serial" : "xterm.js"}`,
          badgeText: "console",
          badgeVariant: "info",
          run: () => {
            modal.close();
            selectResource(g.id, "console");
          },
        },
      ];
    }

    case "node-shell":
      return [
        {
          id: `exec/shell/${parsed.node}`,
          category: "Command",
          title: `Open >_ Shell — Node ${parsed.node}`,
          subtitle: "Embedded xterm.js Proxmox host shell",
          badgeText: "shell",
          badgeVariant: "info",
          run: () => {
            modal.close();
            selectResource(`node/${parsed.node}`, "shell");
          },
        },
      ];

    case "guest-snap": {
      const g = parsed.guest;
      const kindLabel = g.type === "qemu" ? "VM" : "CT";
      const rows = [
        {
          id: `exec/snap/${g.vmid}/${parsed.snapname}`,
          category: "Command",
          title: `Snapshot ${kindLabel} ${g.vmid} as '${parsed.snapname}'`,
          subtitle: parsed.autoNamed
            ? `Auto-generated name · Node ${g.node} · Press Enter to create now`
            : `Node ${g.node} · Creates snapshot immediately`,
          badgeText: "snap",
          badgeVariant: "ok",
          run: () => {
            modal.close();
            executeSnapshotCreate(g, parsed.snapname);
          },
        },
      ];
      if (parsed.autoNamed) {
        rows.push({
          id: `exec/snap-ui/${g.vmid}`,
          category: "Command",
          title: `Open Snapshots Tab for ${kindLabel} ${g.vmid} (${g.name || g.id})`,
          subtitle: "Configure RAM vmstate, custom description, or rollback tree",
          badgeText: "tab",
          run: () => {
            modal.close();
            selectResource(g.id, "snapshots");
          },
        });
      }
      return rows;
    }

    case "guest-migrate": {
      const g = parsed.guest;
      const kindLabel = g.type === "qemu" ? "VM" : "CT";
      return [
        {
          id: `exec/migrate/${g.vmid}/${parsed.targetNode}`,
          category: "Command",
          title: `Migrate ${kindLabel} ${g.vmid} (${g.name || g.id}): ${g.node} → ${parsed.targetNode}`,
          subtitle:
            g.status === "running"
              ? "Online live migration with local disks"
              : "Offline migration with local disks",
          badgeText: "migrate",
          badgeVariant: "info",
          run: () => {
            modal.close();
            executeDirectMigrate(g, parsed.targetNode);
          },
        },
      ];
    }

    case "guest-migrate-candidates": {
      const g = parsed.guest;
      const kindLabel = g.type === "qemu" ? "VM" : "CT";
      const rows = parsed.candidateNodes.map((n) => ({
        id: `exec/migrate/${g.vmid}/${n.node}`,
        category: "Command",
        title: `migrate ${g.vmid} ${n.node} — Migrate ${kindLabel} ${g.vmid} to ${n.node}`,
        subtitle: `From ${g.node} → ${n.node} (${g.status === "running" ? "online" : "offline"})`,
        badgeText: n.node,
        badgeVariant: "info",
        autocompleteText: `migrate ${g.vmid} ${n.node}`,
        run: () => {
          modal.close();
          executeDirectMigrate(g, n.node);
        },
      }));
      rows.push({
        id: `exec/migrate-modal/${g.vmid}`,
        category: "Command",
        title: `Open Migration Dialog for ${kindLabel} ${g.vmid}...`,
        subtitle: "Choose online/offline and local-disk migration options",
        badgeText: "dialog",
        run: () => {
          modal.close();
          openMigrateGuestModal(g);
        },
      });
      return rows;
    }

    case "wizard":
      return [
        {
          id: `exec/wizard/${parsed.target}`,
          category: "Command",
          title:
            parsed.target === "vm"
              ? `+ New VM — Launch 6-Step Create QEMU VM Wizard (${parsed.node})`
              : `+ New CT — Launch 5-Step Create LXC Container Wizard (${parsed.node})`,
          subtitle: "Guided wizard with nextid allocation and cluster defaults",
          badgeText: parsed.target === "vm" ? "new vm" : "new ct",
          badgeVariant: "ok",
          run: () => {
            modal.close();
            if (parsed.target === "vm") {
              openCreateVmWizard({ defaultNode: parsed.node });
            } else {
              openCreateLxcWizard({ defaultNode: parsed.node });
            }
          },
        },
      ];

    case "multiconsole":
      return [
        {
          id: `exec/multiconsole/${parsed.layout || "2x2"}`,
          category: "Command",
          title: parsed.label || "Open Multi-Console Split Grid & Broadcast",
          subtitle: "Simultaneous Node Shells, LXC terminals & QEMU noVNC with Broadcast Keystrokes",
          badgeText: parsed.layout || "2x2",
          badgeVariant: "info",
          run: () => {
            modal.close();
            openMultiConsoleWorkspace({ layout: parsed.layout || "2x2" });
          },
        },
      ];

    case "snippets":
      return [
        {
          id: `exec/snippets/${parsed.query || "all"}`,
          category: "Command",
          title: parsed.label || "Open Command Snippets & Playbook Drawer",
          subtitle: "1-click operator snippets with template variables & broadcast support",
          badgeText: "snippets",
          badgeVariant: "info",
          run: () => {
            modal.close();
            openSnippetsDrawer({ initialSearch: parsed.query || "" });
          },
        },
      ];

    case "firewall-trace":
      return [
        {
          id: `exec/trace/${parsed.resourceId || "current"}`,
          category: "Command",
          title: parsed.label || "Open Firewall Packet Tracer",
          subtitle: "Dry-run packet simulation across Datacenter, Node, Guest & NIC firewall layers",
          badgeText: "trace",
          badgeVariant: "info",
          run: () => {
            modal.close();
            openFirewallTraceTarget(parsed);
          },
        },
      ];

    case "stack-deploy":
      return [
        {
          id: `exec/stack-deploy/${parsed.blueprintId || "default"}`,
          category: "Command",
          title: parsed.label || "Open Multi-Guest Stack Deployer",
          subtitle: "Sequential VMIDs, hostnames & static CIDRs with U6 What-If capacity bars",
          badgeText: "stack",
          badgeVariant: "ok",
          run: () => {
            modal.close();
            openStackDeployerModal({ blueprintId: parsed.blueprintId || null });
          },
        },
      ];

    case "export-iac":
      return [
        {
          id: `exec/export-iac/${parsed.guest?.vmid || parsed.blueprintId || "current"}`,
          category: "Command",
          title: parsed.label || "Open CLI / IaC Code Exporter",
          subtitle: "Proxmox CLI, Terraform, Ansible & Cloud-Init YAML (secrets redacted by default)",
          badgeText: "export iac",
          badgeVariant: "info",
          run: () => {
            modal.close();
            if (parsed.guest) {
              openIacExporterModal({ guest: parsed.guest });
            } else if (parsed.blueprintId) {
              openIacExporterModal({
                blueprint: { id: parsed.blueprintId, title: parsed.blueprintId },
              });
            } else {
              const st = getState();
              const selected = getGuests().find((g) => g.id === st.selectedId) || getGuests()[0];
              if (selected) {
                openIacExporterModal({ guest: selected });
              } else {
                selectResource("datacenter", "blueprints");
              }
            }
          },
        },
      ];

    case "advisor":
      return [
        {
          id: `exec/advisor/${parsed.node || "cluster"}`,
          category: "Command",
          title: parsed.label || "Open Proactive Cluster Health Advisor",
          subtitle: "Inspect live cluster health rules, 1-click fixes & snoozed findings",
          badgeText: "advisor",
          badgeVariant: "warn",
          run: () => {
            modal.close();
            openAdvisorModal({ filterNode: parsed.node || null });
          },
        },
      ];

    case "settings":
      return [
        {
          id: "exec/settings",
          category: "Settings",
          title: parsed.label || "⚙ Settings & Preferences",
          subtitle: "Inspect server profile and customize advisor thresholds, console & appearance",
          badgeText: "settings",
          badgeVariant: "info",
          run: () => {
            modal.close();
            openSettingsModal();
          },
        },
      ];

    case "nav":
      return [
        {
          id: `exec/nav/${parsed.resourceId}/${parsed.tab}${parsed.networkSubTab ? `/${parsed.networkSubTab}` : ""}${parsed.openNode3d ? "/3d" : ""}`,
          category: "Command",
          title: parsed.label,
          subtitle: `${parsed.resourceId} · ${parsed.networkSubTab ? `${parsed.tab} → ${parsed.networkSubTab}` : parsed.openNode3d ? `${parsed.tab} → 3D Preview` : parsed.tab}`,
          badgeText: parsed.networkSubTab || (parsed.openNode3d ? "3d" : parsed.tab),
          badgeVariant: "info",
          run: () => {
            modal.close();
            if (parsed.networkSubTab) {
              requestNodeNetworkSubTab(parsed.networkSubTab);
            }
            if (parsed.openNode3d) {
              requestNodeSummary3dOpen(true);
            }
            selectResource(parsed.resourceId, parsed.tab);
            if (parsed.scrollTopConsumers) {
              requestAnimationFrame(() => {
                document
                  .querySelector(".top-consumers-list")
                  ?.scrollIntoView({ behavior: "smooth", block: "nearest" });
              });
            }
          },
        },
      ];

    case "tag": {
      const matches = parsed.matchedTags || [];
      if (matches.length > 0) {
        return matches.map((tag) => ({
          id: `exec/tag/${tag}`,
          category: "Pools & Tags",
          title: `Jump to Tag: #${tag}`,
          subtitle: "Switch to Tag View & inspect tagged guests",
          badgeText: `#${tag}`,
          autocompleteText: `#${tag}`,
          run: () => {
            modal.close();
            setTreeView("tag");
            selectResource(`tag/${tag}`, "summary");
          },
        }));
      }
      return [
        {
          id: `exec/tag/${parsed.tag}`,
          category: "Pools & Tags",
          title: `Jump to Tag: #${parsed.tag}`,
          subtitle: "Filter guests by tag",
          badgeText: `#${parsed.tag}`,
          run: () => {
            modal.close();
            setTreeView("tag");
            selectResource(`tag/${parsed.tag}`, "summary");
          },
        },
      ];
    }

    case "pool": {
      const matches = parsed.matchedPools || [];
      if (matches.length > 0) {
        return matches.map((pool) => ({
          id: `exec/pool/${pool}`,
          category: "Pools & Tags",
          title: `Jump to Pool: ${pool}`,
          subtitle: "Switch to Pool View & inspect pool members",
          badgeText: "pool",
          autocompleteText: `pool ${pool}`,
          run: () => {
            modal.close();
            setTreeView("pool");
            selectResource(`pool/${pool}`, "summary");
          },
        }));
      }
      return [
        {
          id: `exec/pool/${parsed.pool}`,
          category: "Pools & Tags",
          title: `Jump to Pool: ${parsed.pool}`,
          subtitle: "Inspect resource pool",
          badgeText: "pool",
          run: () => {
            modal.close();
            setTreeView("pool");
            selectResource(`pool/${parsed.pool}`, "summary");
          },
        },
      ];
    }

    case "fleet-manage":
      return [
        {
          id: "exec/fleet/manage",
          category: "Fleet",
          title: "⚙ Manage Proxmox VE Clusters",
          subtitle: "Switch active cluster or add/remove runtime cluster profiles",
          badgeText: "clusters",
          badgeVariant: "info",
          run: () => {
            modal.close();
            openManageClustersModal();
          },
        },
      ];

    case "fleet-switch":
      return [
        {
          id: `exec/fleet/switch/${parsed.clusterId}`,
          category: "Fleet",
          title: parsed.label || `Switch Active Cluster → ${parsed.clusterId}`,
          subtitle: "Persists active cluster for this browser session and reconnects SSE",
          badgeText: parsed.clusterId,
          badgeVariant: "ok",
          run: () => {
            modal.close();
            switchActiveCluster(parsed.clusterId);
          },
        },
      ];

    case "fleet-switch-candidates":
      return (parsed.clusters || []).map((c) => ({
        id: `exec/fleet/switch/${c.id}`,
        category: "Fleet",
        title: `cluster ${c.id} — Switch to ${c.name}`,
        subtitle: c.health?.online
          ? `${c.health.online_nodes}/${c.health.total_nodes} nodes · ${c.health.running_guests}/${c.health.total_guests} guests`
          : "Offline / pending auth",
        badgeText: c.active ? "active" : "switch",
        badgeVariant: c.active ? "ok" : "info",
        autocompleteText: `cluster ${c.id}`,
        run: () => {
          modal.close();
          switchActiveCluster(c.id);
        },
      }));

    default:
      return [];
  }
}

export function isPaletteOpen() {
  return Boolean(activePaletteSession);
}

/**
 * Opens the Global Ctrl+K Command Palette (or toggles it closed if invoked without initialQuery).
 */
export function openCommandPalette({ initialQuery = undefined, onElevateTicket = null } = {}) {
  if (activePaletteSession) {
    if (initialQuery !== undefined) {
      activePaletteSession.setQuery(initialQuery);
      return activePaletteSession.modal;
    }
    activePaletteSession.modal.close();
    return null;
  }

  let currentQuery = initialQuery ?? "";
  let visibleItems = [];
  let activeIndex = 0;
  let showHelpMode = currentQuery.trim() === "?" || currentQuery.trim().toLowerCase() === "/help";

  const modal = openModal({
    title: "Command Palette",
    subtitle: "Fuzzy search resources or run commands (start, stop, reboot, console, snap, migrate, new vm/ct, top, repos)",
    width: 620,
    className: "palette-modal",
    backdropClassName: "palette-backdrop",
    onClose: () => {
      activePaletteSession = null;
    },
    renderBody: (bodyEl, modalRef) => {
      const catalog = buildCatalogItems({ onElevateTicket });
      const listboxId = "palette-listbox";

      const listEl = el("div", {
        id: listboxId,
        className: "palette-list",
        role: "listbox",
        "aria-label": "Command Palette results",
      });

      const helpBox = el("div", { className: "palette-help-box", hidden: true });
      const helpToggleBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary palette-help-btn",
        text: "? Help",
        title: "Show available slash & direct commands",
        onClick: () => {
          showHelpMode = !showHelpMode;
          if (showHelpMode && !input.value.trim()) {
            currentQuery = "?";
            input.value = "?";
          } else if (!showHelpMode && (input.value.trim() === "?" || input.value.trim().toLowerCase() === "/help")) {
            currentQuery = "";
            input.value = "";
          }
          renderResults();
          input.focus();
        },
      });

      const input = el("input", {
        type: "search",
        className: "palette-input",
        role: "combobox",
        "aria-expanded": "true",
        "aria-controls": listboxId,
        "aria-autocomplete": "list",
        "aria-label": "Search resources or enter a command",
        placeholder: "Search nodes, VMIDs, storages, tags, or type: start 103, snap 100, migrate 100 pve-02, new vm, repos...",
        value: currentQuery,
        onInput: (ev) => {
          currentQuery = ev.target.value;
          const t = currentQuery.trim().toLowerCase();
          showHelpMode = t === "?" || t === "/help" || t === "help" || t === "/";
          activeIndex = 0;
          renderResults();
        },
        onKeydown: (ev) => {
          if (ev.key === "ArrowDown" || (ev.ctrlKey && ev.key.toLowerCase() === "n")) {
            ev.preventDefault();
            if (visibleItems.length > 0) {
              activeIndex = (activeIndex + 1) % visibleItems.length;
              syncActiveRow();
            }
            return;
          }
          if (ev.key === "ArrowUp" || (ev.ctrlKey && ev.key.toLowerCase() === "p")) {
            ev.preventDefault();
            if (visibleItems.length > 0) {
              activeIndex = (activeIndex - 1 + visibleItems.length) % visibleItems.length;
              syncActiveRow();
            }
            return;
          }
          if (ev.key === "Tab" && visibleItems.length > 0) {
            const current = visibleItems[activeIndex];
            if (current?.autocompleteText) {
              ev.preventDefault();
              currentQuery = current.autocompleteText;
              input.value = currentQuery;
              showHelpMode = false;
              activeIndex = 0;
              renderResults();
            }
            return;
          }
          if (ev.key === "Enter") {
            ev.preventDefault();
            const current = visibleItems[activeIndex];
            if (current) {
              runPaletteItem(current);
            }
          }
        },
      });

      function runPaletteItem(item) {
        if (!item) return;
        if (item.isError) {
          item.run?.();
          return;
        }
        if (item.keepOpen) {
          item.run?.();
          return;
        }
        if (item.handlesClose) {
          item.run?.();
          return;
        }
        modalRef.close();
        item.run?.();
      }

      function renderHelpCheatSheet() {
        clear(helpBox);
        helpBox.appendChild(
          el("div", {
            className: "palette-help-title",
            text: "Direct & Slash Commands (click any example to fill):",
          })
        );
        const grid = el("div", { className: "palette-help-grid" });
        for (const h of COMMAND_HELP_ITEMS) {
          grid.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "palette-help-chip",
                onClick: () => {
                  currentQuery = h.example;
                  input.value = currentQuery;
                  showHelpMode = false;
                  activeIndex = 0;
                  renderResults();
                  input.focus();
                },
              },
              el("span", { className: "mono palette-help-syntax", text: h.syntax }),
              el("span", { className: "muted palette-help-desc", text: h.description })
            )
          );
        }
        helpBox.appendChild(grid);
      }

      function syncActiveRow() {
        const buttons = listEl.querySelectorAll("button.palette-item");
        let activeId = "";
        buttons.forEach((btn, idx) => {
          const isAct = idx === activeIndex;
          btn.classList.toggle("active", isAct);
          btn.setAttribute("aria-selected", String(isAct));
          if (isAct) {
            activeId = btn.id;
            btn.scrollIntoView({ block: "nearest" });
          }
        });
        if (activeId) {
          input.setAttribute("aria-activedescendant", activeId);
        } else {
          input.removeAttribute("aria-activedescendant");
        }
      }

      function renderResults() {
        const guests = getGuests();
        const nodes = getNodes();
        const pools = getPools();
        const storages = getStorages();
        const tags = collectClusterTags(guests);
        const parsed = parsePaletteCommand(currentQuery, {
          guests,
          nodes,
          pools,
          storages,
          tags,
          clusters: getFleetClusters(),
          selectedNode: getSelectedNodeName(),
          selectedId: getState().selectedId,
        });

        const isHelp = showHelpMode || parsed?.kind === "help";
        helpToggleBtn.classList.toggle("btn-primary", isHelp);
        helpToggleBtn.classList.toggle("btn-secondary", !isHelp);
        helpBox.hidden = !isHelp;
        if (isHelp) {
          renderHelpCheatSheet();
        }

        const cmdItems =
          parsed && parsed.kind !== "help"
            ? buildCommandItems(parsed, modalRef).map((it) => ({ ...it, handlesClose: true }))
            : [];

        const fuzzyQuery = isHelp ? "" : currentQuery;
        const scoredCatalog = catalog
          .map((item) => ({ item, score: scorePaletteItem(fuzzyQuery, item) }))
          .filter((entry) => entry.score !== null)
          .sort((a, b) => b.score - a.score)
          .slice(0, cmdItems.length > 0 ? 12 : 24)
          .map((entry) => entry.item);

        visibleItems = [...cmdItems, ...scoredCatalog];
        if (activeIndex >= visibleItems.length) {
          activeIndex = 0;
        }

        clear(listEl);
        if (visibleItems.length === 0) {
          listEl.appendChild(
            el("div", {
              className: "dt-empty",
              text: "No matching resources or commands. Type '?' for command syntax.",
            })
          );
          input.removeAttribute("aria-activedescendant");
          return;
        }

        let lastCategory = null;
        visibleItems.forEach((item, idx) => {
          if (item.category !== lastCategory) {
            lastCategory = item.category;
            listEl.appendChild(
              el("div", { className: "palette-group-header", text: item.category })
            );
          }

          const rowBtn = el(
            "button",
            {
              id: `palette-opt-${idx}`,
              type: "button",
              role: "option",
              "aria-selected": String(idx === activeIndex),
              className: [
                "palette-item",
                idx === activeIndex ? "active" : "",
                item.isError ? "palette-item-error" : "",
              ]
                .filter(Boolean)
                .join(" "),
              onMouseenter: () => {
                if (activeIndex !== idx) {
                  activeIndex = idx;
                  syncActiveRow();
                }
              },
              onClick: () => runPaletteItem(item),
            },
            el(
              "div",
              { className: "palette-item-main" },
              el("div", { className: "palette-item-title", text: item.title }),
              item.subtitle
                ? el("div", { className: "palette-item-sub muted", text: item.subtitle })
                : null
            ),
            item.badgeText ? badge(item.badgeText, item.badgeVariant || "") : null
          );
          listEl.appendChild(rowBtn);
        });

        syncActiveRow();
      }

      const searchRow = el(
        "div",
        { className: "palette-search-row" },
        el("span", { className: "palette-prompt mono", text: ">", "aria-hidden": "true" }),
        input,
        helpToggleBtn
      );

      const kbdFooter = el(
        "div",
        { className: "palette-kbd-footer muted" },
        el("span", {}, el("kbd", { text: "↑↓" }), " Navigate"),
        el("span", {}, el("kbd", { text: "↵" }), " Execute"),
        el("span", {}, el("kbd", { text: "Tab" }), " Autocomplete"),
        el("span", {}, el("kbd", { text: "?" }), " Help"),
        el("span", {}, el("kbd", { text: "Esc" }), " Close")
      );

      bodyEl.append(searchRow, helpBox, listEl, kbdFooter);
      renderResults();

      activePaletteSession = {
        modal: modalRef,
        setQuery(nextQ) {
          currentQuery = String(nextQ ?? "");
          input.value = currentQuery;
          const t = currentQuery.trim().toLowerCase();
          showHelpMode = t === "?" || t === "/help" || t === "help";
          activeIndex = 0;
          renderResults();
          input.focus();
        },
      };
    },
  });

  return modal;
}

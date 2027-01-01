/**
 * Wave 3 (W3-3): Visual Firewall Packet Tracer / Dry-Run Simulator UI.
 *
 * Embeddable interactive dry-run packet tracer for Datacenter, Node, and Guest Firewall tabs.
 * Evaluates packets via `POST /api/firewall/simulate`, renders an animated step-by-step
 * Proxmox evaluation pipeline (Datacenter -> Node -> Guest -> NIC -> Management -> Rules/Groups -> Policy),
 * highlights the winning rule, and provides 1-click "Jump to Winning Rule" and "Quick-Create Allow Rule".
 *
 * 100% XSS-safe pure DOM builders (zero innerHTML).
 * Zero leaks: strict AbortController + window listener cleanup in destroy().
 */

import { apiGetSwr, apiPost, isAbortError } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import {
  consumeFirewallTracerOpen,
  getGuests,
  getNodes,
  getState,
  requestFirewallRuleHighlight,
  selectResource,
} from "../lib/store.js";

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const NIC_RE = /^net\d+$/;

export const FIREWALL_SIM_PRESETS = Object.freeze([
  {
    id: "ssh",
    label: "SSH :22",
    direction: "IN",
    protocol: "TCP",
    source_ip: "10.99.0.10",
    dest_port: 22,
    icmp_type: "",
  },
  {
    id: "https",
    label: "HTTPS :443",
    direction: "IN",
    protocol: "TCP",
    source_ip: "198.51.100.42",
    dest_port: 443,
    icmp_type: "",
  },
  {
    id: "pve",
    label: "PVE API",
    direction: "IN",
    protocol: "TCP",
    source_ip: "192.168.10.25",
    dest_port: null,
    dynamic_pve_port: true,
    icmp_type: "",
  },
  {
    id: "rdp",
    label: "RDP :3389",
    direction: "IN",
    protocol: "TCP",
    source_ip: "198.51.100.42",
    dest_port: 3389,
    icmp_type: "",
  },
  {
    id: "icmp",
    label: "ICMP Ping",
    direction: "IN",
    protocol: "ICMP",
    source_ip: "192.168.10.25",
    dest_port: null,
    icmp_type: "echo-request",
  },
]);

/**
 * Pure helper: checks whether `raw` is a syntactically valid single IPv4 or IPv6 address (no CIDR slash).
 */
export function isValidSingleIp(raw) {
  const s = String(raw || "").trim();
  if (!s || s.includes("/")) return false;
  const m4 = IPV4_RE.exec(s);
  if (m4) {
    return (
      Number(m4[1]) <= 255 &&
      Number(m4[2]) <= 255 &&
      Number(m4[3]) <= 255 &&
      Number(m4[4]) <= 255
    );
  }
  if (s.includes(":")) {
    // Basic strict IPv6 validation (hex groups, at most one :: compression, optional IPv4 tail)
    if ((s.match(/::/g) || []).length > 1) return false;
    if (/[^0-9a-fA-F:.]/.test(s)) return false;
    const parts = s.split(":").filter((p) => p.length > 0);
    if (parts.length === 0 || parts.length > 8) return false;
    for (const part of parts) {
      if (part.includes(".")) {
        if (!IPV4_RE.test(part)) return false;
      } else if (!/^[0-9a-fA-F]{1,4}$/.test(part)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

/**
 * Pure helper: resolves the active Proxmox VE API port dynamically from `/api/meta`
 * or live failover state (no hardcoded port fallback).
 */
export function resolveActivePvePort(meta = null, failover = null) {
  const candidates = [
    failover?.active_url,
    meta?.failover?.active_url,
    meta?.active_pve_endpoint?.origin,
  ];
  for (const raw of candidates) {
    if (!raw) continue;
    try {
      const u = new URL(String(raw));
      if (u.port) {
        const parsed = Number(u.port);
        if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
          return parsed;
        }
      }
      if (u.protocol === "https:") return 443;
      if (u.protocol === "http:") return 80;
    } catch {
      // ignore malformed URL
    }
  }
  const directCandidates = [
    meta?.active_pve_endpoint?.port,
    meta?.pve_port,
    Array.isArray(meta?.pve_ports) ? meta.pve_ports[0] : null,
  ];
  for (const port of directCandidates) {
    const parsed = Number(port);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
      return parsed;
    }
  }
  return null;
}

/**
 * Pure helper: builds preset descriptors with dynamic PVE API port resolution from `/api/meta`.
 */
export function buildFirewallSimPresets({ meta = null, failover = null } = {}) {
  const activePvePort = resolveActivePvePort(meta, failover);
  return FIREWALL_SIM_PRESETS.map((preset) => {
    if (!preset.dynamic_pve_port) {
      return { ...preset };
    }
    return {
      ...preset,
      label: activePvePort ? `PVE :${activePvePort}` : "PVE API",
      dest_port: activePvePort,
    };
  });
}

/**
 * Pure helper: applies a preset (ssh | https | pve | rdp | icmp) to a simulator form state object.
 */
export function applyPresetToFormState(currentState, presetId, opts = {}) {
  const presets = buildFirewallSimPresets(opts);
  const preset = presets.find((p) => p.id === String(presetId || "").toLowerCase());
  if (!preset) {
    return { ...(currentState || {}) };
  }
  return {
    ...(currentState || {}),
    direction: preset.direction,
    protocol: preset.protocol,
    source_ip: preset.source_ip,
    dest_port: preset.dest_port === null ? "" : String(preset.dest_port),
    icmp_type: preset.icmp_type || "",
  };
}

/**
 * Pure helper: validates form state client-side before calling `POST /api/firewall/simulate`.
 * Returns `{ ok: true, payload }` or `{ ok: false, error }`.
 */
export function validateSimInputClient(input) {
  const direction = String(input?.direction || "IN").trim().toUpperCase();
  if (direction !== "IN" && direction !== "OUT") {
    return { ok: false, error: "Direction must be IN or OUT." };
  }

  const protocol = String(input?.protocol || "TCP").trim().toUpperCase();
  if (protocol !== "TCP" && protocol !== "UDP" && protocol !== "ICMP") {
    return { ok: false, error: "Protocol must be TCP, UDP, or ICMP." };
  }

  const sourceIp = String(input?.source_ip || "").trim();
  if (!isValidSingleIp(sourceIp)) {
    return { ok: false, error: "Enter a valid single IPv4 or IPv6 Source IP (without /CIDR)." };
  }

  const destIpRaw = String(input?.dest_ip || "").trim();
  if (destIpRaw && !isValidSingleIp(destIpRaw)) {
    return { ok: false, error: "Destination IP must be a valid single IPv4 or IPv6 address." };
  }

  let destPort = null;
  let icmpType = null;
  if (protocol === "TCP" || protocol === "UDP") {
    const portStr = String(input?.dest_port ?? "").trim();
    if (!/^\d+$/.test(portStr)) {
      return { ok: false, error: `Destination port (1-65535) is required for ${protocol}.` };
    }
    const portNum = Number(portStr);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { ok: false, error: "Destination port must be an integer between 1 and 65535." };
    }
    destPort = portNum;
  } else {
    const icmpStr = String(input?.icmp_type || "").trim();
    icmpType = icmpStr || "echo-request";
  }

  const node = String(input?.node || "").trim();
  if (!node) {
    return { ok: false, error: "Select a target node or guest before running simulation." };
  }

  const target = { node };
  const vmidRaw = input?.vmid;
  if (vmidRaw !== null && vmidRaw !== undefined && String(vmidRaw).trim() !== "") {
    const vmidNum = Number(vmidRaw);
    if (!Number.isInteger(vmidNum) || vmidNum < 1 || vmidNum > 999_999_999) {
      return { ok: false, error: "Target VMID must be a positive integer." };
    }
    target.vmid = vmidNum;
    if (input?.guest_type === "qemu" || input?.guest_type === "lxc") {
      target.guest_type = input.guest_type;
    }
    const nicStr = String(input?.nic || "net0").trim();
    if (nicStr) {
      if (!NIC_RE.test(nicStr)) {
        return { ok: false, error: "Target NIC must look like net0, net1, etc." };
      }
      target.nic = nicStr;
    }
  }

  const payload = {
    direction,
    protocol,
    source_ip: sourceIp,
    dest_ip: destIpRaw || null,
    dest_port: destPort,
    icmp_type: icmpType,
    target,
    assume_enabled: Boolean(input?.assume_enabled),
  };

  return { ok: true, payload };
}

/**
 * Pure helper: formats the verdict banner presentation from `POST /api/firewall/simulate` response `data`.
 */
export function formatVerdictPresentation(simData) {
  if (!simData || typeof simData !== "object") {
    return {
      verdict: "UNKNOWN",
      variant: "warn",
      badgeText: "UNKNOWN",
      headline: "No Simulation Result",
      subtitle: "Run a packet simulation to inspect the firewall evaluation chain.",
      isDenied: false,
      isBypass: false,
      winningRule: null,
      canJumpToRule: false,
      canQuickAllow: false,
    };
  }

  const verdict = String(simData.verdict || "DROP").toUpperCase();
  const reason = String(simData.reason || "");
  const isAccept = verdict === "ACCEPT";
  const isDenied = verdict === "DROP" || verdict === "REJECT";
  const isBypass =
    reason === "firewall_disabled" ||
    reason === "nic_firewall_disabled" ||
    reason === "management_bypass";
  const wr = simData.winning_rule || null;

  let reasonLabel = "Default Policy";
  if (reason === "firewall_disabled") reasonLabel = "Firewall Disabled Bypass";
  else if (reason === "nic_firewall_disabled") reasonLabel = "NIC firewall=0 Bypass";
  else if (reason === "management_bypass") reasonLabel = "Management Anti-Lockout Bypass";
  else if (reason === "rule" || reason === "rule_match" || reason === "security_group_match") {
    if (wr?.group) {
      reasonLabel = `Security Group '${wr.group}' Rule #${wr.group_rule_pos ?? 0} (via ${wr.scope || ""} #${wr.pos ?? 0})`;
    } else {
      reasonLabel = `Matched ${wr?.scope || ""} Rule #${wr?.pos ?? 0}`;
    }
  } else if (reason === "default_policy") {
    reasonLabel = `Default ${simData.packet?.direction || "IN"} Policy`;
  }

  return {
    verdict,
    variant: isAccept ? (isBypass ? "warn" : "ok") : "err",
    badgeText: isBypass ? `${verdict} · BYPASS` : verdict,
    headline: `${verdict} — ${reasonLabel}`,
    subtitle: simData.summary || reasonLabel,
    isDenied,
    isBypass,
    winningRule: wr,
    canJumpToRule: Boolean(wr && Number.isInteger(wr.pos) && wr.scope),
    canQuickAllow: isDenied,
  };
}

/**
 * Pure helper: formats a single evaluation pipeline hop for display.
 */
export function formatHopPresentation(hop) {
  const outcome = String(hop?.outcome || "pass");
  const verdict = hop?.verdict ? String(hop.verdict).toUpperCase() : null;
  const isTerminal = Boolean(hop?.is_terminal);
  const isMatch = outcome === "match" || outcome === "matched";
  const isWinner = isTerminal && (isMatch || outcome === "policy" || outcome === "bypass");

  let statusLabel = "PASS";
  let variant = "ok";
  if (outcome === "bypass") {
    statusLabel = verdict ? `BYPASS -> ${verdict}` : "BYPASS";
    variant = "warn";
  } else if (isMatch) {
    statusLabel = verdict || "MATCH";
    variant = verdict === "ACCEPT" ? "ok" : "err";
  } else if (outcome === "policy") {
    statusLabel = verdict ? `POLICY -> ${verdict}` : "POLICY";
    variant = verdict === "ACCEPT" ? "ok" : "err";
  } else if (outcome === "pass" || outcome === "enabled") {
    statusLabel = "PASS";
    variant = "ok";
  } else if (outcome === "disabled") {
    statusLabel = "DISABLED";
    variant = "";
  } else if (outcome === "no_match") {
    statusLabel = "NO MATCH";
    variant = "";
  }

  let ruleLabel = "";
  if (Number.isInteger(hop?.rule_pos)) {
    ruleLabel = hop.group
      ? `Rule #${hop.rule_pos} -> Group '${hop.group}' #${hop.group_rule_pos ?? 0}`
      : `Rule #${hop.rule_pos}`;
  }

  return {
    statusLabel,
    variant,
    isWinner,
    isBypass: outcome === "bypass",
    ruleLabel,
  };
}

/**
 * Pure helper: builds prefilled Add Firewall Rule form values when a simulation returns DROP or REJECT.
 */
export function buildQuickAllowRuleInitialValues(simPayload, simResult) {
  const dir = String(simResult?.packet?.direction || simPayload?.direction || "IN").toLowerCase();
  const proto = String(simResult?.packet?.protocol || simPayload?.protocol || "TCP").toLowerCase();
  const srcIp = String(simResult?.packet?.source_ip || simPayload?.source_ip || "").trim();
  const dstIp = String(simResult?.packet?.dest_ip || simPayload?.dest_ip || "").trim();
  const dport = simResult?.packet?.dest_port ?? simPayload?.dest_port ?? null;
  const icmpType = String(simResult?.packet?.icmp_type || simPayload?.icmp_type || "").trim();

  const hostCidr = (ip) => {
    if (!ip) return "";
    if (ip.includes("/")) return ip;
    return ip.includes(":") ? `${ip}/128` : `${ip}/32`;
  };

  const isPing = proto === "icmp" && (!icmpType || icmpType === "echo-request" || icmpType === "8");
  const portLabel = proto === "icmp" ? "ICMP" : `${proto.toUpperCase()}:${dport || "any"}`;

  return {
    type: dir === "out" ? "out" : "in",
    action: "ACCEPT",
    source: dir === "in" ? hostCidr(srcIp) : "",
    dest: dir === "out" ? hostCidr(dstIp || srcIp) : "",
    proto: isPing ? "" : proto,
    dport: proto === "tcp" || proto === "udp" ? (dport ? String(dport) : "") : "",
    macro: isPing ? "Ping" : "",
    log: "nolog",
    enable: true,
    comment: `Allow ${srcIp || "host"} ${portLabel} (Packet Tracer)`,
  };
}

function extractNicNamesFromConfig(cfg) {
  if (!cfg || typeof cfg !== "object") return ["net0"];
  const nics = Object.keys(cfg)
    .filter((k) => NIC_RE.test(k))
    .sort((a, b) => Number(a.slice(3)) - Number(b.slice(3)));
  return nics.length > 0 ? nics : ["net0"];
}

function parseNicInfoSummary(rawVal) {
  const s = String(rawVal || "");
  const fwOn = /(?:^|,)firewall=1(?:,|$)/.test(s);
  const brMatch = /(?:^|,)bridge=([^,]+)/.exec(s);
  return {
    firewall: fwOn,
    bridge: brMatch ? brMatch[1] : "",
  };
}

/**
 * Mounts an interactive Firewall Packet Tracer card inside `hostEl`.
 *
 * Options:
 * - scope: "datacenter" | "node" | "guest"
 * - node: locked/default node name
 * - guestType: "qemu" | "lxc" (when scope === "guest")
 * - vmid: numeric VMID (when scope === "guest")
 * - onJumpToRule: ({ scope, pos, winningRule, target }) => void
 * - onQuickCreateAllowRule: (initialValues, { target, simResult, rerun }) => void
 */
export function createFirewallPacketTracer({
  scope = "datacenter",
  node = null,
  guestType = null,
  vmid = null,
  onJumpToRule = null,
  onQuickCreateAllowRule = null,
} = {}) {
  let destroyed = false;
  let simAbort = null;
  let nicAbort = null;
  let isRunning = false;
  let lastPayload = null;
  let lastResult = null;
  let nicConfigs = {}; // nicName -> { firewall, bridge }

  const nodes = getNodes();
  const guests = getGuests().filter((g) => !g.template);

  // Determine initial target
  const defaultNode = node || nodes[0]?.node || "pve-01";
  let formState = {
    direction: "IN",
    protocol: "TCP",
    source_ip: "198.51.100.42",
    dest_port: "443",
    icmp_type: "echo-request",
    assume_enabled: false,
    node: defaultNode,
    vmid: scope === "guest" && vmid ? Number(vmid) : null,
    guest_type: scope === "guest" ? guestType || "qemu" : null,
    nic: "net0",
  };

  // In Datacenter scope, default target to first running guest (e.g. qemu/100) if available so 1-click trace works immediately
  if (scope === "datacenter" && !formState.vmid) {
    const preferred =
      guests.find((g) => Number(g.vmid) === 100) ||
      guests.find((g) => g.status === "running") ||
      guests[0];
    if (preferred) {
      formState.node = preferred.node || defaultNode;
      formState.vmid = Number(preferred.vmid);
      formState.guest_type = preferred.type;
    }
  }

  const root = el("section", {
    className: "card fwsim-card",
    dataset: { fwSimRoot: "1", fwSimScope: scope },
    "aria-label": "Firewall Packet Tracer",
  });

  // Header
  const scopeTag =
    scope === "datacenter"
      ? "Cluster-wide Simulator"
      : scope === "node"
        ? `Node ${defaultNode}`
        : `${String(guestType || "guest").toUpperCase()} ${vmid}`;

  const headerBadge = badge(scopeTag, "info");
  const header = el(
    "div",
    { className: "card-header fwsim-header" },
    el(
      "div",
      { className: "fwsim-title-group" },
      el("h3", { className: "card-title", text: "Firewall Packet Tracer (Dry-Run)" }),
      headerBadge
    ),
    el("span", {
      className: "muted fwsim-subtitle",
      text: "Simulates pve-firewall evaluation order across Datacenter -> Node -> Guest -> NIC -> IPSets/Groups -> Policy",
    })
  );

  // Preset Chips Bar
  const presetRow = el("div", { className: "fwsim-presets", role: "group", "aria-label": "Quick packet presets" });
  presetRow.appendChild(el("span", { className: "fwsim-presets-label muted", text: "Presets:" }));
  const presetButtons = new Map();
  const initialSt = getState();
  const resolvedPresets = buildFirewallSimPresets({
    meta: initialSt?.meta,
    failover: initialSt?.snapshot?.failover,
  });
  for (const preset of resolvedPresets) {
    const btn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary fwsim-preset-btn",
      dataset: { fwPreset: preset.id },
      text: preset.label,
      onClick: () => {
        const liveSt = getState();
        const latest = buildFirewallSimPresets({
          meta: liveSt?.meta,
          failover: liveSt?.snapshot?.failover,
        }).find((p) => p.id === preset.id);
        if (latest) {
          btn.textContent = latest.label;
        }
        formState = applyPresetToFormState(formState, preset.id, {
          meta: liveSt?.meta,
          failover: liveSt?.snapshot?.failover,
        });
        syncInputsFromState();
        runSimulation();
      },
    });
    presetButtons.set(preset.id, btn);
    presetRow.appendChild(btn);
  }

  // Form Controls
  const dirSelect = el(
    "select",
    {
      name: "fwsim_direction",
      "aria-label": "Packet direction",
      onChange: (ev) => {
        formState.direction = ev.target.value;
      },
    },
    el("option", { value: "IN", text: "IN (Ingress)" }),
    el("option", { value: "OUT", text: "OUT (Egress)" })
  );

  const protoSelect = el(
    "select",
    {
      name: "fwsim_protocol",
      "aria-label": "Packet protocol",
      onChange: (ev) => {
        formState.protocol = ev.target.value;
        syncProtocolFields();
      },
    },
    el("option", { value: "TCP", text: "TCP" }),
    el("option", { value: "UDP", text: "UDP" }),
    el("option", { value: "ICMP", text: "ICMP" })
  );

  const srcIpInput = el("input", {
    type: "text",
    name: "fwsim_source_ip",
    className: "mono",
    placeholder: "192.168.10.25 or 2001:db8::1",
    "aria-label": "Source IP",
    onInput: (ev) => {
      formState.source_ip = ev.target.value;
    },
  });

  const destPortInput = el("input", {
    type: "number",
    name: "fwsim_dest_port",
    className: "mono",
    min: "1",
    max: "65535",
    placeholder: "443",
    "aria-label": "Destination port",
    onInput: (ev) => {
      formState.dest_port = ev.target.value;
    },
  });

  const icmpTypeSelect = el(
    "select",
    {
      name: "fwsim_icmp_type",
      "aria-label": "ICMP type",
      onChange: (ev) => {
        formState.icmp_type = ev.target.value;
      },
    },
    el("option", { value: "echo-request", text: "echo-request (Ping / 8)" }),
    el("option", { value: "echo-reply", text: "echo-reply (0)" }),
    el("option", { value: "destination-unreachable", text: "destination-unreachable (3)" }),
    el("option", { value: "time-exceeded", text: "time-exceeded (11)" })
  );

  const portField = el("div", { className: "field fwsim-field" }, el("label", { text: "Dest Port" }), destPortInput);
  const icmpField = el("div", { className: "field fwsim-field", hidden: true }, el("label", { text: "ICMP Type" }), icmpTypeSelect);

  // Target selector (Node or Guest)
  const targetSelect = el("select", {
    name: "fwsim_target",
    "aria-label": "Target Node or Guest",
    onChange: (ev) => {
      applyTargetSelectValue(ev.target.value);
      loadGuestNicsIfNeeded();
    },
  });

  const nicSelect = el("select", {
    name: "fwsim_nic",
    "aria-label": "Guest NIC",
    onChange: (ev) => {
      formState.nic = ev.target.value;
    },
  });
  const nicField = el("div", { className: "field fwsim-field" }, el("label", { text: "Guest NIC" }), nicSelect);

  const assumeCb = el("input", {
    type: "checkbox",
    name: "fwsim_assume_enabled",
    onChange: (ev) => {
      formState.assume_enabled = ev.target.checked;
    },
  });

  const simulateBtn = el("button", {
    type: "submit",
    className: "btn btn-primary fwsim-run-btn",
    dataset: { fwSimRun: "1" },
    text: "Simulate Packet",
  });

  const errorSlot = el("div", { className: "fwsim-error", role: "alert", hidden: true });
  const resultSlot = el("div", { className: "fwsim-result", dataset: { fwSimResult: "1" } });

  function encodeTargetValue(n, gType, vid) {
    if (vid) {
      return `guest:${n}:${gType || "qemu"}:${vid}`;
    }
    return `node:${n}`;
  }

  function applyTargetSelectValue(val) {
    const str = String(val || "");
    if (str.startsWith("guest:")) {
      const [, n, gType, vidStr] = str.split(":");
      formState.node = n || defaultNode;
      formState.guest_type = gType || "qemu";
      formState.vmid = Number(vidStr) || null;
      nicField.hidden = false;
    } else if (str.startsWith("node:")) {
      formState.node = str.slice(5) || defaultNode;
      formState.guest_type = null;
      formState.vmid = null;
      nicField.hidden = true;
    }
  }

  function populateTargetOptions() {
    clear(targetSelect);
    const liveNodes = getNodes();
    const liveGuests = getGuests().filter((g) => !g.template);

    if (scope === "guest" && vmid) {
      const g = liveGuests.find((x) => Number(x.vmid) === Number(vmid));
      const label = `${String(guestType || g?.type || "qemu").toUpperCase()} ${vmid}${g?.name ? ` (${g.name})` : ""} on ${defaultNode}`;
      const val = encodeTargetValue(defaultNode, guestType || g?.type || "qemu", vmid);
      targetSelect.appendChild(el("option", { value: val, text: label }));
      targetSelect.value = val;
      targetSelect.disabled = true;
      nicField.hidden = false;
      return;
    }

    const filteredNodes = scope === "node" ? liveNodes.filter((n) => n.node === defaultNode) : liveNodes;
    const nodeList = filteredNodes.length > 0 ? filteredNodes : [{ node: defaultNode }];
    const nodeGroup = el("optgroup", { label: "Nodes" });
    for (const n of nodeList) {
      nodeGroup.appendChild(
        el("option", { value: encodeTargetValue(n.node, null, null), text: `Node ${n.node} (Host Firewall)` })
      );
    }
    targetSelect.appendChild(nodeGroup);

    const filteredGuests =
      scope === "node" ? liveGuests.filter((g) => g.node === defaultNode) : liveGuests;
    if (filteredGuests.length > 0) {
      const guestGroup = el("optgroup", { label: "Guests (VMs & Containers)" });
      for (const g of filteredGuests) {
        const prefix = g.type === "qemu" ? "VM" : "CT";
        guestGroup.appendChild(
          el("option", {
            value: encodeTargetValue(g.node, g.type, g.vmid),
            text: `${prefix} ${g.vmid} (${g.name || g.id}) — ${g.node}`,
          })
        );
      }
      targetSelect.appendChild(guestGroup);
    }

    const desiredVal = encodeTargetValue(formState.node, formState.guest_type, formState.vmid);
    targetSelect.value = desiredVal;
    if (!targetSelect.value && targetSelect.options.length > 0) {
      targetSelect.selectedIndex = 0;
      applyTargetSelectValue(targetSelect.value);
    }
    nicField.hidden = !formState.vmid;
  }

  function renderNicOptions(nicNames) {
    clear(nicSelect);
    for (const nicName of nicNames) {
      const info = nicConfigs[nicName];
      const suffix = info
        ? ` (${info.bridge ? `${info.bridge}, ` : ""}fw=${info.firewall ? "1" : "0"})`
        : "";
      nicSelect.appendChild(el("option", { value: nicName, text: `${nicName}${suffix}` }));
    }
    if (nicNames.includes(formState.nic)) {
      nicSelect.value = formState.nic;
    } else {
      formState.nic = nicNames[0] || "net0";
      nicSelect.value = formState.nic;
    }
  }

  async function loadGuestNicsIfNeeded() {
    if (nicAbort) nicAbort.abort();
    if (!formState.vmid || !formState.node) {
      nicField.hidden = true;
      return;
    }
    nicField.hidden = false;
    nicConfigs = {};
    renderNicOptions(["net0"]);
    nicAbort = new AbortController();
    const gType = formState.guest_type || "qemu";
    try {
      const res = await apiGetSwr(
        `/api/nodes/${encodeURIComponent(formState.node)}/guests/${encodeURIComponent(gType)}/${formState.vmid}/config`,
        { freshMs: 15000, signal: nicAbort.signal }
      );
      if (destroyed) return;
      const cfg = res?.data?.config || res?.data || {};
      const nics = extractNicNamesFromConfig(cfg);
      for (const n of nics) {
        nicConfigs[n] = parseNicInfoSummary(cfg[n]);
      }
      renderNicOptions(nics);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      renderNicOptions(["net0"]);
    }
  }

  function syncProtocolFields() {
    const isIcmp = formState.protocol === "ICMP";
    portField.hidden = isIcmp;
    icmpField.hidden = !isIcmp;
  }

  function syncInputsFromState() {
    dirSelect.value = formState.direction;
    protoSelect.value = formState.protocol;
    srcIpInput.value = formState.source_ip;
    destPortInput.value = formState.dest_port === null || formState.dest_port === undefined ? "" : String(formState.dest_port);
    icmpTypeSelect.value = formState.icmp_type || "echo-request";
    assumeCb.checked = Boolean(formState.assume_enabled);
    syncProtocolFields();
  }

  function showInlineError(msg) {
    if (!msg) {
      errorSlot.hidden = true;
      errorSlot.textContent = "";
      return;
    }
    errorSlot.hidden = false;
    errorSlot.textContent = msg;
  }

  function handleJumpToWinningRule(simData) {
    const wr = simData?.winning_rule;
    if (!wr || !Number.isInteger(wr.pos)) return;
    if (typeof onJumpToRule === "function") {
      const handled = onJumpToRule({
        scope: wr.scope,
        pos: wr.pos,
        winningRule: wr,
        target: simData.target,
      });
      if (handled !== false) return;
    }

    // Fallback cross-scope navigation: jump to the winning rule's scope firewall tab & highlight
    requestFirewallRuleHighlight({ scope: wr.scope, pos: wr.pos });
    if (wr.scope === "datacenter") {
      selectResource("datacenter", "firewall");
    } else if (wr.scope === "node" && simData.target?.node) {
      selectResource(`node/${simData.target.node}`, "firewall");
    } else if (wr.scope === "guest" && simData.target?.guest_type && simData.target?.vmid) {
      selectResource(`${simData.target.guest_type}/${simData.target.vmid}`, "firewall");
    }
  }

  function renderResult(simData) {
    clear(resultSlot);
    if (!simData) {
      resultSlot.appendChild(
        el("div", {
          className: "fwsim-empty muted",
          text: "Choose a preset or enter Source IP, Protocol, Port, and Target, then click Simulate Packet.",
        })
      );
      return;
    }

    const pres = formatVerdictPresentation(simData);
    const verdictBanner = el("div", {
      className: `fwsim-verdict fwsim-verdict-${pres.variant}`,
      dataset: {
        fwSimVerdict: pres.verdict,
        fwSimReason: simData.reason || "",
      },
    });

    const verdictLeft = el(
      "div",
      { className: "fwsim-verdict-main" },
      el(
        "div",
        { className: "fwsim-verdict-title-row" },
        badge(pres.badgeText, pres.variant),
        el("strong", { className: "fwsim-verdict-headline", text: pres.headline })
      ),
      el("div", { className: "fwsim-verdict-summary", text: pres.subtitle })
    );

    const verdictActions = el("div", { className: "fwsim-verdict-actions actions-row" });
    if (pres.canJumpToRule) {
      verdictActions.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          dataset: { fwJumpRule: String(pres.winningRule.pos), fwJumpScope: pres.winningRule.scope },
          text: `Jump to Winning Rule (#${pres.winningRule.pos})`,
          onClick: () => handleJumpToWinningRule(simData),
        })
      );
    }
    if (pres.canQuickAllow && typeof onQuickCreateAllowRule === "function") {
      verdictActions.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          dataset: { fwQuickAllow: "1" },
          text: "+ Quick-Create Allow Rule",
          onClick: () => {
            const initialVals = buildQuickAllowRuleInitialValues(lastPayload, simData);
            onQuickCreateAllowRule(initialVals, {
              target: simData.target,
              simResult: simData,
              rerun: () => runSimulation(),
            });
          },
        })
      );
    }

    verdictBanner.append(verdictLeft, verdictActions);
    resultSlot.appendChild(verdictBanner);

    // Packet & Target metadata strip
    const pkt = simData.packet || {};
    const tgt = simData.target || {};
    const pktDesc =
      pkt.protocol === "ICMP"
        ? `${pkt.direction} ICMP (${pkt.icmp_type || "echo-request"}) from ${pkt.source_ip}`
        : `${pkt.direction} ${pkt.protocol} ${pkt.source_ip} -> :${pkt.dest_port}`;
    const tgtDesc = tgt.vmid
      ? `${String(tgt.guest_type || "guest").toUpperCase()} ${tgt.vmid}${tgt.guest_name ? ` (${tgt.guest_name})` : ""} on ${tgt.node} · ${tgt.nic || "net0"} (fw=${tgt.nic_firewall ? "1" : "0"})`
      : `Node ${tgt.node} (${tgt.cluster_id || "cluster"})`;

    resultSlot.appendChild(
      el(
        "div",
        { className: "fwsim-meta-strip mono" },
        el("span", { text: `Packet: ${pktDesc}` }),
        el("span", { text: `Target: ${tgtDesc}` })
      )
    );

    // Step-by-step evaluation pipeline
    const pipeline = el("ol", {
      className: "fwsim-pipeline",
      dataset: { fwSimPipeline: "1" },
      "aria-label": "Firewall evaluation trace hops",
    });

    const hops = Array.isArray(simData.hops) ? simData.hops : [];
    for (const hop of hops) {
      const hp = formatHopPresentation(hop);
      const li = el("li", {
        className: [
          "fwsim-hop",
          hp.isWinner ? "is-winner" : "",
          hp.isBypass ? "is-bypass" : "",
          hop.is_terminal ? "is-terminal" : "",
        ]
          .filter(Boolean)
          .join(" "),
        dataset: {
          fwHopStage: hop.stage || "",
          fwHopOutcome: hop.outcome || "",
          fwHopPos: Number.isInteger(hop.rule_pos) ? String(hop.rule_pos) : "",
        },
      });

      const hopHead = el(
        "div",
        { className: "fwsim-hop-head" },
        el("span", { className: "fwsim-hop-idx mono", text: `${(hop.index ?? 0) + 1}` }),
        el("strong", { className: "fwsim-hop-title", text: hop.title || hop.stage }),
        badge(hp.statusLabel, hp.variant)
      );
      if (hp.ruleLabel) {
        hopHead.appendChild(badge(hp.ruleLabel, "info"));
      }
      if (hop.comment) {
        hopHead.appendChild(el("span", { className: "fwsim-hop-comment muted", text: hop.comment }));
      }

      li.appendChild(hopHead);
      li.appendChild(el("div", { className: "fwsim-hop-explain", text: hop.explanation || "" }));

      // Expandable evaluated rules detail when a rule stage inspected >= 1 rule
      const evalRules = Array.isArray(hop.evaluated_rules) ? hop.evaluated_rules : [];
      if (evalRules.length > 0) {
        const listEl = el("div", { className: "fwsim-eval-rules" });
        for (const er of evalRules) {
          listEl.appendChild(
            el(
              "div",
              {
                className: `fwsim-eval-rule ${er.matched ? "is-matched" : ""}`,
                dataset: { fwEvalPos: String(er.pos) },
              },
              el("span", { className: "mono fwsim-eval-pos", text: `#${er.pos}` }),
              badge(er.action || "RULE", er.matched ? (er.action === "ACCEPT" ? "ok" : "err") : ""),
              el("span", { className: "fwsim-eval-reason", text: er.reason || "" })
            )
          );
        }
        const details = el(
          "details",
          { className: "fwsim-hop-details", open: Boolean(hop.is_terminal) },
          el("summary", { text: `Evaluated ${evalRules.length} rule(s)` }),
          listEl
        );
        li.appendChild(details);
      }

      pipeline.appendChild(li);
    }

    resultSlot.appendChild(pipeline);
  }

  async function runSimulation() {
    showInlineError("");
    const check = validateSimInputClient(formState);
    if (!check.ok) {
      showInlineError(check.error);
      return null;
    }

    if (simAbort) simAbort.abort();
    simAbort = new AbortController();
    isRunning = true;
    simulateBtn.disabled = true;
    simulateBtn.textContent = "Simulating...";
    lastPayload = check.payload;

    try {
      const res = await apiPost("/api/firewall/simulate", check.payload, {
        signal: simAbort.signal,
      });
      if (destroyed) return null;
      lastResult = res?.data || null;
      renderResult(lastResult);
      return lastResult;
    } catch (err) {
      if (isAbortError(err) || destroyed) return null;
      showInlineError(err?.message || "Firewall simulation failed.");
      return null;
    } finally {
      if (!destroyed) {
        isRunning = false;
        simulateBtn.disabled = false;
        simulateBtn.textContent = "Simulate Packet";
      }
    }
  }

  const form = el(
    "form",
    {
      className: "fwsim-form",
      onSubmit: (ev) => {
        ev.preventDefault();
        if (!isRunning) {
          runSimulation();
        }
      },
    },
    el(
      "div",
      { className: "fwsim-grid" },
      el("div", { className: "field fwsim-field" }, el("label", { text: "Direction" }), dirSelect),
      el("div", { className: "field fwsim-field" }, el("label", { text: "Protocol" }), protoSelect),
      el("div", { className: "field fwsim-field fwsim-field-wide" }, el("label", { text: "Source IP" }), srcIpInput),
      portField,
      icmpField,
      el("div", { className: "field fwsim-field fwsim-field-wide" }, el("label", { text: "Target (Node / Guest)" }), targetSelect),
      nicField
    ),
    el(
      "div",
      { className: "fwsim-actions-bar" },
      el(
        "label",
        { className: "sf-checkbox-row fwsim-assume-toggle" },
        assumeCb,
        el("span", { text: "Assume firewall layers enabled (dry-run rules even if disabled)" })
      ),
      simulateBtn
    )
  );

  root.append(header, presetRow, form, errorSlot, resultSlot);

  populateTargetOptions();
  syncInputsFromState();
  renderResult(null);
  loadGuestNicsIfNeeded();

  // Apply pending Ctrl+K `trace` open request if present
  function applyOpenRequest(req) {
    if (!req || destroyed) return;
    if (req.preset) {
      const liveSt = getState();
      formState = applyPresetToFormState(formState, req.preset, {
        meta: liveSt?.meta,
        failover: liveSt?.snapshot?.failover,
      });
    }
    if (req.node) {
      formState.node = req.node;
    }
    if (req.vmid) {
      formState.vmid = Number(req.vmid);
      formState.guest_type = req.guestType || "qemu";
    } else if (req.targetScope === "node") {
      formState.vmid = null;
      formState.guest_type = null;
    }
    populateTargetOptions();
    syncInputsFromState();
    loadGuestNicsIfNeeded();
    if (typeof root.scrollIntoView === "function") {
      root.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    srcIpInput.focus?.();
    if (req.autoRun) {
      runSimulation();
    }
  }

  const pendingReq = consumeFirewallTracerOpen();
  if (pendingReq) {
    applyOpenRequest(pendingReq);
  }

  // Listen for live Ctrl+K `trace` events when already on a Firewall tab
  const onOpenEvent = (ev) => {
    const detail = ev?.detail || {};
    const st = getState();
    if (st.activeTab !== "firewall") return;
    applyOpenRequest(detail);
  };
  if (typeof window !== "undefined") {
    window.addEventListener("pve-open-firewall-tracer", onOpenEvent);
  }

  return {
    element: root,
    runSimulation,
    getLastResult() {
      return lastResult;
    },
    refreshTargets() {
      populateTargetOptions();
    },
    destroy() {
      destroyed = true;
      if (simAbort) simAbort.abort();
      if (nicAbort) nicAbort.abort();
      if (typeof window !== "undefined") {
        window.removeEventListener("pve-open-firewall-tracer", onOpenEvent);
      }
    },
  };
}

/**
 * Wave 2 (U1): Interactive Network & SDN Topology Map.
 *
 * Zero-dependency, XSS-safe SVG layered topology builder and viewer:
 *   Physical NICs (eth/eno/enp) -> Bonds -> Linux Bridges (vmbr*) & SDN VNets
 *     -> VLAN Tags -> Attached QEMU VMs & LXC CTs
 *
 * Features:
 * - Pure exported graph, layout, path-highlighting & flow-scaling helpers
 * - Mouse-wheel zoom around cursor, pointer drag pan, touch pinch-zoom & Fit to Screen
 * - Animated dashed RX+TX flow lines scaled by live throughput (prefers-reduced-motion aware)
 * - Status badges (running / stopped / pending)
 * - Hover & keyboard-focus upstream/downstream path highlighting
 * - Click-on-node Quick Inspector drawer with direct NIC / Interface / SDN editors & navigation
 *
 * Strictly uses document.createElementNS + DOM APIs / textContent (ZERO innerHTML).
 */

import { apiGet, apiGetSwr, apiPut, isAbortError, peekApiCache } from "../lib/api.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatPct,
  formatRate,
  skeletonBlock,
  statusBadge,
} from "../lib/dom.js";
import { PropString } from "../lib/pve-propstring.js";
import {
  getGuests,
  getNodes,
  getState,
  selectResource,
  subscribe,
} from "../lib/store.js";
import { showToast } from "./modal.js";
import { openSchemaModal } from "./schema-form.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const QEMU_NIC_MODELS = ["virtio", "e1000", "e1000e", "vmxnet3", "rtl8139", "ne2k_pci", "pcnet"];
const PHYSICAL_NIC_RE = /^(?:eth|eno|enp|ens|em|enx|nic|ib)\d/i;

export const TOPOLOGY_LAYERS = [
  { id: "nic", label: "Physical NICs", shortLabel: "NICs", width: 192 },
  { id: "bond", label: "Bonds", shortLabel: "Bonds", width: 184 },
  { id: "bridge", label: "Bridges & SDN VNets", shortLabel: "Bridges / SDN", width: 214 },
  { id: "vlan", label: "VLAN Tags", shortLabel: "VLANs", width: 162 },
  { id: "guest", label: "QEMU VMs & LXC CTs", shortLabel: "Guests", width: 218 },
];

function isTruthy(v) {
  return v === true || v === 1 || v === "1" || v === "true" || v === "on" || v === "yes";
}

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  if (text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

function truncateText(text, maxLen = 24) {
  const s = String(text ?? "");
  if (s.length <= maxLen) return s;
  return `${s.slice(0, Math.max(1, maxLen - 1))}…`;
}

function splitPortList(raw) {
  if (!raw || typeof raw !== "string") return [];
  return raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter((s) => s && s.toLowerCase() !== "none");
}

function isPhysicalIface(item) {
  const t = String(item?.type || "").toLowerCase();
  if (t === "eth") return true;
  if (t === "bridge" || t === "ovsbridge" || t === "bond" || t === "ovsbond" || t === "vlan" || t === "ovsport" || t === "ovsintport") {
    return false;
  }
  return PHYSICAL_NIC_RE.test(String(item?.iface || ""));
}

function isBondIface(item) {
  const t = String(item?.type || "").toLowerCase();
  return t === "bond" || t === "ovsbond";
}

function isBridgeIface(item) {
  const t = String(item?.type || "").toLowerCase();
  return t === "bridge" || t === "ovsbridge";
}

function isVlanIface(item) {
  const t = String(item?.type || "").toLowerCase();
  return t === "vlan" || t === "ovsintport";
}

// =============================================================================
// 1. Pure Exported Parsers, Graph Builder, Layout, Highlight & Flow Scaling
// =============================================================================

/**
 * Parses a Proxmox QEMU or LXC `netN` property string via lossless `PropString`.
 */
export function parseGuestNicPropString(nicKey, rawValue, guestType = "qemu") {
  const raw = String(rawValue ?? "").trim();
  const ps = PropString.parse(raw);
  const isLxc = String(guestType).toLowerCase() === "lxc";

  let model = null;
  let mac = null;
  let ifaceName = null;

  if (isLxc) {
    ifaceName = ps.get("name") || `eth${String(nicKey || "net0").replace(/^net/, "") || "0"}`;
    mac = ps.get("hwaddr") || null;
    model = "veth";
  } else {
    for (const candidate of QEMU_NIC_MODELS) {
      const val = ps.get(candidate);
      if (val !== undefined) {
        model = candidate;
        mac = val || null;
        break;
      }
    }
    if (!model) {
      model = ps.get("model") || ps.leading() || "virtio";
    }
    if (!mac) {
      mac = ps.get("macaddr") || null;
    }
  }

  const tagRaw = ps.get("tag");
  const tagNum = tagRaw !== undefined && /^\d+$/.test(String(tagRaw).trim()) ? Number(tagRaw) : null;
  const mtuRaw = ps.get("mtu");
  const mtu = mtuRaw !== undefined && /^\d+$/.test(String(mtuRaw).trim()) ? Number(mtuRaw) : null;

  return {
    key: String(nicKey || "net0"),
    raw,
    guestType: isLxc ? "lxc" : "qemu",
    model,
    mac,
    ifaceName,
    bridge: ps.get("bridge") || null,
    tag: tagNum !== null && tagNum >= 1 && tagNum <= 4094 ? tagNum : null,
    trunks: ps.get("trunks") || null,
    ip: ps.get("ip") || null,
    ip6: ps.get("ip6") || null,
    gw: ps.get("gw") || null,
    firewall: isTruthy(ps.get("firewall")),
    mtu,
    rate: ps.get("rate") || null,
    linkDown: isTruthy(ps.get("link_down")),
    hasPending: false,
    pendingRaw: null,
  };
}

/**
 * Extracts all `net0..net31` NIC attachments from active `config` + staged `pendingMap`.
 */
export function extractGuestNicAttachments(config = {}, pendingMap = {}, guestType = "qemu") {
  const keySet = new Set();
  for (const k of Object.keys(config || {})) {
    if (/^net\d+$/.test(k)) keySet.add(k);
  }
  for (const k of Object.keys(pendingMap || {})) {
    if (/^net\d+$/.test(k)) keySet.add(k);
  }

  const keys = Array.from(keySet).sort((a, b) => Number(a.slice(3)) - Number(b.slice(3)));
  const out = [];

  for (const key of keys) {
    const activeVal = config?.[key];
    const pendEntry = pendingMap?.[key];
    const hasPending = Boolean(pendEntry);
    const pendingVal =
      pendEntry && typeof pendEntry === "object"
        ? pendEntry.pending ?? pendEntry.value ?? null
        : pendEntry ?? null;
    const rawStr =
      typeof activeVal === "string" && activeVal.trim()
        ? activeVal
        : typeof pendingVal === "string" && pendingVal.trim()
          ? pendingVal
          : null;
    if (!rawStr) continue;

    const parsed = parseGuestNicPropString(key, rawStr, guestType);
    parsed.hasPending = hasPending;
    if (hasPending && typeof pendingVal === "string") {
      parsed.pendingRaw = pendingVal;
    }
    out.push(parsed);
  }

  return out;
}

/**
 * Computes animated dashed flow visuals from live RX+TX bytes/sec throughput.
 */
export function computeFlowVisuals(rxTxBps, isActive = true) {
  const bps = Number(rxTxBps);
  if (!isActive || !Number.isFinite(bps) || bps <= 0) {
    return {
      animated: false,
      strokeWidth: 1.5,
      dashDurationSec: 0,
      tier: "idle",
    };
  }
  const logVal = Math.log10(Math.max(1024, bps));
  const norm = Math.max(0, Math.min(1, (logVal - 3.0) / 5.5));
  const strokeWidth = Number((1.7 + norm * 2.1).toFixed(2));
  const dashDurationSec = Number((3.0 - norm * 2.35).toFixed(2));
  const tier = norm >= 0.65 ? "high" : norm >= 0.3 ? "med" : "low";
  return {
    animated: true,
    strokeWidth,
    dashDurationSec,
    tier,
  };
}

/**
 * Builds the 5-column layered Network & SDN topology graph from node networks,
 * optional cluster SDN state, cluster guests, and guest config payloads.
 */
export function buildTopologyGraph({
  nodes = [],
  nodeNetworks = {},
  sdn = null,
  guests = [],
  guestConfigs = {},
  nodeFilter = "all",
  includeTemplates = false,
} = {}) {
  const allNodeNames = (Array.isArray(nodes) ? nodes : [])
    .map((n) => (typeof n === "string" ? n : n?.node))
    .filter(Boolean);
  for (const k of Object.keys(nodeNetworks || {})) {
    if (!allNodeNames.includes(k)) allNodeNames.push(k);
  }
  allNodeNames.sort((a, b) => a.localeCompare(b));

  const activeNodeNames =
    nodeFilter && nodeFilter !== "all"
      ? allNodeNames.filter((n) => n === nodeFilter)
      : allNodeNames;
  const activeNodeSet = new Set(activeNodeNames);
  const multiNode = activeNodeNames.length > 1;

  const nodeStatusMap = new Map();
  for (const n of nodes || []) {
    if (n && typeof n === "object" && n.node) {
      nodeStatusMap.set(n.node, n.status || "online");
    }
  }

  const graphNodes = [];
  const nodeMap = new Map();
  const edges = [];
  const edgeMap = new Map();

  function addNode(spec) {
    if (nodeMap.has(spec.id)) {
      return nodeMap.get(spec.id);
    }
    const item = {
      ...spec,
      bps: Number(spec.bps) || 0,
      rxBps: Number(spec.rxBps) || 0,
      txBps: Number(spec.txBps) || 0,
      associatedIds: new Set(spec.associatedIds || []),
      hostedSdnIds: new Set(spec.hostedSdnIds || []),
    };
    graphNodes.push(item);
    nodeMap.set(item.id, item);
    return item;
  }

  function addEdge({ from, to, kind = "link", label = "", viaBridgeId = null, bps = 0, active = true, meta = null }) {
    if (!from || !to || from === to) return null;
    if (!nodeMap.has(from) || !nodeMap.has(to)) return null;
    const edgeId = `${from}->${to}${label ? `:${label}` : ""}`;
    if (edgeMap.has(edgeId)) {
      const existing = edgeMap.get(edgeId);
      existing.bps += Number(bps) || 0;
      existing.active = existing.active || Boolean(active);
      return existing;
    }
    const edge = {
      id: edgeId,
      from,
      to,
      kind,
      label,
      viaBridgeId,
      bps: Number(bps) || 0,
      active: Boolean(active),
      meta,
    };
    edges.push(edge);
    edgeMap.set(edgeId, edge);
    return edge;
  }

  // Track bridge upstream ports so SDN VNets & traffic propagation know exact uplinks
  const bridgeUplinks = new Map(); // bridgeId -> Set<uplinkNodeId>
  const bondSlaves = new Map(); // bondId -> Set<nicNodeId>

  // 1. Ingest Host Interfaces (NICs, Bonds, Bridges, Host VLANs) per node
  for (const nodeName of activeNodeNames) {
    const netPayload = nodeNetworks?.[nodeName] || {};
    const ifaces = Array.isArray(netPayload.data)
      ? netPayload.data
      : Array.isArray(netPayload)
        ? netPayload
        : [];
    const mgmtIp = netPayload.management_ip || null;
    const hostOnline = (nodeStatusMap.get(nodeName) || "online") === "online";

    const byName = new Map();
    for (const iface of ifaces) {
      if (iface?.iface) byName.set(String(iface.iface), iface);
    }

    // Pass 1a: Physical NICs (Column 0)
    for (const iface of ifaces) {
      if (!isPhysicalIface(iface)) continue;
      const isPending = isTruthy(iface.pending);
      const isUp = hostOnline && isTruthy(iface.active);
      addNode({
        id: `nic:${nodeName}:${iface.iface}`,
        layer: "nic",
        kind: "nic",
        nodeName,
        ifaceName: iface.iface,
        title: multiNode ? `${nodeName} · ${iface.iface}` : iface.iface,
        subtitle: iface.mtu ? `MTU ${iface.mtu}${iface.comments ? ` · ${iface.comments}` : ""}` : iface.comments || "Physical NIC",
        status: isUp ? "running" : "stopped",
        statusLabel: isUp ? "up" : "down",
        hasPending: isPending,
        isMgmt: Boolean(mgmtIp && iface.address === mgmtIp),
        raw: iface,
        netPayload,
      });
    }

    // Helper to ensure referenced physical port exists even if omitted in sparse PVE output
    const ensurePhysicalNic = (portName) => {
      const basePort = String(portName).split(".")[0];
      const id = `nic:${nodeName}:${basePort}`;
      if (!nodeMap.has(id)) {
        addNode({
          id,
          layer: "nic",
          kind: "nic",
          nodeName,
          ifaceName: basePort,
          title: multiNode ? `${nodeName} · ${basePort}` : basePort,
          subtitle: "Inferred Uplink NIC",
          status: hostOnline ? "running" : "stopped",
          statusLabel: hostOnline ? "up" : "down",
          hasPending: false,
          isMgmt: false,
          raw: byName.get(basePort) || { iface: basePort, type: "eth", active: hostOnline ? 1 : 0 },
          netPayload,
        });
      }
      return id;
    };

    // Pass 1b: Bonds (Column 1)
    for (const iface of ifaces) {
      if (!isBondIface(iface)) continue;
      const isPending = isTruthy(iface.pending);
      const isUp = hostOnline && isTruthy(iface.active);
      const bondId = `bond:${nodeName}:${iface.iface}`;
      const mode = iface.bond_mode || iface.ovs_options || "bond";
      const slaves = splitPortList(iface.slaves || iface.ovs_bonds || "");
      addNode({
        id: bondId,
        layer: "bond",
        kind: "bond",
        nodeName,
        ifaceName: iface.iface,
        title: multiNode ? `${nodeName} · ${iface.iface}` : iface.iface,
        subtitle: `${mode}${slaves.length ? ` (${slaves.join(", ")})` : ""}`,
        status: isUp ? "running" : "stopped",
        statusLabel: isUp ? "up" : "down",
        hasPending: isPending,
        isMgmt: Boolean(mgmtIp && iface.address === mgmtIp),
        raw: iface,
        netPayload,
      });

      const slaveSet = new Set();
      for (const slave of slaves) {
        const nicId = ensurePhysicalNic(slave);
        slaveSet.add(nicId);
        addEdge({ from: nicId, to: bondId, kind: "bond-slave", active: isUp });
      }
      bondSlaves.set(bondId, slaveSet);
    }

    // Pass 1c: Linux / OVS Bridges (Column 2)
    for (const iface of ifaces) {
      if (!isBridgeIface(iface)) continue;
      const isPending = isTruthy(iface.pending);
      const isUp = hostOnline && isTruthy(iface.active);
      const isMgmt = Boolean(mgmtIp && iface.address === mgmtIp);
      const bridgeId = `bridge:${nodeName}:${iface.iface}`;
      const vlanAware = isTruthy(iface.bridge_vlan_aware);
      const parts = [];
      if (iface.cidr) parts.push(iface.cidr);
      if (vlanAware) parts.push("VLAN-aware");
      if (iface.mtu && Number(iface.mtu) !== 1500) parts.push(`MTU ${iface.mtu}`);

      addNode({
        id: bridgeId,
        layer: "bridge",
        kind: "bridge",
        nodeName,
        ifaceName: iface.iface,
        title: multiNode ? `${nodeName} · ${iface.iface}` : iface.iface,
        subtitle: parts.join(" · ") || iface.comments || "Linux Bridge",
        status: isUp ? "running" : "stopped",
        statusLabel: isUp ? "up" : "down",
        hasPending: isPending,
        isMgmt,
        vlanAware,
        raw: iface,
        netPayload,
      });

      const uplinks = new Set();
      const ports = splitPortList(iface.bridge_ports || iface.ovs_ports || "");
      for (const port of ports) {
        const basePort = port.split(".")[0];
        const bondCandidate = `bond:${nodeName}:${basePort}`;
        if (nodeMap.has(bondCandidate)) {
          uplinks.add(bondCandidate);
          addEdge({ from: bondCandidate, to: bridgeId, kind: "bridge-port", active: isUp });
        } else {
          const nicId = ensurePhysicalNic(basePort);
          uplinks.add(nicId);
          addEdge({ from: nicId, to: bridgeId, kind: "bridge-port", active: isUp });
        }
      }
      bridgeUplinks.set(bridgeId, uplinks);
    }

    // Pass 1d: Host Linux VLAN interfaces (Column 3)
    for (const iface of ifaces) {
      if (!isVlanIface(iface)) continue;
      const isPending = isTruthy(iface.pending);
      const isUp = hostOnline && isTruthy(iface.active);
      const rawDev = iface["vlan-raw-device"] || (iface.iface.includes(".") ? iface.iface.split(".")[0] : null);
      const vid = iface["vlan-id"] ?? (iface.iface.includes(".") ? Number(iface.iface.split(".")[1]) : null);
      const vlanId = `vlan:host:${nodeName}:${iface.iface}`;
      addNode({
        id: vlanId,
        layer: "vlan",
        kind: "host-vlan",
        nodeName,
        ifaceName: iface.iface,
        vlanTag: Number.isFinite(Number(vid)) ? Number(vid) : null,
        title: multiNode ? `${nodeName} · ${iface.iface}` : iface.iface,
        subtitle: iface.cidr ? `${iface.cidr}${vid ? ` · Tag ${vid}` : ""}` : vid ? `Host VLAN ${vid}` : "Host VLAN",
        status: isUp ? "running" : "stopped",
        statusLabel: isUp ? "up" : "down",
        hasPending: isPending,
        raw: iface,
        netPayload,
      });

      if (rawDev) {
        const parentCandidates = [
          `bridge:${nodeName}:${rawDev}`,
          `bond:${nodeName}:${rawDev}`,
          `nic:${nodeName}:${rawDev}`,
        ];
        const parentId = parentCandidates.find((id) => nodeMap.has(id));
        if (parentId) {
          addEdge({ from: parentId, to: vlanId, kind: "host-vlan", active: isUp });
        }
      }
    }
  }

  // 2. Ingest Cluster SDN Zones, VNets & Subnets (Column 2)
  const sdnZonesByName = new Map();
  const sdnVnetIds = new Set();
  const sdnSubnetsByVnet = new Map();

  if (sdn && typeof sdn === "object") {
    for (const z of sdn.zones || []) {
      if (z?.zone && z.state !== "deleted") {
        sdnZonesByName.set(String(z.zone), z);
      }
    }
    for (const sub of sdn.subnets || []) {
      if (sub?.vnet && sub.state !== "deleted") {
        let list = sdnSubnetsByVnet.get(sub.vnet);
        if (!list) {
          list = [];
          sdnSubnetsByVnet.set(sub.vnet, list);
        }
        list.push(sub);
      }
    }

    for (const vnet of sdn.vnets || []) {
      if (!vnet?.vnet || vnet.state === "deleted") continue;
      const zone = sdnZonesByName.get(vnet.zone) || null;
      const zoneNodes = zone?.nodes ? splitPortList(zone.nodes) : null;
      const eligibleNodes = zoneNodes
        ? activeNodeNames.filter((n) => zoneNodes.includes(n))
        : activeNodeNames;
      if (eligibleNodes.length === 0) continue;

      const subs = sdnSubnetsByVnet.get(vnet.vnet) || [];
      const hasPending =
        (vnet.state && vnet.state !== "ok") ||
        Boolean(zone?.state && zone.state !== "ok") ||
        subs.some((s) => s.state && s.state !== "ok");

      const sdnId = `sdn:${vnet.vnet}`;
      const subSummary = subs.map((s) => s.cidr).filter(Boolean).join(", ");
      const zoneInfo = zone ? `${zone.zone} (${zone.type})` : vnet.zone || "SDN";
      const sdnNode = addNode({
        id: sdnId,
        layer: "bridge",
        kind: "sdn-vnet",
        nodeName: multiNode ? null : eligibleNodes[0],
        vnetName: vnet.vnet,
        zoneName: vnet.zone,
        title: `SDN · ${vnet.vnet}`,
        subtitle: [zoneInfo, subSummary || vnet.alias].filter(Boolean).join(" · "),
        status: "running",
        statusLabel: "sdn",
        hasPending,
        raw: vnet,
        zoneRaw: zone,
        subnets: subs,
        eligibleNodes,
      });
      sdnVnetIds.add(vnet.vnet);

      // Link SDN VNet upstream to each eligible node's Zone Bridge & its Bond/NIC uplinks
      for (const nodeName of eligibleNodes) {
        let bridgeId = null;
        if (zone?.bridge && nodeMap.has(`bridge:${nodeName}:${zone.bridge}`)) {
          bridgeId = `bridge:${nodeName}:${zone.bridge}`;
        } else if (zone?.peers) {
          const peerList = splitPortList(zone.peers);
          for (const candidate of graphNodes) {
            if (
              candidate.nodeName === nodeName &&
              candidate.kind === "bridge" &&
              candidate.raw?.address &&
              peerList.includes(candidate.raw.address)
            ) {
              bridgeId = candidate.id;
              break;
            }
          }
        }
        if (!bridgeId && nodeMap.has(`bridge:${nodeName}:vmbr0`)) {
          bridgeId = `bridge:${nodeName}:vmbr0`;
        }
        if (bridgeId) {
          const bNode = nodeMap.get(bridgeId);
          sdnNode.associatedIds.add(bridgeId);
          bNode.hostedSdnIds.add(sdnId);
          const uplinks = bridgeUplinks.get(bridgeId);
          if (uplinks && uplinks.size > 0) {
            for (const upId of uplinks) {
              addEdge({
                from: upId,
                to: sdnId,
                kind: "sdn-uplink",
                viaBridgeId: bridgeId,
                active: bNode.status === "running",
              });
            }
          }
        }
      }
    }
  }

  // 3. Ingest Guests & Guest NIC Attachments (Columns 3 & 4)
  const sortedGuests = [...(Array.isArray(guests) ? guests : [])]
    .filter((g) => g && activeNodeSet.has(g.node))
    .filter((g) => includeTemplates || !g.template)
    .sort((a, b) => {
      const nodeCmp = String(a.node || "").localeCompare(String(b.node || ""));
      if (nodeCmp !== 0) return nodeCmp;
      return (Number(a.vmid) || 0) - (Number(b.vmid) || 0);
    });

  // Track SDN VNet traffic per host node for accurate upstream propagation
  const sdnNodeTraffic = new Map(); // `${sdnId}|${nodeName}` -> bps

  for (const g of sortedGuests) {
    const guestKey = g.id || `${g.type}/${g.vmid}`;
    const cfgEnvelope = guestConfigs?.[guestKey] || {};
    const cfg = cfgEnvelope.config || cfgEnvelope;
    const pendingMap = cfgEnvelope.pending_map || {};
    const nics = extractGuestNicAttachments(cfg, pendingMap, g.type);

    const isRunning = g.status === "running";
    const guestHasPending =
      Object.keys(pendingMap || {}).length > 0 || nics.some((n) => n.hasPending);
    const rxBps = isRunning ? Number(g.netin) || 0 : 0;
    const txBps = isRunning ? Number(g.netout) || 0 : 0;
    const totalBps = rxBps + txBps;

    const kindPrefix = g.type === "lxc" ? "CT" : "VM";
    const nicSummary =
      nics.length > 0
        ? nics
            .map((n) => `${n.key}: ${n.bridge || "?"}${n.tag ? `.${n.tag}` : ""}`)
            .join(" · ")
        : "No NIC configured";

    const guestNodeId = `guest:${guestKey}`;
    addNode({
      id: guestNodeId,
      layer: "guest",
      kind: "guest",
      nodeName: g.node,
      guestId: guestKey,
      guestType: g.type,
      vmid: g.vmid,
      title: `${kindPrefix} ${g.vmid} · ${g.name || guestKey}`,
      subtitle: multiNode ? `${g.node} · ${nicSummary}` : nicSummary,
      status: g.template ? "stopped" : isRunning ? "running" : "stopped",
      statusLabel: g.template ? "template" : g.status || "stopped",
      hasPending: guestHasPending,
      bps: totalBps,
      rxBps,
      txBps,
      nics,
      raw: g,
      configRaw: cfg,
      pendingMap,
    });

    const activeNics = nics.filter((n) => n.bridge && !n.linkDown);
    const perNicBps = isRunning && activeNics.length > 0 ? totalBps / activeNics.length : 0;

    for (const nic of nics) {
      if (!nic.bridge) continue;

      let parentBridgeId = null;
      let isSdn = false;
      let sdnVnet = null;

      if (sdnVnetIds.has(nic.bridge) && nodeMap.has(`sdn:${nic.bridge}`)) {
        parentBridgeId = `sdn:${nic.bridge}`;
        isSdn = true;
        sdnVnet = nodeMap.get(parentBridgeId);
      } else {
        const localBridgeId = `bridge:${g.node}:${nic.bridge}`;
        if (!nodeMap.has(localBridgeId)) {
          addNode({
            id: localBridgeId,
            layer: "bridge",
            kind: "bridge",
            nodeName: g.node,
            ifaceName: nic.bridge,
            title: multiNode ? `${g.node} · ${nic.bridge}` : nic.bridge,
            subtitle: "Referenced Bridge",
            status: "running",
            statusLabel: "up",
            hasPending: false,
            isMgmt: false,
            raw: { iface: nic.bridge, type: "bridge", active: 1 },
            netPayload: nodeNetworks?.[g.node] || {},
          });
        }
        parentBridgeId = localBridgeId;
      }

      const effectiveTag = nic.tag ?? (isSdn && sdnVnet?.raw?.tag ? Number(sdnVnet.raw.tag) : null);
      const vlanId =
        effectiveTag !== null
          ? `vlan:${parentBridgeId}:tag:${effectiveTag}`
          : `vlan:${parentBridgeId}:untagged`;

      const parentNode = nodeMap.get(parentBridgeId);
      if (!nodeMap.has(vlanId)) {
        const parentLabel = isSdn
          ? sdnVnet.vnetName
          : multiNode
            ? `${g.node}/${parentNode.ifaceName}`
            : parentNode.ifaceName;
        addNode({
          id: vlanId,
          layer: "vlan",
          kind: "vlan-tag",
          nodeName: isSdn ? null : g.node,
          parentBridgeId,
          isSdnVlan: isSdn,
          vlanTag: effectiveTag,
          title: effectiveTag !== null ? `VLAN ${effectiveTag}` : "Untagged (Native)",
          subtitle: isSdn ? `SDN ${parentLabel}` : `on ${parentLabel}`,
          status: parentNode?.status || "running",
          statusLabel: effectiveTag !== null ? `802.1Q` : "native",
          hasPending: Boolean(parentNode?.hasPending),
          raw: { tag: effectiveTag, bridge: nic.bridge, parentBridgeId, isSdn },
        });
        addEdge({
          from: parentBridgeId,
          to: vlanId,
          kind: isSdn ? "sdn-vlan" : "bridge-vlan",
          active: parentNode?.status === "running",
        });
      }

      const nicActive = isRunning && !nic.linkDown;
      const nicBps = nicActive ? perNicBps : 0;
      addEdge({
        from: vlanId,
        to: guestNodeId,
        kind: "guest-nic",
        label: nic.key,
        bps: nicBps,
        active: nicActive,
        meta: nic,
      });

      if (nicBps > 0) {
        const vlanNode = nodeMap.get(vlanId);
        vlanNode.bps += nicBps;
        const parentToVlanEdge = edgeMap.get(`${parentBridgeId}->${vlanId}`);
        if (parentToVlanEdge) {
          parentToVlanEdge.bps += nicBps;
          parentToVlanEdge.active = true;
        }
        if (parentNode) {
          parentNode.bps += nicBps;
        }
        if (isSdn) {
          const k = `${parentBridgeId}|${g.node}`;
          sdnNodeTraffic.set(k, (sdnNodeTraffic.get(k) || 0) + nicBps);
        }
      }
    }
  }

  // 4. Propagate RX+TX Traffic Upstream: SDN -> Underlying Bridge -> Bond -> Physical NICs
  // First propagate SDN per-node traffic onto its edge & underlying host bridge
  for (const [key, bps] of sdnNodeTraffic.entries()) {
    const [sdnId, nodeName] = key.split("|");
    const sdnNode = nodeMap.get(sdnId);
    if (!sdnNode || bps <= 0) continue;
    const nodeBridges = Array.from(sdnNode.associatedIds).filter(
      (id) => nodeMap.get(id)?.nodeName === nodeName
    );
    const shareBridge = nodeBridges.length > 0 ? bps / nodeBridges.length : 0;
    for (const bId of nodeBridges) {
      const bNode = nodeMap.get(bId);
      if (bNode) bNode.bps += shareBridge;
      const sdnEdges = edges.filter((e) => e.to === sdnId && e.viaBridgeId === bId);
      const shareEdge = sdnEdges.length > 0 ? shareBridge / sdnEdges.length : 0;
      for (const e of sdnEdges) {
        e.bps += shareEdge;
        e.active = true;
      }
    }
  }

  // Propagate Bridge traffic -> Bonds & Physical NICs
  for (const [bridgeId, uplinks] of bridgeUplinks.entries()) {
    const bNode = nodeMap.get(bridgeId);
    if (!bNode || bNode.bps <= 0 || uplinks.size === 0) continue;
    const share = bNode.bps / uplinks.size;
    for (const upId of uplinks) {
      const upNode = nodeMap.get(upId);
      if (upNode) upNode.bps += share;
      const edge = edgeMap.get(`${upId}->${bridgeId}`);
      if (edge) {
        edge.bps += share;
        edge.active = true;
      }
    }
  }

  // Propagate Bond traffic -> Physical Slave NICs
  for (const [bondId, slaves] of bondSlaves.entries()) {
    const bNode = nodeMap.get(bondId);
    if (!bNode || bNode.bps <= 0 || slaves.size === 0) continue;
    const share = bNode.bps / slaves.size;
    for (const nicId of slaves) {
      const nicNode = nodeMap.get(nicId);
      if (nicNode) nicNode.bps += share;
      const edge = edgeMap.get(`${nicId}->${bondId}`);
      if (edge) {
        edge.bps += share;
        edge.active = true;
      }
    }
  }

  // Build adjacency maps for O(V+E) highlighting & inspector peer lookup
  const incoming = new Map();
  const outgoing = new Map();
  for (const n of graphNodes) {
    incoming.set(n.id, []);
    outgoing.set(n.id, []);
  }
  for (const e of edges) {
    incoming.get(e.to)?.push(e);
    outgoing.get(e.from)?.push(e);
  }

  // Compute summary stats
  const counts = { nic: 0, bond: 0, bridge: 0, sdn: 0, vlan: 0, guest: 0, runningGuests: 0, totalBps: 0 };
  for (const n of graphNodes) {
    if (n.layer === "nic") counts.nic += 1;
    else if (n.layer === "bond") counts.bond += 1;
    else if (n.kind === "sdn-vnet") counts.sdn += 1;
    else if (n.layer === "bridge") counts.bridge += 1;
    else if (n.layer === "vlan") counts.vlan += 1;
    else if (n.layer === "guest") {
      counts.guest += 1;
      if (n.status === "running") counts.runningGuests += 1;
      counts.totalBps += n.bps;
    }
  }

  return {
    nodes: graphNodes,
    nodeMap,
    edges,
    edgeMap,
    incoming,
    outgoing,
    activeNodeNames,
    allNodeNames,
    multiNode,
    counts,
  };
}

/**
 * Computes deterministic, collision-free 5-column SVG coordinates & cubic Bezier paths.
 */
export function computeTopologyLayout(graph, { compact = false } = {}) {
  const padX = 28;
  const padTop = 58;
  const padBottom = 30;
  const colGap = compact ? 74 : 92;
  const nodeH = compact ? 58 : 66;
  const rowGap = compact ? 14 : 18;

  const columns = [];
  let cursorX = padX;
  const byLayer = new Map();
  for (const layer of TOPOLOGY_LAYERS) {
    byLayer.set(layer.id, []);
  }
  for (const node of graph.nodes || []) {
    const bucket = byLayer.get(node.layer);
    if (bucket) bucket.push(node);
  }

  // Sort nodes within each column for minimal edge crossings (nodeName, kind, title)
  for (const layer of TOPOLOGY_LAYERS) {
    const bucket = byLayer.get(layer.id);
    bucket.sort((a, b) => {
      const aSdn = a.kind === "sdn-vnet" ? 1 : 0;
      const bSdn = b.kind === "sdn-vnet" ? 1 : 0;
      if (aSdn !== bSdn) return aSdn - bSdn;
      const nCmp = String(a.nodeName || "zzz").localeCompare(String(b.nodeName || "zzz"));
      if (nCmp !== 0) return nCmp;
      if (layer.id === "vlan") {
        const at = a.vlanTag ?? 99999;
        const bt = b.vlanTag ?? 99999;
        if (at !== bt) return at - bt;
      }
      if (layer.id === "guest") {
        return (Number(a.vmid) || 0) - (Number(b.vmid) || 0);
      }
      return String(a.title || a.id).localeCompare(String(b.title || b.id));
    });
  }

  let maxColHeight = 220;
  for (const layer of TOPOLOGY_LAYERS) {
    const bucket = byLayer.get(layer.id);
    const colH =
      bucket.length > 0 ? bucket.length * nodeH + Math.max(0, bucket.length - 1) * rowGap : nodeH;
    if (colH > maxColHeight) maxColHeight = colH;
  }

  const posMap = new Map();
  const layoutNodes = [];

  for (const layer of TOPOLOGY_LAYERS) {
    const bucket = byLayer.get(layer.id);
    const colW = compact ? Math.round(layer.width * 0.92) : layer.width;
    const colH =
      bucket.length > 0 ? bucket.length * nodeH + Math.max(0, bucket.length - 1) * rowGap : 0;
    const startY = padTop + Math.max(0, Math.round((maxColHeight - colH) / 2));

    columns.push({
      id: layer.id,
      label: layer.label,
      shortLabel: layer.shortLabel,
      x: cursorX,
      y: 16,
      width: colW,
      count: bucket.length,
    });

    bucket.forEach((node, idx) => {
      const y = startY + idx * (nodeH + rowGap);
      const rect = {
        ...node,
        x: cursorX,
        y,
        width: colW,
        height: nodeH,
      };
      posMap.set(node.id, rect);
      layoutNodes.push(rect);
    });

    cursorX += colW + colGap;
  }

  const totalWidth = Math.max(900, cursorX - colGap + padX);
  const totalHeight = Math.max(320, padTop + maxColHeight + padBottom);

  // Compute spread vertical ports for edges so multi-fanout curves stay readable
  const outByNode = new Map();
  const inByNode = new Map();
  for (const e of graph.edges || []) {
    if (!posMap.has(e.from) || !posMap.has(e.to)) continue;
    if (!outByNode.has(e.from)) outByNode.set(e.from, []);
    if (!inByNode.has(e.to)) inByNode.set(e.to, []);
    outByNode.get(e.from).push(e);
    inByNode.get(e.to).push(e);
  }
  for (const list of outByNode.values()) {
    list.sort((a, b) => (posMap.get(a.to)?.y || 0) - (posMap.get(b.to)?.y || 0));
  }
  for (const list of inByNode.values()) {
    list.sort((a, b) => (posMap.get(a.from)?.y || 0) - (posMap.get(b.from)?.y || 0));
  }

  const layoutEdges = [];
  for (const e of graph.edges || []) {
    const src = posMap.get(e.from);
    const dst = posMap.get(e.to);
    if (!src || !dst) continue;

    const outList = outByNode.get(e.from) || [e];
    const inList = inByNode.get(e.to) || [e];
    const outIdx = Math.max(0, outList.indexOf(e));
    const inIdx = Math.max(0, inList.indexOf(e));

    const spreadY = (rect, idx, total) => {
      if (total <= 1) return rect.y + rect.height / 2;
      const margin = 12;
      const usable = Math.max(10, rect.height - margin * 2);
      return rect.y + margin + (usable * idx) / (total - 1);
    };

    const x1 = src.x + src.width;
    const y1 = spreadY(src, outIdx, outList.length);
    const x2 = dst.x;
    const y2 = spreadY(dst, inIdx, inList.length);
    const dx = Math.max(36, (x2 - x1) * 0.46);
    const pathD = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
    const flow = computeFlowVisuals(e.bps, e.active);

    layoutEdges.push({
      ...e,
      x1,
      y1,
      x2,
      y2,
      labelX: (x1 + x2) / 2,
      labelY: (y1 + y2) / 2 - 5,
      pathD,
      flow,
    });
  }

  return {
    width: totalWidth,
    height: totalHeight,
    columns,
    nodes: layoutNodes,
    nodePosMap: posMap,
    edges: layoutEdges,
  };
}

/**
 * Traverses upstream (towards Physical NICs) and downstream (towards Guests)
 * from `targetNodeId`, including SDN VNet <-> Zone Bridge associations.
 */
export function computeHighlightedSubgraph(graph, targetNodeId) {
  const nodeIds = new Set();
  const edgeIds = new Set();
  if (!graph?.nodeMap?.has(targetNodeId)) {
    return { nodeIds, edgeIds };
  }

  nodeIds.add(targetNodeId);

  // Upstream BFS
  const upQueue = [targetNodeId];
  const upVisited = new Set([targetNodeId]);
  while (upQueue.length > 0) {
    const curId = upQueue.shift();
    const curNode = graph.nodeMap.get(curId);
    for (const edge of graph.incoming?.get(curId) || []) {
      edgeIds.add(edge.id);
      nodeIds.add(edge.from);
      if (edge.viaBridgeId && graph.nodeMap.has(edge.viaBridgeId)) {
        nodeIds.add(edge.viaBridgeId);
        if (!upVisited.has(edge.viaBridgeId)) {
          upVisited.add(edge.viaBridgeId);
          upQueue.push(edge.viaBridgeId);
        }
      }
      if (!upVisited.has(edge.from)) {
        upVisited.add(edge.from);
        upQueue.push(edge.from);
      }
    }
    if (curNode?.associatedIds) {
      for (const assocId of curNode.associatedIds) {
        if (graph.nodeMap.has(assocId)) {
          nodeIds.add(assocId);
          if (!upVisited.has(assocId)) {
            upVisited.add(assocId);
            upQueue.push(assocId);
          }
        }
      }
    }
  }

  // Downstream BFS
  const downQueue = [targetNodeId];
  const downVisited = new Set([targetNodeId]);
  while (downQueue.length > 0) {
    const curId = downQueue.shift();
    const curNode = graph.nodeMap.get(curId);
    for (const edge of graph.outgoing?.get(curId) || []) {
      edgeIds.add(edge.id);
      nodeIds.add(edge.to);
      if (!downVisited.has(edge.to)) {
        downVisited.add(edge.to);
        downQueue.push(edge.to);
      }
    }
    if (curNode?.hostedSdnIds) {
      for (const sdnId of curNode.hostedSdnIds) {
        if (graph.nodeMap.has(sdnId)) {
          nodeIds.add(sdnId);
          if (!downVisited.has(sdnId)) {
            downVisited.add(sdnId);
            downQueue.push(sdnId);
          }
        }
      }
    }
  }

  return { nodeIds, edgeIds };
}

// =============================================================================
// 2. Quick Editor Modals (Guest NIC, Host Interface, SDN VNet)
// =============================================================================

async function openQuickGuestNicEditor(guestNode, nic, onSaved) {
  const g = guestNode.raw;
  const baseUrl = `/api/nodes/${encodeURIComponent(g.node)}/guests/${g.type}/${g.vmid}/config`;
  let freshCfg = guestNode.configRaw || {};
  let freshDigest = "";
  try {
    const res = await apiGet(baseUrl);
    freshCfg = res?.data?.config || freshCfg;
    freshDigest = res?.data?.digest || "";
  } catch (err) {
    showToast(`Failed to load fresh guest config: ${err.message}`, "err");
    return;
  }

  const rawStr = freshCfg[nic.key] || nic.raw || "";
  const curNic = parseGuestNicPropString(nic.key, rawStr, g.type);
  const isLxc = g.type === "lxc";

  if (isLxc) {
    openSchemaModal({
      title: `Edit ${nic.key} — CT ${g.vmid} (${g.name || g.id})`,
      subtitle: `Node ${g.node} · Lossless PropString edit with SHA1 digest lock`,
      submitLabel: "Save NIC",
      width: 520,
      context: { node: g.node },
      schema: [
        { name: "name", label: "Interface Name", type: "text", required: true },
        { name: "bridge", label: "Bridge / SDN VNet", type: "bridge-picker", required: true },
        { name: "tag", label: "VLAN Tag (1–4094)", type: "number", min: 1, max: 4094 },
        { name: "ip", label: "IPv4/CIDR or dhcp", type: "cidr", allowDhcp: true },
        { name: "gw", label: "Gateway (IPv4)", type: "text" },
        { name: "firewall", label: "Firewall", type: "checkbox", checkboxLabel: "Enable firewall" },
      ],
      initialValues: {
        name: curNic.ifaceName || "eth0",
        bridge: curNic.bridge || "vmbr0",
        tag: curNic.tag ?? "",
        ip: curNic.ip || "dhcp",
        gw: curNic.gw || "",
        firewall: curNic.firewall,
      },
      onSubmit: async (vals) => {
        const ps = PropString.parse(rawStr);
        ps.set("name", String(vals.name || "eth0").trim());
        ps.set("bridge", String(vals.bridge || "vmbr0").trim());
        if (vals.tag !== "" && vals.tag !== undefined && vals.tag !== null) {
          ps.set("tag", String(Number(vals.tag)));
        } else {
          ps.remove("tag");
        }
        if (vals.ip && String(vals.ip).trim()) {
          ps.set("ip", String(vals.ip).trim());
        } else {
          ps.remove("ip");
        }
        if (vals.gw && String(vals.gw).trim()) {
          ps.set("gw", String(vals.gw).trim());
        } else {
          ps.remove("gw");
        }
        if (vals.firewall) ps.set("firewall", "1");
        else ps.remove("firewall");

        await apiPut(baseUrl, { digest: freshDigest, [nic.key]: ps.toString() });
        showToast(`Updated ${nic.key} on CT ${g.vmid}`, "ok");
        if (typeof onSaved === "function") await onSaved();
      },
    });
    return;
  }

  openSchemaModal({
    title: `Edit ${nic.key} — VM ${g.vmid} (${g.name || g.id})`,
    subtitle: `Node ${g.node} · Lossless PropString edit with SHA1 digest lock`,
    submitLabel: "Save NIC",
    width: 520,
    context: { node: g.node },
    schema: [
      {
        name: "model",
        label: "NIC Model",
        type: "select",
        required: true,
        options: [
          { value: "virtio", label: "VirtIO (paravirtualized)" },
          { value: "e1000", label: "Intel E1000" },
          { value: "vmxnet3", label: "VMware vmxnet3" },
          { value: "rtl8139", label: "Realtek RTL8139" },
        ],
      },
      { name: "bridge", label: "Bridge / SDN VNet", type: "bridge-picker", required: true },
      { name: "tag", label: "VLAN Tag (1–4094)", type: "number", min: 1, max: 4094 },
      { name: "mtu", label: "MTU", type: "number", min: 576, max: 9216 },
      { name: "firewall", label: "Firewall", type: "checkbox", checkboxLabel: "Enable firewall" },
      { name: "link_down", label: "Disconnect", type: "checkbox", checkboxLabel: "Simulate cable unplugged (link_down=1)", advanced: true },
    ],
    initialValues: {
      model: curNic.model || "virtio",
      bridge: curNic.bridge || "vmbr0",
      tag: curNic.tag ?? "",
      mtu: curNic.mtu ?? "",
      firewall: curNic.firewall,
      link_down: curNic.linkDown,
    },
    onSubmit: async (vals) => {
      const ps = PropString.parse(rawStr);
      const nextModel = String(vals.model || "virtio").trim();
      if (curNic.model && curNic.model !== nextModel) {
        const oldMac = ps.remove(curNic.model);
        if (oldMac) ps.set(nextModel, oldMac);
        else ps.setLeading(nextModel);
      }
      ps.set("bridge", String(vals.bridge || "vmbr0").trim());
      if (vals.tag !== "" && vals.tag !== undefined && vals.tag !== null) {
        ps.set("tag", String(Number(vals.tag)));
      } else {
        ps.remove("tag");
      }
      if (vals.mtu !== "" && vals.mtu !== undefined && vals.mtu !== null) {
        ps.set("mtu", String(Number(vals.mtu)));
      } else {
        ps.remove("mtu");
      }
      if (vals.firewall) ps.set("firewall", "1");
      else ps.remove("firewall");
      if (vals.link_down) ps.set("link_down", "1");
      else ps.remove("link_down");

      await apiPut(baseUrl, { digest: freshDigest, [nic.key]: ps.toString() });
      showToast(`Updated ${nic.key} on VM ${g.vmid}`, "ok");
      if (typeof onSaved === "function") await onSaved();
    },
  });
}

function openQuickInterfaceEditor(nodeName, item, netPayload, onSaved) {
  const isMgmt = netPayload?.management_ip && item.address === netPayload.management_ip;
  const schema = [
    {
      name: "cidr",
      label: "IPv4/CIDR",
      type: "cidr",
      allowDhcp: false,
      help: isMgmt
        ? `WARNING: ${item.iface} carries this node's active management IP (${netPayload.management_ip}).`
        : undefined,
    },
    { name: "gateway", label: "Gateway", type: "text" },
    { name: "mtu", label: "MTU", type: "number", min: 576, max: 9216 },
    { name: "autostart", label: "Autostart", type: "checkbox", checkboxLabel: "Autostart on boot" },
  ];
  if (item.type === "bridge") {
    schema.push(
      { name: "bridge_ports", label: "Bridge Ports", type: "text" },
      { name: "bridge_vlan_aware", label: "VLAN Aware", type: "checkbox", checkboxLabel: "VLAN Aware" },
      { name: "bridge_vids", label: "Bridge VIDs", type: "text", advanced: true }
    );
  } else if (item.type === "bond") {
    schema.push(
      { name: "slaves", label: "Slaves", type: "text" },
      {
        name: "bond_mode",
        label: "Bond Mode",
        type: "select",
        options: ["802.3ad", "active-backup", "balance-rr", "balance-xor", "balance-tlb", "balance-alb"],
      }
    );
  } else if (item.type === "vlan") {
    schema.push(
      { name: "vlan_raw_device", label: "VLAN Raw Device", type: "text" },
      { name: "vlan_id", label: "VLAN ID", type: "number", min: 1, max: 4094 }
    );
  }
  schema.push({ name: "comments", label: "Comment", type: "text", fullWidth: true });

  openSchemaModal({
    title: `Edit Interface ${item.iface} (${item.type}) — ${nodeName}`,
    subtitle: `Stages changes in /etc/network/interfaces.new (SHA1 ${String(netPayload?.digest || "").slice(0, 10)})`,
    submitLabel: "Stage Changes",
    schema,
    initialValues: {
      cidr: item.cidr || "",
      gateway: item.gateway || "",
      mtu: item.mtu ?? "",
      autostart: Boolean(item.autostart),
      bridge_ports: item.bridge_ports || "",
      bridge_vlan_aware: Boolean(item.bridge_vlan_aware),
      bridge_vids: item.bridge_vids || "",
      slaves: item.slaves || "",
      bond_mode: item.bond_mode || "802.3ad",
      vlan_raw_device: item["vlan-raw-device"] || "",
      vlan_id: item["vlan-id"] ?? "",
      comments: item.comments || "",
    },
    onSubmit: async (vals) => {
      await apiPut(
        `/api/nodes/${encodeURIComponent(nodeName)}/network/${encodeURIComponent(item.iface)}`,
        {
          digest: netPayload?.digest || item.digest,
          type: item.type,
          cidr: vals.cidr ?? "",
          gateway: vals.gateway ?? "",
          mtu: vals.mtu !== "" && vals.mtu !== undefined ? Number(vals.mtu) : undefined,
          autostart: Boolean(vals.autostart),
          bridge_ports: item.type === "bridge" ? vals.bridge_ports ?? "" : undefined,
          bridge_vlan_aware: item.type === "bridge" ? Boolean(vals.bridge_vlan_aware) : undefined,
          bridge_vids: item.type === "bridge" ? vals.bridge_vids ?? "" : undefined,
          slaves: item.type === "bond" ? vals.slaves ?? "" : undefined,
          bond_mode: item.type === "bond" ? vals.bond_mode : undefined,
          "vlan-raw-device": item.type === "vlan" ? vals.vlan_raw_device : undefined,
          "vlan-id": item.type === "vlan" && vals.vlan_id !== "" ? Number(vals.vlan_id) : undefined,
          comments: vals.comments ?? "",
        }
      );
      showToast(`Staged update for ${item.iface} on ${nodeName}`, "ok");
      if (typeof onSaved === "function") await onSaved();
    },
  });
}

function openQuickSdnVnetEditor(sdnNode, onSaved) {
  const v = sdnNode.raw || {};
  openSchemaModal({
    title: `Edit SDN VNet: ${v.vnet}`,
    subtitle: `Zone ${v.zone} · Changes are staged until SDN Apply`,
    submitLabel: "Stage VNet",
    width: 500,
    schema: [
      { name: "tag", label: "VLAN / VXLAN Tag", type: "number", min: 1, max: 16777215 },
      { name: "alias", label: "Alias / Description", type: "text" },
      { name: "vlanaware", label: "VLAN Aware", type: "checkbox", checkboxLabel: "Enable VLAN-aware VNet" },
    ],
    initialValues: {
      tag: v.tag ?? "",
      alias: v.alias || "",
      vlanaware: isTruthy(v.vlanaware),
    },
    onSubmit: async (vals) => {
      await apiPut(`/api/cluster/sdn/vnets/${encodeURIComponent(v.vnet)}`, {
        zone: v.zone,
        tag: vals.tag !== "" && vals.tag !== undefined ? Number(vals.tag) : undefined,
        alias: vals.alias ?? "",
        vlanaware: Boolean(vals.vlanaware),
        digest: v.digest || undefined,
      });
      showToast(`Staged SDN VNet '${v.vnet}' update`, "ok");
      if (typeof onSaved === "function") await onSaved();
    },
  });
}

// =============================================================================
// 3. Interactive SVG Topology Map Component
// =============================================================================

export function createTopologyMapView({
  mode = "cluster", // "cluster" | "node"
  initialNode = null,
  onEditInterface = null,
} = {}) {
  let destroyed = false;
  let abortCtrl = null;
  let nodeFilter = mode === "node" && initialNode ? initialNode : "all";
  let includeTemplates = false;
  let searchQuery = "";
  let selectedNodeId = null;
  let hoveredNodeId = null;

  // Cached fetched datasets
  let nodeNetworks = {};
  let sdnData = null;
  let guestConfigs = {};
  let currentGraph = null;
  let currentLayout = null;
  let hasFittedOnce = false;

  // Pan/zoom transform state
  let scale = 1;
  let panX = 16;
  let panY = 12;

  // Live DOM element maps for surgical SSE telemetry updates
  const svgNodeRefs = new Map(); // nodeId -> { g, rateText, statusRect, statusText, pendingRect, pendingText }
  const svgEdgeRefs = new Map(); // edgeId -> { basePath, flowPath, group }

  // Throttled SSE update timer
  let lastLivePatchAt = 0;
  let livePatchTimer = null;
  let fitRaf = null;

  const prefersReducedMotion = () =>
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Root DOM layout
  const root = el("div", { className: "topo-root form-stack" });
  const kpiStrip = el("div", { className: "topo-kpi-strip" });
  const nodePillsSlot = el("div", { className: "actions-row topo-node-pills" });
  const zoomLabel = el("span", { className: "mono topo-zoom-label", text: "100%" });
  const templatesBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Templates: Off",
    onClick: () => {
      includeTemplates = !includeTemplates;
      templatesBtn.textContent = includeTemplates ? "Templates: On" : "Templates: Off";
      templatesBtn.classList.toggle("btn-primary", includeTemplates);
      templatesBtn.classList.toggle("btn-secondary", !includeTemplates);
      rebuildGraphAndSvg(false);
    },
  });
  const searchInput = el("input", {
    type: "search",
    className: "topo-search-input",
    placeholder: "Highlight NIC, bridge, VNet, VLAN, VMID...",
    "aria-label": "Filter or highlight topology nodes",
    onInput: (ev) => {
      searchQuery = String(ev.target.value || "").trim().toLowerCase();
      applyHighlightState();
    },
  });

  const toolbar = el(
    "div",
    { className: "topo-toolbar" },
    el("div", { className: "topo-toolbar-left" }, mode === "cluster" ? nodePillsSlot : null, searchInput),
    el(
      "div",
      { className: "topo-toolbar-right actions-row" },
      templatesBtn,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "−",
        title: "Zoom out",
        "aria-label": "Zoom out",
        onClick: () => zoomByFactor(0.84),
      }),
      zoomLabel,
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "+",
        title: "Zoom in",
        "aria-label": "Zoom in",
        onClick: () => zoomByFactor(1.18),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Fit to Screen",
        onClick: () => fitToScreen(),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Refresh",
        onClick: () => loadData(true),
      })
    )
  );

  const legendBar = el(
    "div",
    { className: "topo-legend" },
    el("span", { className: "topo-legend-item" }, el("span", { className: "topo-dot ok" }), "Running / Up"),
    el("span", { className: "topo-legend-item" }, el("span", { className: "topo-dot muted" }), "Stopped / Down"),
    el("span", { className: "topo-legend-item" }, el("span", { className: "topo-dot warn" }), "Pending Changes"),
    el("span", { className: "topo-legend-item" }, el("span", { className: "topo-dot sdn" }), "SDN VNet"),
    el("span", { className: "topo-legend-item muted" }, "Scroll to zoom · Drag to pan · Hover path · Click node to inspect")
  );

  const viewportHost = el("div", { className: "topo-viewport" });
  const inspectorEl = el("aside", {
    className: "topo-inspector",
    role: "region",
    "aria-label": "Topology Node Inspector",
    dataset: { topoInspector: "true" },
    hidden: true,
  });
  const stage = el("div", { className: "topo-stage" }, viewportHost, inspectorEl);
  const card = el(
    "div",
    { className: "card topo-card" },
    el(
      "div",
      { className: "card-header" },
      el(
        "div",
        { className: "actions-row" },
        el("h3", {
          className: "card-title",
          text:
            mode === "cluster"
              ? "Cluster Network & SDN Topology Map"
              : `Node Network & SDN Topology — ${initialNode}`,
        }),
        badge("Live SVG", "info")
      ),
      kpiStrip
    ),
    toolbar,
    stage,
    legendBar
  );
  root.appendChild(card);

  // SVG & interactive transform layer
  let svgRoot = null;
  let transformGroup = null;

  function applyTransform() {
    if (transformGroup) {
      transformGroup.setAttribute(
        "transform",
        `translate(${panX.toFixed(1)}, ${panY.toFixed(1)}) scale(${scale.toFixed(3)})`
      );
    }
    zoomLabel.textContent = `${Math.round(scale * 100)}%`;
  }

  function zoomByFactor(factor, anchorClientX = null, anchorClientY = null) {
    if (!svgRoot) return;
    const rect = svgRoot.getBoundingClientRect();
    const cx = anchorClientX !== null ? anchorClientX - rect.left : rect.width / 2;
    const cy = anchorClientY !== null ? anchorClientY - rect.top : rect.height / 2;
    const nextScale = Math.max(0.35, Math.min(2.75, scale * factor));
    const ratio = nextScale / scale;
    panX = cx - (cx - panX) * ratio;
    panY = cy - (cy - panY) * ratio;
    scale = nextScale;
    applyTransform();
  }

  function fitToScreen() {
    if (!svgRoot || !currentLayout) return;
    const rect = viewportHost.getBoundingClientRect();
    const vw = rect.width || 900;
    const vh = rect.height || 460;
    const pad = 20;
    const sx = (vw - pad * 2) / Math.max(1, currentLayout.width);
    const sy = (vh - pad * 2) / Math.max(1, currentLayout.height);
    scale = Math.max(0.35, Math.min(1.25, Math.min(sx, sy)));
    panX = Math.max(pad, (vw - currentLayout.width * scale) / 2);
    panY = Math.max(pad, (vh - currentLayout.height * scale) / 2);
    hasFittedOnce = true;
    applyTransform();
  }

  function renderNodeFilterPills() {
    if (mode !== "cluster") return;
    clear(nodePillsSlot);
    const names = getNodes().map((n) => n.node);
    const options = [{ id: "all", label: `All Nodes (${names.length})` }];
    for (const n of names) {
      options.push({ id: n, label: n });
    }
    for (const opt of options) {
      nodePillsSlot.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${nodeFilter === opt.id ? "btn-primary" : "btn-secondary"}`,
          text: opt.label,
          dataset: { topoNodeFilter: opt.id },
          onClick: () => {
            if (nodeFilter === opt.id) return;
            nodeFilter = opt.id;
            selectedNodeId = null;
            hoveredNodeId = null;
            renderNodeFilterPills();
            rebuildGraphAndSvg(true);
            renderInspector();
          },
        })
      );
    }
  }

  function renderKpiStrip() {
    clear(kpiStrip);
    if (!currentGraph) return;
    const c = currentGraph.counts;
    kpiStrip.append(
      badge(`${c.nic} NICs`),
      badge(`${c.bond} Bonds`),
      badge(`${c.bridge} Bridges`),
      c.sdn > 0 ? badge(`${c.sdn} SDN VNets`, "info") : null,
      badge(`${c.vlan} VLANs`),
      badge(`${c.runningGuests}/${c.guest} Guests`, "ok"),
      badge(`Net ${formatRate(c.totalBps)}`, c.totalBps > 0 ? "info" : "muted")
    );
  }

  function applyHighlightState() {
    if (!svgRoot || !currentGraph) return;
    const focusId = hoveredNodeId || selectedNodeId;
    let hiNodes = null;
    let hiEdges = null;

    if (focusId && currentGraph.nodeMap.has(focusId)) {
      const sub = computeHighlightedSubgraph(currentGraph, focusId);
      hiNodes = sub.nodeIds;
      hiEdges = sub.edgeIds;
    } else if (searchQuery) {
      hiNodes = new Set();
      hiEdges = new Set();
      for (const n of currentGraph.nodes) {
        const hay = `${n.title} ${n.subtitle} ${n.ifaceName || ""} ${n.vnetName || ""} ${n.nodeName || ""} ${n.vmid ?? ""}`.toLowerCase();
        if (hay.includes(searchQuery)) {
          const sub = computeHighlightedSubgraph(currentGraph, n.id);
          for (const id of sub.nodeIds) hiNodes.add(id);
          for (const id of sub.edgeIds) hiEdges.add(id);
        }
      }
    }

    const hasFocus = Boolean(hiNodes && hiNodes.size > 0);
    svgRoot.classList.toggle("has-highlight", hasFocus);

    for (const [id, ref] of svgNodeRefs.entries()) {
      const isSel = id === selectedNodeId;
      const isHi = hasFocus && hiNodes.has(id);
      const isDim = hasFocus && !isHi;
      ref.g.classList.toggle("is-selected", isSel);
      ref.g.classList.toggle("is-highlighted", isHi);
      ref.g.classList.toggle("is-dimmed", isDim);
    }
    for (const [id, ref] of svgEdgeRefs.entries()) {
      const isHi = hasFocus && hiEdges.has(id);
      const isDim = hasFocus && !isHi;
      ref.group.classList.toggle("is-highlighted", isHi);
      ref.group.classList.toggle("is-dimmed", isDim);
    }
  }

  function renderInspector() {
    if (!selectedNodeId || !currentGraph?.nodeMap?.has(selectedNodeId)) {
      inspectorEl.hidden = true;
      stage.classList.remove("has-inspector");
      clear(inspectorEl);
      return;
    }

    const node = currentGraph.nodeMap.get(selectedNodeId);
    inspectorEl.hidden = false;
    stage.classList.add("has-inspector");
    clear(inspectorEl);

    const closeBtn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary",
      text: "✕",
      title: "Close inspector",
      "aria-label": "Close inspector",
      onClick: () => {
        selectedNodeId = null;
        renderInspector();
        applyHighlightState();
      },
    });

    const headerBadges = el(
      "div",
      { className: "actions-row" },
      statusBadge(node.statusLabel || node.status),
      node.hasPending ? badge("pending", "warn") : null,
      node.isMgmt ? badge("Mgmt", "info") : null
    );

    const header = el(
      "div",
      { className: "topo-inspector-header" },
      el(
        "div",
        { className: "topo-inspector-title-wrap" },
        el("div", { className: "topo-inspector-kind muted", text: node.kind.toUpperCase() }),
        el("h4", { className: "topo-inspector-title mono", text: node.title }),
        headerBadges
      ),
      closeBtn
    );

    const kv = el("table", { className: "kv-table topo-kv" });
    const addKv = (k, v) => {
      if (v === null || v === undefined || v === "") return;
      kv.appendChild(el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: String(v) })));
    };

    const actions = el("div", { className: "topo-inspector-actions" });

    if (node.kind === "guest") {
      const g = node.raw;
      addKv("Guest ID", `${g.type.toUpperCase()} ${g.vmid}`);
      addKv("Host Node", g.node);
      addKv("Status", g.template ? "template" : g.status);
      addKv("Live RX / TX", `${formatRate(node.rxBps)} / ${formatRate(node.txBps)}`);
      addKv("CPU / RAM", `${formatPct(g.cpu)} · ${formatBytes(g.mem)} / ${formatBytes(g.maxmem)}`);

      const nicsBox = el("div", { className: "topo-inspector-section" });
      nicsBox.appendChild(el("div", { className: "topo-inspector-subhead", text: `Network Devices (${node.nics.length})` }));
      for (const nic of node.nics) {
        nicsBox.appendChild(
          el(
            "div",
            { className: "topo-nic-card" },
            el(
              "div",
              { className: "topo-nic-row" },
              el("strong", { className: "mono", text: nic.key }),
              el(
                "div",
                { className: "actions-row" },
                badge(nic.bridge || "unassigned", "info"),
                nic.tag ? badge(`VLAN ${nic.tag}`) : badge("native", "muted"),
                nic.firewall ? badge("FW", "ok") : null,
                nic.hasPending ? badge("pending", "warn") : null
              )
            ),
            el("div", {
              className: "muted mono topo-nic-meta",
              text: [nic.model, nic.mac, nic.ip, nic.mtu ? `MTU ${nic.mtu}` : null].filter(Boolean).join(" · "),
            }),
            el(
              "div",
              { className: "actions-row", style: { marginTop: "6px" } },
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: `Edit ${nic.key}...`,
                onClick: () => openQuickGuestNicEditor(node, nic, () => loadData(true)),
              })
            )
          )
        );
      }

      actions.append(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Open Guest Hardware",
          onClick: () => selectResource(g.id, "hardware"),
        }),
        !g.template
          ? el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: "Open Console",
              onClick: () => selectResource(g.id, "console"),
            })
          : null,
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Guest Summary",
          onClick: () => selectResource(g.id, "summary"),
        })
      );

      inspectorEl.append(header, kv, nicsBox, actions);
    } else if (node.kind === "sdn-vnet") {
      const v = node.raw || {};
      const z = node.zoneRaw || {};
      addKv("VNet ID", v.vnet);
      addKv("SDN Zone", `${v.zone || "—"} (${z.type || "sdn"})`);
      addKv("Uplink Bridge", z.bridge || z.peers || "—");
      addKv("VLAN / VNI Tag", v.tag ?? "Untagged");
      addKv("Subnets", (node.subnets || []).map((s) => `${s.cidr}${s.gateway ? ` (gw ${s.gateway})` : ""}`).join(", ") || "None");
      addKv("Live Traffic", formatRate(node.bps));
      if (v.alias) addKv("Alias", v.alias);

      actions.append(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Edit SDN VNet...",
          onClick: () => openQuickSdnVnetEditor(node, () => loadData(true)),
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Open Datacenter SDN",
          onClick: () => selectResource("datacenter", "sdn"),
        })
      );

      inspectorEl.append(header, kv, buildPeerListSection(node), actions);
    } else if (node.kind === "vlan-tag") {
      addKv("VLAN Tag", node.vlanTag !== null ? String(node.vlanTag) : "Untagged (Native)");
      addKv("Parent", node.raw?.bridge || "—");
      addKv("Type", node.isSdnVlan ? "SDN VNet" : "Linux Bridge 802.1Q");
      addKv("Live Traffic", formatRate(node.bps));

      actions.append(
        node.parentBridgeId && currentGraph.nodeMap.has(node.parentBridgeId)
          ? el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              text: "Inspect Parent Bridge / VNet",
              onClick: () => {
                selectedNodeId = node.parentBridgeId;
                renderInspector();
                applyHighlightState();
              },
            })
          : null
      );

      inspectorEl.append(header, kv, buildPeerListSection(node), actions);
    } else {
      // Host interface: nic | bond | bridge | host-vlan
      const iface = node.raw || {};
      addKv("Interface", iface.iface);
      addKv("Node", node.nodeName);
      addKv("Type", iface.type);
      if (iface.cidr) addKv("CIDR", iface.cidr);
      if (iface.gateway) addKv("Gateway", iface.gateway);
      if (iface.mtu) addKv("MTU", iface.mtu);
      if (iface.bridge_ports) addKv("Bridge Ports", iface.bridge_ports);
      if (iface.bridge_vlan_aware !== undefined) {
        addKv("VLAN Aware", isTruthy(iface.bridge_vlan_aware) ? `Yes (${iface.bridge_vids || "2-4094"})` : "No");
      }
      if (iface.slaves) addKv("Bond Slaves", iface.slaves);
      if (iface.bond_mode) addKv("Bond Mode", iface.bond_mode);
      if (iface["vlan-raw-device"]) addKv("Raw Device", `${iface["vlan-raw-device"]} (tag ${iface["vlan-id"] ?? "?"})`);
      addKv("Live Traffic", formatRate(node.bps));
      if (iface.comments) addKv("Comment", iface.comments);

      actions.append(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Edit Interface...",
          onClick: () => {
            if (typeof onEditInterface === "function") {
              onEditInterface(node.nodeName, iface, node.netPayload, () => loadData(true));
            } else {
              openQuickInterfaceEditor(node.nodeName, iface, node.netPayload, () => loadData(true));
            }
          },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: `Open ${node.nodeName} Network`,
          onClick: () => selectResource(`node/${node.nodeName}`, "network"),
        })
      );

      inspectorEl.append(header, kv, buildPeerListSection(node), actions);
    }
  }

  function buildPeerListSection(node) {
    const upIds = new Set();
    const downIds = new Set();
    for (const e of currentGraph.incoming.get(node.id) || []) upIds.add(e.from);
    for (const assoc of node.associatedIds || []) upIds.add(assoc);
    for (const e of currentGraph.outgoing.get(node.id) || []) downIds.add(e.to);
    for (const sdnId of node.hostedSdnIds || []) downIds.add(sdnId);

    const wrap = el("div", { className: "topo-inspector-section" });
    const renderChips = (label, ids) => {
      if (ids.size === 0) return;
      wrap.appendChild(el("div", { className: "topo-inspector-subhead", text: `${label} (${ids.size})` }));
      const row = el("div", { className: "pill-row" });
      for (const peerId of ids) {
        const peer = currentGraph.nodeMap.get(peerId);
        if (!peer) continue;
        row.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary topo-peer-chip",
            text: peer.title,
            onClick: () => {
              selectedNodeId = peer.id;
              renderInspector();
              applyHighlightState();
            },
          })
        );
      }
      wrap.appendChild(row);
    };
    renderChips("Upstream", upIds);
    renderChips("Downstream", downIds);
    return wrap;
  }

  function renderSvgGraph(shouldFit = false) {
    clear(viewportHost);
    svgNodeRefs.clear();
    svgEdgeRefs.clear();

    if (!currentGraph || !currentLayout || currentLayout.nodes.length === 0) {
      viewportHost.appendChild(
        el("div", { className: "topo-empty muted", text: "No network interfaces or guests found for this view." })
      );
      return;
    }

    const reduced = prefersReducedMotion();
    svgRoot = svgEl("svg", {
      class: "topo-svg",
      role: "img",
      "aria-label": "Interactive Proxmox Network and SDN Topology Map",
    });

    transformGroup = svgEl("g", { class: "topo-transform-group" });
    svgRoot.appendChild(transformGroup);

    // 1. Column background lanes & headers
    const colsGroup = svgEl("g", { class: "topo-columns-group" });
    for (const col of currentLayout.columns) {
      const colG = svgEl("g", { class: "topo-column", "data-col": col.id });
      colG.appendChild(
        svgEl("rect", {
          class: "topo-col-lane",
          x: col.x - 10,
          y: 8,
          width: col.width + 20,
          height: currentLayout.height - 16,
          rx: 8,
        })
      );
      colG.appendChild(
        svgEl(
          "text",
          {
            class: "topo-col-header",
            x: col.x + 2,
            y: 28,
          },
          `${col.label} (${col.count})`
        )
      );
      colsGroup.appendChild(colG);
    }
    transformGroup.appendChild(colsGroup);

    // 2. Edges layer (base curve + animated dashed RX+TX flow overlay)
    const edgesGroup = svgEl("g", { class: "topo-edges-group" });
    for (const edge of currentLayout.edges) {
      const eGroup = svgEl("g", {
        class: `topo-edge topo-edge-${edge.kind}${edge.active ? " is-active" : " is-inactive"}`,
        "data-edge-id": edge.id,
        "data-from": edge.from,
        "data-to": edge.to,
      });

      const basePath = svgEl("path", {
        class: "topo-edge-base",
        d: edge.pathD,
        "stroke-width": edge.flow.strokeWidth,
        fill: "none",
      });
      eGroup.appendChild(basePath);

      const flowPath = svgEl("path", {
        class: `topo-edge-flow${edge.flow.animated && !reduced ? " is-flowing" : ""}`,
        d: edge.pathD,
        "stroke-width": edge.flow.strokeWidth,
        fill: "none",
      });
      if (edge.flow.animated) {
        flowPath.style.setProperty("--flow-dur", `${edge.flow.dashDurationSec}s`);
      }
      eGroup.appendChild(flowPath);

      if (edge.label) {
        eGroup.appendChild(
          svgEl(
            "text",
            {
              class: "topo-edge-label",
              x: edge.labelX.toFixed(1),
              y: edge.labelY.toFixed(1),
              "text-anchor": "middle",
            },
            edge.label
          )
        );
      }

      eGroup.appendChild(
        svgEl(
          "title",
          {},
          `${edge.from} -> ${edge.to}${edge.bps > 0 ? ` (${formatRate(edge.bps)})` : ""}`
        )
      );
      edgesGroup.appendChild(eGroup);
      svgEdgeRefs.set(edge.id, { group: eGroup, basePath, flowPath });
    }
    transformGroup.appendChild(edgesGroup);

    // 3. Nodes layer
    const nodesGroup = svgEl("g", { class: "topo-nodes-group" });
    for (const node of currentLayout.nodes) {
      const nGroup = svgEl("g", {
        class: `topo-node topo-node-${node.kind} topo-status-${node.status}${node.hasPending ? " has-pending" : ""}`,
        transform: `translate(${node.x.toFixed(1)}, ${node.y.toFixed(1)})`,
        tabindex: "0",
        role: "button",
        "aria-label": `${node.title} (${node.statusLabel || node.status})`,
        "data-node-id": node.id,
        "data-layer": node.layer,
        "data-kind": node.kind,
      });

      // Card body + left accent stripe
      nGroup.appendChild(
        svgEl("rect", {
          class: "topo-node-card",
          x: 0,
          y: 0,
          width: node.width,
          height: node.height,
          rx: 7,
        })
      );
      nGroup.appendChild(
        svgEl("rect", {
          class: "topo-node-accent",
          x: 0,
          y: 0,
          width: 4,
          height: node.height,
          rx: 2,
        })
      );

      // Status pill (top-right)
      const statusTextStr = node.statusLabel || node.status;
      const pillW = Math.max(38, statusTextStr.length * 6.2 + 12);
      const statusRect = svgEl("rect", {
        class: `topo-badge-bg status-${node.status}`,
        x: node.width - pillW - 7,
        y: 7,
        width: pillW,
        height: 16,
        rx: 8,
      });
      const statusText = svgEl(
        "text",
        {
          class: `topo-badge-text status-${node.status}`,
          x: node.width - pillW / 2 - 7,
          y: 18,
          "text-anchor": "middle",
        },
        statusTextStr
      );
      nGroup.append(statusRect, statusText);

      // Optional pending pill
      let pendingRect = null;
      let pendingText = null;
      if (node.hasPending) {
        const pW = 48;
        pendingRect = svgEl("rect", {
          class: "topo-badge-bg status-pending",
          x: node.width - pillW - pW - 11,
          y: 7,
          width: pW,
          height: 16,
          rx: 8,
        });
        pendingText = svgEl(
          "text",
          {
            class: "topo-badge-text status-pending",
            x: node.width - pillW - pW / 2 - 11,
            y: 18,
            "text-anchor": "middle",
          },
          "pending"
        );
        nGroup.append(pendingRect, pendingText);
      }

      // Title
      const titleMaxChars = Math.max(10, Math.floor((node.width - pillW - (node.hasPending ? 68 : 22)) / 6.8));
      nGroup.appendChild(
        svgEl(
          "text",
          {
            class: "topo-node-title",
            x: 11,
            y: 20,
          },
          truncateText(node.title, titleMaxChars)
        )
      );

      // Subtitle
      const subMaxChars = Math.max(14, Math.floor((node.width - 20) / 5.9));
      nGroup.appendChild(
        svgEl(
          "text",
          {
            class: "topo-node-sub",
            x: 11,
            y: 38,
          },
          truncateText(node.subtitle || "", subMaxChars)
        )
      );

      // Live throughput line (bottom-left)
      const rateText = svgEl(
        "text",
        {
          class: "topo-node-rate",
          x: 11,
          y: node.height - 9,
        },
        node.bps > 0 ? `RX+TX ${formatRate(node.bps)}` : node.isMgmt ? "Management" : ""
      );
      nGroup.appendChild(rateText);

      // Native SVG tooltip
      nGroup.appendChild(
        svgEl(
          "title",
          {},
          `${node.title}\n${node.subtitle || ""}\nStatus: ${statusTextStr}${node.hasPending ? " (pending)" : ""}${node.bps > 0 ? `\nTraffic: ${formatRate(node.bps)}` : ""}`
        )
      );

      // Hover, focus & click listeners
      nGroup.addEventListener("mouseenter", () => {
        hoveredNodeId = node.id;
        applyHighlightState();
      });
      nGroup.addEventListener("mouseleave", () => {
        if (hoveredNodeId === node.id) {
          hoveredNodeId = null;
          applyHighlightState();
        }
      });
      nGroup.addEventListener("focus", () => {
        hoveredNodeId = node.id;
        applyHighlightState();
      });
      nGroup.addEventListener("blur", () => {
        if (hoveredNodeId === node.id) {
          hoveredNodeId = null;
          applyHighlightState();
        }
      });
      nGroup.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectedNodeId = node.id;
          renderInspector();
          applyHighlightState();
        }
      });

      nodesGroup.appendChild(nGroup);
      svgNodeRefs.set(node.id, {
        g: nGroup,
        rateText,
        statusRect,
        statusText,
        pendingRect,
        pendingText,
      });
    }
    transformGroup.appendChild(nodesGroup);

    // 4. Pointer Pan, Pinch-Zoom & Mouse-Wheel Zoom Handlers
    const activePointers = new Map();
    let dragState = null;
    let pinchState = null;

    svgRoot.addEventListener(
      "wheel",
      (ev) => {
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.12 : 0.89;
        zoomByFactor(factor, ev.clientX, ev.clientY);
      },
      { passive: false }
    );

    svgRoot.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 && ev.pointerType === "mouse") return;
      activePointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      try {
        svgRoot.setPointerCapture(ev.pointerId);
      } catch {
        // ignore synthetic event capture errors
      }

      if (activePointers.size === 2) {
        const pts = Array.from(activePointers.values());
        pinchState = {
          dist: Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y) || 1,
          midX: (pts[0].x + pts[1].x) / 2,
          midY: (pts[0].y + pts[1].y) / 2,
        };
        dragState = null;
        return;
      }

      const hitNodeEl = ev.target?.closest ? ev.target.closest("g.topo-node[data-node-id]") : null;
      dragState = {
        pointerId: ev.pointerId,
        startX: ev.clientX,
        startY: ev.clientY,
        origPanX: panX,
        origPanY: panY,
        moved: false,
        hitNodeId: hitNodeEl ? hitNodeEl.getAttribute("data-node-id") : null,
      };
    });

    svgRoot.addEventListener("pointermove", (ev) => {
      if (!activePointers.has(ev.pointerId)) return;
      activePointers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });

      if (activePointers.size === 2 && pinchState) {
        const pts = Array.from(activePointers.values());
        const nextDist = Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y) || 1;
        const factor = nextDist / pinchState.dist;
        pinchState.dist = nextDist;
        zoomByFactor(factor, (pts[0].x + pts[1].x) / 2, (pts[0].y + pts[1].y) / 2);
        return;
      }

      if (!dragState || dragState.pointerId !== ev.pointerId) return;
      const dx = ev.clientX - dragState.startX;
      const dy = ev.clientY - dragState.startY;
      if (!dragState.moved && Math.hypot(dx, dy) > 5) {
        dragState.moved = true;
        svgRoot.classList.add("is-panning");
      }
      if (dragState.moved) {
        panX = dragState.origPanX + dx;
        panY = dragState.origPanY + dy;
        applyTransform();
      }
    });

    const endPointer = (ev) => {
      activePointers.delete(ev.pointerId);
      if (activePointers.size < 2) {
        pinchState = null;
      }
      if (!dragState || dragState.pointerId !== ev.pointerId) return;
      const finished = dragState;
      dragState = null;
      svgRoot.classList.remove("is-panning");

      if (!finished.moved && ev.type === "pointerup") {
        if (finished.hitNodeId) {
          selectedNodeId = finished.hitNodeId;
          renderInspector();
          applyHighlightState();
        } else if (selectedNodeId) {
          selectedNodeId = null;
          renderInspector();
          applyHighlightState();
        }
      }
    };

    svgRoot.addEventListener("pointerup", endPointer);
    svgRoot.addEventListener("pointercancel", endPointer);

    // Also handle standard DOM click (for keyboard/script `.click()` triggers)
    svgRoot.addEventListener("click", (ev) => {
      const hitNodeEl = ev.target?.closest ? ev.target.closest("g.topo-node[data-node-id]") : null;
      if (hitNodeEl) {
        const id = hitNodeEl.getAttribute("data-node-id");
        if (id && selectedNodeId !== id) {
          selectedNodeId = id;
          renderInspector();
          applyHighlightState();
        }
      }
    });

    viewportHost.appendChild(svgRoot);

    if (shouldFit || !hasFittedOnce) {
      if (fitRaf !== null) {
        cancelAnimationFrame(fitRaf);
        fitRaf = null;
      }
      fitRaf = requestAnimationFrame(() => {
        fitRaf = null;
        if (!destroyed) fitToScreen();
      });
    } else {
      applyTransform();
    }
    applyHighlightState();
  }

  function rebuildGraphAndSvg(shouldFit = false) {
    if (destroyed) return;
    const compact = getState().density === "compact";
    currentGraph = buildTopologyGraph({
      nodes: getNodes(),
      nodeNetworks,
      sdn: sdnData,
      guests: getGuests(),
      guestConfigs,
      nodeFilter: mode === "node" ? initialNode : nodeFilter,
      includeTemplates,
    });
    currentLayout = computeTopologyLayout(currentGraph, { compact });
    renderKpiStrip();
    renderSvgGraph(shouldFit);
    if (selectedNodeId) {
      renderInspector();
    }
  }

  /**
   * Surgically patches live RX+TX throughput, dashed flow speed & guest status
   * on SSE ticks without rebuilding the SVG or losing pan/zoom state.
   */
  function patchLiveTelemetry() {
    if (destroyed || !currentGraph || svgNodeRefs.size === 0) return;
    const freshGraph = buildTopologyGraph({
      nodes: getNodes(),
      nodeNetworks,
      sdn: sdnData,
      guests: getGuests(),
      guestConfigs,
      nodeFilter: mode === "node" ? initialNode : nodeFilter,
      includeTemplates,
    });

    // If topology membership changed (e.g. VM created/migrated), do a clean rebuild
    if (
      freshGraph.nodes.length !== currentGraph.nodes.length ||
      freshGraph.edges.length !== currentGraph.edges.length
    ) {
      rebuildGraphAndSvg(false);
      return;
    }

    currentGraph = freshGraph;
    renderKpiStrip();
    const reduced = prefersReducedMotion();

    for (const node of freshGraph.nodes) {
      const ref = svgNodeRefs.get(node.id);
      if (!ref) continue;
      const nextRate = node.bps > 0 ? `RX+TX ${formatRate(node.bps)}` : node.isMgmt ? "Management" : "";
      if (ref.rateText.textContent !== nextRate) {
        ref.rateText.textContent = nextRate;
      }
      const nextLabel = node.statusLabel || node.status;
      if (ref.statusText.textContent !== nextLabel) {
        ref.statusText.textContent = nextLabel;
        ref.statusRect.setAttribute("class", `topo-badge-bg status-${node.status}`);
        ref.statusText.setAttribute("class", `topo-badge-text status-${node.status}`);
        ref.g.classList.toggle("topo-status-running", node.status === "running");
        ref.g.classList.toggle("topo-status-stopped", node.status !== "running");
      }
    }

    for (const edge of freshGraph.edges) {
      const ref = svgEdgeRefs.get(edge.id);
      if (!ref) continue;
      const flow = computeFlowVisuals(edge.bps, edge.active);
      ref.basePath.setAttribute("stroke-width", String(flow.strokeWidth));
      ref.flowPath.setAttribute("stroke-width", String(flow.strokeWidth));
      ref.group.classList.toggle("is-active", Boolean(edge.active));
      ref.group.classList.toggle("is-inactive", !edge.active);
      const shouldFlow = flow.animated && !reduced;
      ref.flowPath.classList.toggle("is-flowing", shouldFlow);
      if (flow.animated) {
        ref.flowPath.style.setProperty("--flow-dur", `${flow.dashDurationSec}s`);
      }
    }
  }

  async function loadData(force = false) {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const signal = abortCtrl.signal;

    const targetNodes =
      mode === "node" && initialNode
        ? [initialNode]
        : getNodes().map((n) => n.node);

    if (targetNodes.length === 0) {
      clear(viewportHost);
      viewportHost.appendChild(skeletonBlock({ lines: 4 }));
      return;
    }

    const firstNetUrl = `/api/nodes/${encodeURIComponent(targetNodes[0])}/network`;
    if (!currentGraph && !peekApiCache(firstNetUrl).hit) {
      clear(viewportHost);
      viewportHost.appendChild(skeletonBlock({ lines: 5 }));
    }

    try {
      const swrOpts = { freshMs: 5000, force, signal };
      const hasSdnCap = getState().meta?.capabilities?.has_sdn !== false;

      const netPromises = targetNodes.map((n) =>
        apiGetSwr(`/api/nodes/${encodeURIComponent(n)}/network`, swrOpts)
          .then((res) => [n, res])
      );
      const sdnPromise = hasSdnCap
        ? apiGetSwr("/api/cluster/sdn", swrOpts)
            .then((res) => res?.data || null)
            .catch(() => null)
        : Promise.resolve(null);

      const relevantGuests = getGuests().filter(
        (g) => targetNodes.includes(g.node) && (g.type === "qemu" || g.type === "lxc")
      );
      const guestPromises = relevantGuests.map((g) =>
        apiGetSwr(
          `/api/nodes/${encodeURIComponent(g.node)}/guests/${g.type}/${g.vmid}/config`,
          swrOpts
        )
          .then((res) => [g.id, res?.data || {}])
          .catch(() => [g.id, {}])
      );

      const [netPairs, fetchedSdn, guestPairs] = await Promise.all([
        Promise.all(netPromises),
        sdnPromise,
        Promise.all(guestPromises),
      ]);
      if (destroyed || signal.aborted) return;

      const nextNets = {};
      for (const [n, res] of netPairs) {
        nextNets[n] = res || { data: [] };
      }
      const nextGuestCfgs = {};
      for (const [gid, cfgData] of guestPairs) {
        nextGuestCfgs[gid] = cfgData;
      }

      nodeNetworks = nextNets;
      sdnData = fetchedSdn;
      guestConfigs = nextGuestCfgs;
      renderNodeFilterPills();
      rebuildGraphAndSvg(!hasFittedOnce);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      clear(viewportHost);
      viewportHost.appendChild(
        errorBanner(`Failed to load topology map: ${err.message}`, () => loadData(true))
      );
    }
  }

  // Subscribe to SSE telemetry (throttled to <= 1Hz) and density changes
  const unsubStore = subscribe((_st, reason) => {
    if (destroyed) return;
    if (reason === "density") {
      rebuildGraphAndSvg(false);
      return;
    }
    if (reason === "snapshot" || reason === "diff") {
      if (!currentGraph && getNodes().length > 0) {
        loadData(false);
        return;
      }
      const now = Date.now();
      const elapsed = now - lastLivePatchAt;
      if (elapsed >= 1000) {
        lastLivePatchAt = now;
        patchLiveTelemetry();
      } else if (!livePatchTimer) {
        livePatchTimer = setTimeout(() => {
          livePatchTimer = null;
          lastLivePatchAt = Date.now();
          patchLiveTelemetry();
        }, 1000 - elapsed);
      }
    }
  });

  // Fit cleanly once viewport gets real dimensions
  let resizeObs = null;
  if (typeof ResizeObserver === "function") {
    let prevW = 0;
    resizeObs = new ResizeObserver((entries) => {
      if (destroyed || !currentLayout) return;
      const w = Math.round(entries[0]?.contentRect?.width || 0);
      if (w > 0 && prevW === 0 && !hasFittedOnce) {
        fitToScreen();
      }
      prevW = w;
    });
    resizeObs.observe(viewportHost);
  }

  // Esc closes Quick Inspector
  const onKeydown = (ev) => {
    if (ev.key === "Escape" && selectedNodeId && !document.querySelector("#modal-root .modal-backdrop")) {
      selectedNodeId = null;
      renderInspector();
      applyHighlightState();
    }
  };
  document.addEventListener("keydown", onKeydown);

  renderNodeFilterPills();
  loadData(false);

  return {
    element: root,
    refresh: () => loadData(true),
    fitToScreen,
    update(nextNode) {
      if (mode === "node" && nextNode?.node && nextNode.node !== initialNode) {
        initialNode = nextNode.node;
        nodeFilter = initialNode;
        hasFittedOnce = false;
        loadData(true);
      }
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
      if (livePatchTimer) clearTimeout(livePatchTimer);
      if (fitRaf !== null) {
        cancelAnimationFrame(fitRaf);
        fitRaf = null;
      }
      unsubStore();
      if (resizeObs) resizeObs.disconnect();
      document.removeEventListener("keydown", onKeydown);
    },
  };
}

/**
 * Stage 10 Pure-Node Unit Tests (zero npm / zero external deps).
 * Verifies:
 * 1. web/js/lib/cache.js — fresh hits, SWR stale-while-revalidate, concurrent in-flight dedupe,
 *    AbortSignal cancellation, and invalidateCache epoch race guard.
 * 2. web/js/lib/store.js — density persistence & toggle, rAF/timer telemetry coalescing
 *    (10 rapid events -> 1 flush), synchronous interactive flushes, and selector memoization.
 * 3. web/js/lib/pve-propstring.js — lossless property-string roundtrip regression check.
 * 4. web/js/ui/palette.js — fuzzy scoring & command parsing regression check.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import * as nodeModule from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Stub browser-only /vendor/* ES module imports so pure helpers in workspace.js can be tested in Node
if (typeof nodeModule.registerHooks === "function") {
  nodeModule.registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier.startsWith("/vendor/")) {
        return { shortCircuit: true, url: "data:text/javascript,export default {};" };
      }
      return nextResolve(specifier, context);
    },
  });
} else if (typeof nodeModule.register === "function") {
  nodeModule.register(
    "data:text/javascript," +
      encodeURIComponent(
        `export async function resolve(specifier, context, nextResolve) {
           if (specifier.startsWith("/vendor/")) {
             return { shortCircuit: true, url: "data:text/javascript,export default {};" };
           }
           return nextResolve(specifier, context);
         }`
      )
  );
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

// Provide minimal global localStorage shim for Node tests
const memStorage = new Map();
globalThis.localStorage = {
  getItem: (k) => (memStorage.has(k) ? memStorage.get(k) : null),
  setItem: (k, v) => memStorage.set(String(k), String(v)),
  removeItem: (k) => memStorage.delete(String(k)),
  clear: () => memStorage.clear(),
};

const cacheMod = await import("../web/js/lib/cache.js");
const storeMod = await import("../web/js/lib/store.js");
const propMod = await import("../web/js/lib/pve-propstring.js");
const paletteMod = await import("../web/js/ui/palette.js");
const chartsMod = await import("../web/js/lib/charts.js");
const treeMod = await import("../web/js/views/tree.js");
const treemapMod = await import("../web/js/ui/treemap.js");
const snapGraphMod = await import("../web/js/ui/snapshot-graph.js");
const topoMod = await import("../web/js/ui/topology-map.js");
const snippetsMod = await import("../web/js/ui/snippets-drawer.js");
const consoleDockMod = await import("../web/js/ui/console-dock.js");

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// ============================================================================
// 1. SWR Cache & In-Flight Deduplication Tests
// ============================================================================
{
  cacheMod.invalidateCache();
  cacheMod.resetCacheStats();

  // 1a. Concurrent in-flight deduplication (5 parallel callers -> 1 network call)
  let fetchCalls = 0;
  const fetcher = async () => {
    fetchCalls += 1;
    await sleep(25);
    return { v: fetchCalls };
  };
  const results = await Promise.all([
    cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 200 }),
    cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 200 }),
    cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 200 }),
    cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 200 }),
    cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 200 }),
  ]);
  assert.equal(fetchCalls, 1, "5 concurrent callers must coalesce into 1 network fetch");
  for (const r of results) {
    assert.deepEqual(r, { v: 1 });
  }
  const st1 = cacheMod.getCacheStats();
  assert.equal(st1.deduped, 4);

  // 1b. Fresh hit returns immediately with 0 additional fetches
  const hitVal = await cacheMod.swrFetch("/api/test/dedupe", fetcher, { freshMs: 500 });
  assert.deepEqual(hitVal, { v: 1 });
  assert.equal(fetchCalls, 1);
  assert.equal(cacheMod.getCacheStats().hits, 1);

  // 1c. Stale-While-Revalidate returns stale immediately and triggers onRevalidate in background
  await sleep(60);
  let revalidatedData = null;
  const staleReturn = await cacheMod.swrFetch("/api/test/dedupe", fetcher, {
    freshMs: 20,
    staleMs: 5000,
    onRevalidate: (fresh) => {
      revalidatedData = fresh;
    },
  });
  assert.deepEqual(staleReturn, { v: 1 }, "SWR must return cached stale value immediately");
  await sleep(50);
  assert.deepEqual(revalidatedData, { v: 2 }, "SWR must invoke onRevalidate with fresh value");
  assert.equal(fetchCalls, 2);

  // 1d. AbortSignal pre-aborted rejects with AbortError without invoking fetcher
  const ac = new AbortController();
  ac.abort();
  let abortedFetcherCalled = false;
  await assert.rejects(
    () =>
      cacheMod.swrFetch(
        "/api/test/aborted",
        async () => {
          abortedFetcherCalled = true;
          return { ok: true };
        },
        { signal: ac.signal }
      ),
    (err) => err && err.name === "AbortError"
  );
  assert.equal(abortedFetcherCalled, false);

  // 1e. Epoch race guard: invalidateCache() during an in-flight GET prevents stale response from poisoning cache
  let resolveSlow;
  const slowPromise = cacheMod.swrFetch(
    "/api/test/race",
    () =>
      new Promise((r) => {
        resolveSlow = r;
      }),
    { freshMs: 5000 }
  );
  await Promise.resolve();
  cacheMod.invalidateCache();
  resolveSlow({ stale: true });
  await slowPromise;
  assert.equal(
    cacheMod.peekCache("/api/test/race", { freshMs: 5000 }).hit,
    false,
    "Pre-invalidation in-flight GET must not populate cache after mutation invalidation"
  );
}

// ============================================================================
// 2. Store Density Persistence, Coalescing & Selector Memoization Tests
// ============================================================================
{
  // 2a. Density toggle & localStorage persistence
  storeMod.applyDensity("comfortable");
  assert.equal(storeMod.getState().density, "comfortable");
  assert.equal(globalThis.localStorage.getItem("pve_panel_density"), "comfortable");

  storeMod.toggleDensity();
  assert.equal(storeMod.getState().density, "compact");
  assert.equal(globalThis.localStorage.getItem("pve_panel_density"), "compact");

  storeMod.toggleDensity();
  assert.equal(storeMod.getState().density, "comfortable");

  // 2b. Coalescing: 10 rapid telemetry events collapse into 1 listener flush
  storeMod.resetPerfStats();
  const seenReasons = [];
  const unsub = storeMod.subscribe((_st, reason) => {
    seenReasons.push(reason);
  });

  for (let i = 0; i < 10; i++) {
    storeMod.__testEmitTelemetry(i === 3 ? "snapshot" : "diff");
  }
  assert.equal(seenReasons.length, 0, "Telemetry emits must be deferred for coalescing");
  await sleep(40);
  assert.equal(seenReasons.length, 1, "10 rapid telemetry events must coalesce into 1 flush");
  assert.equal(seenReasons[0], "snapshot", "Highest priority reason (snapshot > diff) must win");
  const perf = storeMod.getPerfStats();
  assert.equal(perf.sseEventsReceived, 10);
  assert.equal(perf.coalescedEvents, 9);

  // 2c. Interactive updates flush synchronously with 0ms delay
  storeMod.selectResource("node/pve-01", "summary");
  assert.equal(seenReasons.length, 2);
  assert.equal(seenReasons[1], "selection");
  unsub();

  // 2d. Selector memoization returns identical array references across unchanged snapshotVersion
  const st = storeMod.getState();
  st.snapshot.resourcesMap.set("node/pve-01", { id: "node/pve-01", type: "node", node: "pve-01", status: "online", cpu: 0.2, maxcpu: 8, mem: 100, maxmem: 1000 });
  st.snapshot.resourcesMap.set("qemu/100", { id: "qemu/100", type: "qemu", vmid: 100, name: "web", node: "pve-01", status: "running", cpu: 0.1, mem: 50, maxmem: 500 });
  storeMod.__testEmitTelemetry("diff");
  storeMod.flushPendingUpdates();
  const n1 = storeMod.getNodes();
  const n2 = storeMod.getNodes();
  const g1 = storeMod.getGuests();
  const g2 = storeMod.getGuests();
  const sum1 = storeMod.getClusterSummary();
  const sum2 = storeMod.getClusterSummary();
  assert.equal(n1, n2, "getNodes() must be memoized for identical snapshotVersion");
  assert.equal(g1, g2, "getGuests() must be memoized for identical snapshotVersion");
  assert.equal(sum1, sum2, "getClusterSummary() must be memoized for identical snapshotVersion");
  storeMod.clearSessionData();
}

// ============================================================================
// 3. PropString & Palette Regression Checks
// ============================================================================
{
  const raw = "local-nvme:vm-100-disk-0,discard=on,iothread=1,unknown_x=foo";
  const ps = propMod.PropString.parse(raw);
  ps.set("cache", "writeback");
  assert.equal(
    ps.toString(),
    "local-nvme:vm-100-disk-0,discard=on,iothread=1,unknown_x=foo,cache=writeback"
  );

  assert.ok(paletteMod.fuzzyScore("pve", "pve-01").score > 0);
  const parsed = paletteMod.parsePaletteCommand("start 100", {
    guests: [{ id: "qemu/100", vmid: 100, type: "qemu", name: "app", node: "pve-01", status: "stopped" }],
    nodes: [{ node: "pve-01" }],
  });
  assert.equal(parsed?.kind, "guest-power");
  assert.equal(parsed?.valid, true);
}

// ============================================================================
// 4. Wave 2 Stage W1 (U7 + U2) Unit Tests
// ============================================================================
{
  // 4a. U7 Synced Charts: nearest timestamp matching across differing series lengths + bus
  const sA = [
    { time: 1000, cpu: 0.1 },
    { time: 1060, cpu: 0.2 },
    { time: 1120, cpu: 0.3 },
    { time: 1180, cpu: 0.4 },
  ];
  const sB = [
    { time: 1000, mem: 100 },
    { time: 1125, mem: 200 },
  ];
  assert.equal(chartsMod.findNearestSeriesIndex(sA, 1060), 1);
  assert.equal(chartsMod.findNearestSeriesIndex(sB, 1120), 1);
  assert.equal(chartsMod.findNearestSeriesIndex(sB, 1010), 0);
  assert.equal(chartsMod.findNearestSeriesIndex([{ v: 1 }, { v: 2 }, { v: 3 }], null, 0.5), 1);
  assert.equal(chartsMod.findNearestSeriesIndex(sA, null, null), -1);
  assert.equal(chartsMod.findNearestSeriesIndex([], 1000, 0.5), -1);

  const received = [];
  const unsub = chartsMod.subscribeChartSync("grp-1", (p) => received.push(p));
  chartsMod.broadcastChartSync("grp-1", { timestamp: 1120, ratio: 0.66, source: "c1" });
  chartsMod.clearChartSync("grp-1");
  unsub();
  chartsMod.broadcastChartSync("grp-1", { timestamp: 1180, ratio: 1, source: "c1" });
  assert.equal(received.length, 2);
  assert.equal(received[0].timestamp, 1120);
  assert.equal(received[1].timestamp, null);

  // 4b. U7 Tree Micro-Bars: color threshold boundaries (<70 ok, 70-89 warn, >=90 err)
  assert.equal(treeMod.meterColorVariant(0), "ok");
  assert.equal(treeMod.meterColorVariant(0.69), "ok");
  assert.equal(treeMod.meterColorVariant(0.70), "warn");
  assert.equal(treeMod.meterColorVariant(0.89), "warn");
  assert.equal(treeMod.meterColorVariant(0.90), "err");
  assert.equal(treeMod.meterColorVariant(1.0), "err");

  // 4c. U2 Storage Squarified Treemap: proportionality, classification, orphan/unused detection
  const rect = { x: 0, y: 0, width: 400, height: 200 };
  const layout = treemapMod.computeSquarifiedLayout(
    [
      { id: "a", value: 600 },
      { id: "b", value: 300 },
      { id: "c", value: 100 },
      { id: "zero", value: 0 },
    ],
    rect
  );
  assert.equal(layout.length, 3);
  const totalArea = layout.reduce((acc, t) => acc + t.w * t.h, 0);
  assert.ok(Math.abs(totalArea - 80000) < 1e-4, `Expected total area 80000, got ${totalArea}`);
  const tileA = layout.find((t) => t.id === "a");
  assert.ok(Math.abs(tileA.w * tileA.h - 48000) < 1e-3, "Tile area must be proportional to bytes");

  assert.equal(treemapMod.classifyStorageVolume({ content: "images", volid: "local-nvme:vm-100-disk-0" }), "VM Disks");
  assert.equal(treemapMod.classifyStorageVolume({ content: "rootdir", volid: "local-nvme:subvol-200-disk-0" }), "CT Volumes");
  assert.equal(treemapMod.classifyStorageVolume({ content: "backup", volid: "pbs-backup:backup/vm/100/2026" }), "Backups");
  assert.equal(treemapMod.classifyStorageVolume({ content: "iso", volid: "local:iso/debian.iso" }), "ISOs/Templates");
  assert.equal(treemapMod.classifyStorageVolume({ isFreeSpace: true }), "Free Space");

  const knownVmids = new Set([100, 102, 200]);
  const unusedMap = new Map([["ceph-rbd:vm-102-disk-9", { vmid: 102, key: "unused0", guestName: "win11-ws" }]]);
  const orphanMissing = treemapMod.detectVolumeOrphanStatus(
    { volid: "local-nvme:vm-199-disk-0", content: "images", vmid: 199 },
    { knownVmids, unusedVolidsByVmid: unusedMap }
  );
  assert.equal(orphanMissing.isOrphan, true);
  assert.equal(orphanMissing.kind, "missing-vmid");

  const orphanUnused = treemapMod.detectVolumeOrphanStatus(
    { volid: "ceph-rbd:vm-102-disk-9", content: "images", vmid: 102 },
    { knownVmids, unusedVolidsByVmid: unusedMap }
  );
  assert.equal(orphanUnused.isOrphan, true);
  assert.equal(orphanUnused.kind, "unused");

  const healthyVol = treemapMod.detectVolumeOrphanStatus(
    { volid: "local-nvme:vm-100-disk-0", content: "images", vmid: 100 },
    { knownVmids, unusedVolidsByVmid: unusedMap }
  );
  assert.equal(healthyVol.isOrphan, false);

  // 4d. U2 Git Snapshot DAG: parent-child branching, HEAD path, lane assignment, timestamps
  const dag = snapGraphMod.buildSnapshotDagLayout([
    { name: "root-snap", snaptime: 1000, parent: null, vmstate: 0 },
    { name: "side-branch", snaptime: 2000, parent: "root-snap", vmstate: 1 },
    { name: "main-next", snaptime: 3000, parent: "root-snap", vmstate: 0 },
    { name: "current", parent: "main-next", running: 1 },
  ]);
  assert.equal(dag.snapshotCount, 3);
  assert.equal(dag.branchCount, 1);
  assert.equal(dag.laneCount, 2);
  const headRow = dag.rows.find((r) => r.isCurrent);
  assert.equal(headRow.onHeadPath, true);
  assert.equal(headRow.lane, 0);
  const sideRow = dag.rows.find((r) => r.name === "side-branch");
  assert.equal(sideRow.onHeadPath, false);
  assert.equal(sideRow.lane, 1);
  assert.equal(dag.edges.length, 3);
  assert.equal(snapGraphMod.formatRelativeSnapTime(1000, 1000 + 25 * 86400), "25d ago");
  assert.match(snapGraphMod.formatAbsoluteSnapTime(1700000000), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
}

// ============================================================================
// 5. Wave 2 Stage W2 (U1) Interactive Network & SDN Topology Map Unit Tests
// ============================================================================
{
  // 5a. Guest NIC property-string parser (QEMU + LXC + bare model + link_down + pending)
  const qNic = topoMod.parseGuestNicPropString(
    "net0",
    "virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20,firewall=1,mtu=1500",
    "qemu"
  );
  assert.equal(qNic.key, "net0");
  assert.equal(qNic.model, "virtio");
  assert.equal(qNic.mac, "BC:24:11:10:01:00");
  assert.equal(qNic.bridge, "vmbr0");
  assert.equal(qNic.tag, 20);
  assert.equal(qNic.firewall, true);
  assert.equal(qNic.linkDown, false);

  const qBare = topoMod.parseGuestNicPropString(
    "net1",
    "e1000,bridge=devnet,link_down=1",
    "qemu"
  );
  assert.equal(qBare.model, "e1000");
  assert.equal(qBare.bridge, "devnet");
  assert.equal(qBare.tag, null);
  assert.equal(qBare.linkDown, true);

  const ctNic = topoMod.parseGuestNicPropString(
    "net1",
    "name=eth1,bridge=prodnet,hwaddr=BC:24:11:20:12:00,ip=10.20.0.50/24,tag=20",
    "lxc"
  );
  assert.equal(ctNic.ifaceName, "eth1");
  assert.equal(ctNic.bridge, "prodnet");
  assert.equal(ctNic.mac, "BC:24:11:20:12:00");
  assert.equal(ctNic.ip, "10.20.0.50/24");
  assert.equal(ctNic.tag, 20);

  const extracted = topoMod.extractGuestNicAttachments(
    {
      net0: "virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20",
      scsi0: "local-nvme:vm-100-disk-0",
    },
    {
      net1: { pending: "virtio=BC:24:11:10:11:00,bridge=vmbr1,tag=100" },
    },
    "qemu"
  );
  assert.equal(extracted.length, 2);
  assert.equal(extracted[0].key, "net0");
  assert.equal(extracted[0].hasPending, false);
  assert.equal(extracted[1].key, "net1");
  assert.equal(extracted[1].bridge, "vmbr1");
  assert.equal(extracted[1].tag, 100);
  assert.equal(extracted[1].hasPending, true);

  // 5b. Layered 5-column graph construction, SDN VNet linkage, RX+TX propagation & filtering
  const sampleNodes = [
    { node: "pve-01", status: "online" },
    { node: "pve-02", status: "online" },
  ];
  const makeNet = (octet) => ({
    management_ip: `192.168.10.${octet}`,
    data: [
      { iface: "eno1", type: "eth", active: 1, autostart: 1, mtu: 1500 },
      { iface: "eno2", type: "eth", active: 1, autostart: 1, mtu: 1500 },
      { iface: "eno3", type: "eth", active: 1, autostart: 1, mtu: 9000 },
      { iface: "eno4", type: "eth", active: 1, autostart: 0 },
      { iface: "bond0", type: "bond", active: 1, autostart: 1, slaves: "eno1 eno2", bond_mode: "802.3ad" },
      {
        iface: "vmbr0",
        type: "bridge",
        active: 1,
        autostart: 1,
        cidr: `192.168.10.${octet}/24`,
        address: `192.168.10.${octet}`,
        bridge_ports: "bond0",
        bridge_vlan_aware: 1,
      },
      {
        iface: "vmbr1",
        type: "bridge",
        active: 1,
        autostart: 1,
        cidr: `10.20.0.${octet}/24`,
        address: `10.20.0.${octet}`,
        bridge_ports: "eno3",
        bridge_vlan_aware: 1,
        pending: octet === "11" ? 1 : 0,
      },
    ],
  });
  const sampleSdn = {
    zones: [{ zone: "vlanzone", type: "vlan", bridge: "vmbr0", mtu: 1500, state: "ok" }],
    vnets: [
      { vnet: "prodnet", zone: "vlanzone", tag: 20, alias: "Production VLAN 20", state: "ok" },
      { vnet: "devnet", zone: "vlanzone", tag: 30, alias: "Staging VLAN 30", state: "changed" },
    ],
    subnets: [
      { vnet: "prodnet", cidr: "10.20.0.0/24", gateway: "10.20.0.1", snat: 1, state: "ok" },
      { vnet: "devnet", cidr: "10.30.0.0/24", gateway: "10.30.0.1", snat: 0, state: "ok" },
    ],
  };
  const sampleGuests = [
    { id: "qemu/100", type: "qemu", vmid: 100, name: "k8s-cp-01", node: "pve-01", status: "running", netin: 4_000_000, netout: 2_000_000 },
    { id: "qemu/101", type: "qemu", vmid: 101, name: "pg-primary", node: "pve-01", status: "running", netin: 6_000_000, netout: 4_000_000 },
    { id: "qemu/103", type: "qemu", vmid: 103, name: "ci-runner-01", node: "pve-02", status: "stopped", netin: 0, netout: 0 },
    { id: "lxc/200", type: "lxc", vmid: 200, name: "edge-proxy", node: "pve-01", status: "running", netin: 1_000_000, netout: 500_000 },
    { id: "qemu/9000", type: "qemu", vmid: 9000, name: "tmpl", node: "pve-01", status: "stopped", template: 1, netin: 0, netout: 0 },
  ];
  const sampleGuestConfigs = {
    "qemu/100": {
      config: {
        net0: "virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20,firewall=1",
        net1: "virtio=BC:24:11:10:11:00,bridge=vmbr1,tag=100,mtu=9000",
      },
      pending_map: { memory: { value: 8192, pending: 12288 } },
    },
    "qemu/101": {
      config: {
        net0: "virtio=BC:24:11:10:01:01,bridge=prodnet,firewall=1",
        net1: "virtio=BC:24:11:10:11:01,bridge=vmbr1,tag=100",
      },
      pending_map: {},
    },
    "qemu/103": {
      config: {
        net0: "virtio=BC:24:11:10:01:03,bridge=devnet",
      },
      pending_map: {},
    },
    "lxc/200": {
      config: {
        net0: "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:20:02:00,ip=192.168.10.50/24",
        net1: "name=eth1,bridge=prodnet,hwaddr=BC:24:11:20:12:00,ip=10.20.0.50/24",
      },
      pending_map: {},
    },
    "qemu/9000": {
      config: { net0: "virtio=BC:24:11:90:00:00,bridge=vmbr0" },
      pending_map: {},
    },
  };

  const clusterGraph = topoMod.buildTopologyGraph({
    nodes: sampleNodes,
    nodeNetworks: { "pve-01": makeNet("11"), "pve-02": makeNet("12") },
    sdn: sampleSdn,
    guests: sampleGuests,
    guestConfigs: sampleGuestConfigs,
    nodeFilter: "all",
    includeTemplates: false,
  });

  // All 5 layers must be populated
  for (const layerKey of ["nic", "bond", "bridge", "vlan", "guest"]) {
    assert.ok(
      clusterGraph.nodes.some((n) => n.layer === layerKey),
      `Expected topology nodes in layer '${layerKey}'`
    );
  }
  assert.ok(!clusterGraph.nodes.some((n) => n.id === "guest:qemu/9000"), "Templates hidden by default");

  const vm100Node = clusterGraph.nodeMap.get("guest:qemu/100");
  assert.equal(vm100Node.status, "running");
  assert.equal(vm100Node.hasPending, true);
  const vm103Node = clusterGraph.nodeMap.get("guest:qemu/103");
  assert.equal(vm103Node.status, "stopped");
  const vmbr1Pve01 = clusterGraph.nodeMap.get("bridge:pve-01:vmbr1");
  assert.equal(vmbr1Pve01.hasPending, true);
  const devnetNode = clusterGraph.nodeMap.get("sdn:devnet");
  assert.equal(devnetNode.hasPending, true);

  // RX+TX rate propagated upstream to pve-01 bond0 and eno1/eno2
  const bond0Pve01 = clusterGraph.nodeMap.get("bond:pve-01:bond0");
  const eno1Pve01 = clusterGraph.nodeMap.get("nic:pve-01:eno1");
  assert.ok(bond0Pve01.bps > 0, "Expected guest traffic to propagate upstream to bond0");
  assert.ok(eno1Pve01.bps > 0, "Expected bond0 traffic to propagate upstream to eno1");

  // Node filter isolates pve-01
  const pve01Graph = topoMod.buildTopologyGraph({
    nodes: sampleNodes,
    nodeNetworks: { "pve-01": makeNet("11"), "pve-02": makeNet("12") },
    sdn: sampleSdn,
    guests: sampleGuests,
    guestConfigs: sampleGuestConfigs,
    nodeFilter: "pve-01",
    includeTemplates: false,
  });
  assert.ok(!pve01Graph.nodes.some((n) => n.nodeName === "pve-02"), "pve-01 filter must exclude pve-02 nodes");
  assert.ok(!pve01Graph.nodes.some((n) => n.id === "guest:qemu/103"), "pve-01 filter must exclude pve-02 guests");

  // 5c. Layout coordinates & Bezier path generation
  const topoLayout = topoMod.computeTopologyLayout(clusterGraph);
  assert.ok(topoLayout.width > 800 && topoLayout.height > 200);
  const colXs = topoLayout.columns.map((c) => c.x);
  for (let i = 1; i < colXs.length; i++) {
    assert.ok(colXs[i] > colXs[i - 1], "Topology column X positions must be strictly increasing");
  }
  for (const edge of topoLayout.edges) {
    assert.match(edge.pathD, /^M\s+-?\d+(\.\d+)?\s+-?\d+(\.\d+)?\s+C\s+/, "Expected cubic Bezier SVG path");
  }

  // 5d. Hover path highlighting (upstream + downstream + dual-NIC guest + SDN zone bridge)
  const hiVm100 = topoMod.computeHighlightedSubgraph(clusterGraph, "guest:qemu/100");
  assert.ok(hiVm100.nodeIds.has("nic:pve-01:eno1"), "Dual-NIC vm100 must highlight eno1");
  assert.ok(hiVm100.nodeIds.has("nic:pve-01:eno2"), "Dual-NIC vm100 must highlight eno2");
  assert.ok(hiVm100.nodeIds.has("bond:pve-01:bond0"), "Dual-NIC vm100 must highlight bond0");
  assert.ok(hiVm100.nodeIds.has("bridge:pve-01:vmbr0"), "Dual-NIC vm100 must highlight vmbr0");
  assert.ok(hiVm100.nodeIds.has("nic:pve-01:eno3"), "Dual-NIC vm100 must highlight second leg eno3");
  assert.ok(hiVm100.nodeIds.has("bridge:pve-01:vmbr1"), "Dual-NIC vm100 must highlight second leg vmbr1");
  assert.ok(!hiVm100.nodeIds.has("guest:qemu/103"), "Unrelated pve-02 guest must not be highlighted");

  const hiProdnet = topoMod.computeHighlightedSubgraph(clusterGraph, "sdn:prodnet");
  assert.ok(hiProdnet.nodeIds.has("bridge:pve-01:vmbr0"), "SDN VNet must highlight underlying zone bridge vmbr0");
  assert.ok(hiProdnet.nodeIds.has("bond:pve-01:bond0"), "SDN VNet must highlight upstream bond0");
  assert.ok(hiProdnet.nodeIds.has("guest:qemu/101"), "SDN VNet must highlight attached guest qemu/101");
  assert.ok(hiProdnet.nodeIds.has("guest:lxc/200"), "SDN VNet must highlight attached guest lxc/200");

  // 5e. Animated dashed flow line visual scaling
  const fOff = topoMod.computeFlowVisuals(0, false);
  assert.equal(fOff.animated, false);
  const fLow = topoMod.computeFlowVisuals(50_000, true);
  const fHigh = topoMod.computeFlowVisuals(25_000_000, true);
  assert.equal(fLow.animated, true);
  assert.equal(fHigh.animated, true);
  assert.ok(fHigh.strokeWidth > fLow.strokeWidth, "Higher RX+TX must produce thicker flow line");
  assert.ok(fHigh.dashDurationSec < fLow.dashDurationSec, "Higher RX+TX must animate faster");

  // 5f. Palette `topology [node]` command parser
  const palCluster = paletteMod.parsePaletteCommand("topology", { nodes: sampleNodes });
  assert.equal(palCluster?.kind, "nav");
  assert.equal(palCluster?.resourceId, "datacenter");
  assert.equal(palCluster?.tab, "topology");
  assert.equal(palCluster?.valid, true);

  const palSlash = paletteMod.parsePaletteCommand("/topology pve-02", { nodes: sampleNodes });
  assert.equal(palSlash?.kind, "nav");
  assert.equal(palSlash?.resourceId, "node/pve-02");
  assert.equal(palSlash?.tab, "network");
  assert.equal(palSlash?.networkSubTab, "topology");
  assert.equal(palSlash?.valid, true);

  const palBad = paletteMod.parsePaletteCommand("topology nonexistent", { nodes: sampleNodes });
  assert.equal(palBad?.valid, false);
}

// ============================================================================
// 6. Wave 2 Stage W3 (U3 + U4) Multi-Console PiP/Grid/Broadcast & Snippets Tests
// ============================================================================
{
  globalThis.localStorage.clear();

  // 6a. U4 Curated Built-In Snippets exact coverage (8+ required titles)
  assert.ok(snippetsMod.BUILTIN_SNIPPETS.length >= 8, "Expected at least 8 curated built-in snippets");
  const builtinTitles = new Set(snippetsMod.BUILTIN_SNIPPETS.map((s) => s.title));
  for (const requiredTitle of [
    "Install & Enable qemu-guest-agent",
    "System Resource & Load Triage",
    "Check Listening Ports (ss -tulpn)",
    "Disk & ZFS/LVM Space Check",
    "Recent Systemd Errors (journalctl -p 3 -xb)",
    "Tail APT/DPKG Logs",
    "Flush DNS & Check Routes",
    "Docker Containers Health",
  ]) {
    assert.ok(builtinTitles.has(requiredTitle), `Missing required built-in snippet: ${requiredTitle}`);
  }

  // 6b. U4 Template Variable Resolution & Interpolation (including Go/Docker {{.Names}} preservation)
  const vmVars = snippetsMod.resolveTargetTemplateVars(
    { targetType: "qemu", node: "pve-01", vmid: 100, name: "k8s-cp-01" },
    {
      interfacesData: {
        available: true,
        interfaces: [
          { name: "lo", loopback: true, ipv4: ["127.0.0.1/8"], ipv6: ["::1/128"] },
          { name: "eth0", loopback: false, ipv4: ["192.168.10.100/24"], ipv6: ["fe80::1/64"] },
        ],
      },
    }
  );
  assert.deepEqual(vmVars, {
    vmid: "100",
    name: "k8s-cp-01",
    node: "pve-01",
    ip: "192.168.10.100",
  });

  const cfgFallbackVars = snippetsMod.resolveTargetTemplateVars(
    { targetType: "lxc", node: "pve-02", vmid: 201, name: "redis-cache" },
    {
      guestConfig: {
        net0: "name=eth0,bridge=prodnet,ip=10.20.0.51/24,gw=10.20.0.1",
      },
    }
  );
  assert.equal(cfgFallbackVars.ip, "10.20.0.51");

  const nodeVars = snippetsMod.resolveTargetTemplateVars(
    { targetType: "node", node: "pve-01" },
    { clusterStatus: [{ type: "node", name: "pve-01", ip: "192.168.10.11" }] }
  );
  assert.deepEqual(nodeVars, {
    vmid: "host",
    name: "pve-01",
    node: "pve-01",
    ip: "192.168.10.11",
  });

  const unknownVars = snippetsMod.resolveTargetTemplateVars(null);
  assert.deepEqual(unknownVars, {
    vmid: "unknown",
    name: "unknown",
    node: "unknown",
    ip: "unknown",
  });

  const rendered = snippetsMod.interpolateSnippetTemplate(
    'echo "{{ NAME }} ({{vmid}}) on {{node}} ip={{ ip }}" && docker ps --format "{{.Names}}\\t{{.Status}}"',
    vmVars
  );
  assert.equal(
    rendered,
    'echo "k8s-cp-01 (100) on pve-01 ip=192.168.10.100" && docker ps --format "{{.Names}}\\t{{.Status}}"'
  );

  const renderedUnknown = snippetsMod.interpolateSnippetTemplate("ping -c 1 {{ip}} # {{vmid}}", {});
  assert.equal(renderedUnknown, "ping -c 1 unknown # unknown");

  // 6c. U4 Snippet CRUD, Built-in Override/Reset & Settings Persistence
  const created = snippetsMod.createSnippet({
    title: "Check ZFS ARC",
    category: "Storage",
    description: "Inspect ARC hit ratio",
    command: "arc_summary | head -n 20",
    tags: "zfs, arc, memory",
  });
  assert.ok(created.id.startsWith("snip-"));
  assert.deepEqual(created.tags, ["zfs", "arc", "memory"]);
  assert.ok(snippetsMod.getAllSnippets().some((s) => s.id === created.id));

  const updated = snippetsMod.updateSnippet(created.id, {
    title: "Check ZFS ARC v2",
    category: "Storage",
    command: "cat /proc/spl/kstat/zfs/arcstats | head -n 15",
  });
  assert.equal(updated.title, "Check ZFS ARC v2");

  // Built-in edit & reset
  snippetsMod.updateSnippet("builtin-listening-ports", {
    title: "Check Listening Ports (Custom)",
    category: "Networking",
    command: "ss -tulpna",
  });
  assert.equal(
    snippetsMod.getAllSnippets().find((s) => s.id === "builtin-listening-ports")?.modified,
    true
  );
  snippetsMod.resetBuiltinSnippets();
  assert.equal(
    snippetsMod.getAllSnippets().find((s) => s.id === "builtin-listening-ports")?.modified,
    false
  );

  // Settings persistence (appendEnter & confirmBeforeEnter)
  assert.deepEqual(snippetsMod.loadSnippetSettings(), {
    appendEnter: true,
    confirmBeforeEnter: false,
  });
  snippetsMod.saveSnippetSettings({ confirmBeforeEnter: true });
  assert.deepEqual(snippetsMod.loadSnippetSettings(), {
    appendEnter: true,
    confirmBeforeEnter: true,
  });

  // 6d. U4 Export / Import JSON Validation & Roundtrip
  const exportedJson = snippetsMod.exportSnippetsJson({ includeBuiltins: false });
  const parsedExport = snippetsMod.parseAndValidateSnippetsImport(exportedJson);
  assert.equal(parsedExport.valid, true);
  assert.equal(parsedExport.snippets.length, 1);
  assert.equal(parsedExport.snippets[0].title, "Check ZFS ARC v2");

  assert.equal(snippetsMod.deleteSnippet(created.id), true);
  assert.ok(!snippetsMod.getAllSnippets().some((s) => s.id === created.id));

  const impRes = snippetsMod.importSnippetsJson(exportedJson, { mode: "merge" });
  assert.equal(impRes.importedCount, 1);
  assert.ok(snippetsMod.getAllSnippets().some((s) => s.title === "Check ZFS ARC v2"));

  // Validation error rejections
  assert.equal(snippetsMod.parseAndValidateSnippetsImport("not-json").valid, false);
  assert.equal(snippetsMod.parseAndValidateSnippetsImport("{}").valid, false);
  assert.equal(snippetsMod.parseAndValidateSnippetsImport('{"snippets":[]}').valid, false);
  assert.equal(
    snippetsMod.parseAndValidateSnippetsImport('{"snippets":[{"title":"No Cmd"}]}').valid,
    false
  );
  assert.equal(
    snippetsMod.validateSnippetInput({ title: "   ", command: "uptime" }).valid,
    false
  );

  // 6e. U3 Multi-Console Target Descriptors, Defaults, Broadcast Selection & PiP Clamping
  const mcNodes = [
    { node: "pve-01", status: "online" },
    { node: "pve-02", status: "online" },
  ];
  const mcGuests = [
    { id: "qemu/100", type: "qemu", vmid: 100, name: "k8s-cp-01", node: "pve-01", status: "running", template: 0 },
    { id: "qemu/9000", type: "qemu", vmid: 9000, name: "tmpl", node: "pve-01", status: "stopped", template: 1 },
    { id: "lxc/200", type: "lxc", vmid: 200, name: "edge-proxy", node: "pve-01", status: "running", template: 0 },
    { id: "lxc/201", type: "lxc", vmid: 201, name: "redis-cache", node: "pve-02", status: "running", template: 0 },
  ];

  const allTargets = consoleDockMod.listAvailableConsoleTargets({ nodes: mcNodes, guests: mcGuests });
  assert.ok(allTargets.some((t) => t.key === "node/pve-01"));
  assert.ok(allTargets.some((t) => t.key === "lxc/200"));
  assert.ok(allTargets.some((t) => t.key === "qemu-vnc/100"));
  assert.ok(allTargets.some((t) => t.key === "qemu-serial/100"));
  assert.ok(!allTargets.some((t) => t.vmid === 9000), "Templates must be excluded from console targets");

  const defaultGrid = consoleDockMod.pickDefaultGridTargets({ nodes: mcNodes, guests: mcGuests }, 4);
  assert.equal(defaultGrid.length, 4);
  assert.equal(new Set(defaultGrid).size, 4, "Default 2x2 grid must pick 4 distinct targets");

  // Broadcast selection logic
  const paneList = [
    { id: 0, checked: true, connected: true },
    { id: 1, checked: true, connected: true },
    { id: 2, checked: false, connected: true },
    { id: 3, checked: true, connected: false },
  ];
  assert.deepEqual(
    consoleDockMod.resolveBroadcastTargets(paneList, { broadcastEnabled: false, sourcePaneId: 0 }),
    []
  );
  assert.deepEqual(
    consoleDockMod
      .resolveBroadcastTargets(paneList, { broadcastEnabled: true, sourcePaneId: 0 })
      .map((p) => p.id),
    [1],
    "Typing in checked pane 0 must broadcast only to other checked & connected panes"
  );
  assert.deepEqual(
    consoleDockMod.resolveBroadcastTargets(paneList, { broadcastEnabled: true, sourcePaneId: 2 }),
    [],
    "Typing in unchecked pane 2 must NOT broadcast to other panes"
  );
  assert.deepEqual(
    consoleDockMod
      .resolveBroadcastTargets(paneList, { broadcastEnabled: true, sourcePaneId: null })
      .map((p) => p.id),
    [0, 1],
    "Snippet / Broadcast bar must target all checked & connected panes"
  );

  // PiP bounds clamping across desktop & 390x844 mobile
  const mobPip = consoleDockMod.clampPipBounds(
    { x: 900, y: 900, width: 600, height: 500 },
    { width: 390, height: 844 }
  );
  assert.ok(mobPip.x >= 0 && mobPip.x + mobPip.width <= 390, "PiP must stay inside 390px mobile width");
  assert.ok(mobPip.y >= 48 && mobPip.y + mobPip.height <= 844, "PiP must stay inside 844px mobile height");

  // Cross-protocol KeyboardEvent -> terminal input mapping
  assert.equal(consoleDockMod.keyboardEventToTerminalInput({ key: "Enter" }), "\r");
  assert.equal(consoleDockMod.keyboardEventToTerminalInput({ key: "Backspace" }), "\x7f");
  assert.equal(consoleDockMod.keyboardEventToTerminalInput({ key: "c", ctrlKey: true }), "\x03");
  assert.equal(consoleDockMod.keyboardEventToTerminalInput({ key: "Shift" }), null);
  assert.equal(consoleDockMod.keyboardEventToTerminalInput({ key: "a" }), "a");

  // 6f. Palette U3 & U4 commands (`grid`, `multiconsole`, `snippets`, `playbook`)
  const palGrid = paletteMod.parsePaletteCommand("grid 1x2", {});
  assert.equal(palGrid?.kind, "multiconsole");
  assert.equal(palGrid?.layout, "1x2");
  assert.equal(palGrid?.valid, true);

  const palMc = paletteMod.parsePaletteCommand("/multiconsole", {});
  assert.equal(palMc?.kind, "multiconsole");
  assert.equal(palMc?.layout, "2x2");
  assert.equal(palMc?.valid, true);

  const palBadGrid = paletteMod.parsePaletteCommand("grid 9x9", {});
  assert.equal(palBadGrid?.valid, false);

  const palSnip = paletteMod.parsePaletteCommand("snippets docker", {});
  assert.equal(palSnip?.kind, "snippets");
  assert.equal(palSnip?.query, "docker");
  assert.equal(palSnip?.valid, true);

  const palPlaybook = paletteMod.parsePaletteCommand("/playbook", {});
  assert.equal(palPlaybook?.kind, "snippets");
  assert.equal(palPlaybook?.valid, true);

  globalThis.localStorage.clear();
}

// ---------------------------------------------------------------------------
// 7. Wave 2 Stage W4 (U5 Advisor + U6 What-If Placement Simulator)
// ---------------------------------------------------------------------------
{
  const storageMap = new Map();
  globalThis.localStorage = {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => {
      storageMap.set(k, String(v));
    },
    removeItem: (k) => {
      storageMap.delete(k);
    },
    clear: () => {
      storageMap.clear();
    },
  };

  const advisorMod = await import("../web/js/lib/advisor.js");
  const whatIfMod = await import("../web/js/ui/what-if.js");

  const GIB = 1024 ** 3;
  const TIB = 1024 ** 4;
  const nowSecs = 1_770_000_000;

  // 7a. U5 Rule 1: Memory Overcommit Danger (>90% Warning, >100% Critical, ignores stopped & template)
  const overcommitNodes = [
    { node: "n-ok", maxmem: 100 * GIB, maxcpu: 32, status: "online" },
    { node: "n-warn", maxmem: 100 * GIB, maxcpu: 32, status: "online" },
    { node: "n-crit", maxmem: 100 * GIB, maxcpu: 32, status: "online" },
  ];
  const overcommitGuests = [
    { vmid: 100, type: "qemu", node: "n-ok", status: "running", template: 0, maxmem: 85 * GIB },
    { vmid: 101, type: "qemu", node: "n-ok", status: "stopped", template: 0, maxmem: 64 * GIB },
    { vmid: 102, type: "qemu", node: "n-ok", status: "running", template: 1, maxmem: 64 * GIB },
    { vmid: 200, type: "qemu", node: "n-warn", status: "running", template: 0, maxmem: 95 * GIB },
    { vmid: 300, type: "qemu", node: "n-crit", status: "running", template: 0, maxmem: 60 * GIB },
    { vmid: 301, type: "lxc", node: "n-crit", status: "running", template: 0, maxmem: 45 * GIB },
  ];
  const r1 = advisorMod.evaluateMemoryOvercommit(overcommitNodes, overcommitGuests);
  assert.equal(r1.length, 2);
  const fWarn = r1.find((f) => f.node === "n-warn");
  const fCrit = r1.find((f) => f.node === "n-crit");
  assert.equal(fWarn?.severity, "warning");
  assert.equal(fCrit?.severity, "critical");

  // 7b. U5 Rule 2: Unprotected Running Guests (jobs: all, vmid, pool, exclude, disabled + backedUpVmids)
  const backupGuests = [
    { vmid: 100, type: "qemu", name: "in-pool", node: "pve-01", status: "running", template: 0, pool: "prod" },
    { vmid: 101, type: "qemu", name: "in-list", node: "pve-01", status: "running", template: 0, pool: null },
    { vmid: 102, type: "qemu", name: "excluded", node: "pve-01", status: "running", template: 0, pool: "prod" },
    { vmid: 103, type: "qemu", name: "has-archive", node: "pve-02", status: "running", template: 0, pool: null },
    { vmid: 104, type: "lxc", name: "unprotected", node: "pve-02", status: "running", template: 0, pool: "staging" },
    { vmid: 105, type: "qemu", name: "stopped-vm", node: "pve-02", status: "stopped", template: 0, pool: null },
    { vmid: 9000, type: "qemu", name: "tmpl", node: "pve-01", status: "running", template: 1, pool: null },
  ];
  const backupJobs = [
    { id: "j1", enabled: 1, pool: "prod", exclude: "102" },
    { id: "j2", enabled: 1, node: "pve-01", vmid: "101" },
    { id: "j3", enabled: 0, all: 1 }, // disabled job must not protect anyone
  ];
  assert.equal(advisorMod.isGuestMatchedByBackupJob(backupGuests[0], backupJobs[0]), true);
  assert.equal(advisorMod.isGuestMatchedByBackupJob(backupGuests[2], backupJobs[0]), false);
  assert.equal(advisorMod.isGuestMatchedByBackupJob(backupGuests[4], backupJobs[2]), false);
  const r2 = advisorMod.evaluateUnprotectedGuests(backupGuests, backupJobs, [103]);
  assert.deepEqual(
    r2.map((f) => f.vmid).sort((a, b) => a - b),
    [102, 104]
  );

  // 7c. U5 Rule 3: Aged CoW Snapshots (>14d Warning, >30d Critical, ignores "current" and <=14d)
  const snapGuests = [
    { vmid: 100, type: "qemu", name: "k8s", node: "pve-01", status: "running", template: 0 },
  ];
  const snapDetails = [
    {
      id: "qemu/100",
      snapshots: [
        { name: "current", snaptime: nowSecs - 60 * 86400 },
        { name: "fresh-5d", snaptime: nowSecs - 5 * 86400 },
        { name: "aged-20d", snaptime: nowSecs - 20 * 86400 },
        { name: "ancient-45d", snaptime: nowSecs - 45 * 86400 },
      ],
    },
  ];
  const r3 = advisorMod.evaluateAgedSnapshots(snapGuests, snapDetails, nowSecs, 14);
  assert.equal(r3.length, 2);
  assert.equal(r3.find((f) => f.id.endsWith(":aged-20d"))?.severity, "warning");
  assert.equal(r3.find((f) => f.id.endsWith(":ancient-45d"))?.severity, "critical");

  // 7d. U5 Rule 4: QEMU Guest Agent Mismatch + 1-click snippet action
  assert.equal(advisorMod.isQemuAgentEnabledInConfig("1"), true);
  assert.equal(advisorMod.isQemuAgentEnabledInConfig("enabled=1,fstrim_cloned_disks=1"), true);
  assert.equal(advisorMod.isQemuAgentEnabledInConfig("1,fstrim_cloned_disks=1"), true);
  assert.equal(advisorMod.isQemuAgentEnabledInConfig("0"), false);
  assert.equal(advisorMod.isQemuAgentEnabledInConfig("enabled=0,type=virtio"), false);
  assert.equal(advisorMod.isQemuAgentEnabledInConfig(null), false);

  const agentGuests = [
    { vmid: 100, type: "qemu", name: "ok-vm", node: "pve-01", status: "running", template: 0 },
    { vmid: 102, type: "qemu", name: "broken-agent", node: "pve-02", status: "running", template: 0 },
    { vmid: 103, type: "qemu", name: "stopped-vm", node: "pve-02", status: "stopped", template: 0 },
    { vmid: 200, type: "lxc", name: "ct", node: "pve-01", status: "running", template: 0 },
  ];
  const agentDetails = [
    { id: "qemu/100", agent_config: "1", agent_available: true },
    { id: "qemu/102", agent_config: "1,fstrim_cloned_disks=1", agent_available: false },
    { id: "qemu/103", agent_config: "1", agent_available: false },
  ];
  const r4 = advisorMod.evaluateGuestAgentMismatch(agentGuests, agentDetails);
  assert.equal(r4.length, 1);
  assert.equal(r4[0].vmid, 102);
  assert.equal(r4[0].action.kind, "console-agent-snippet");
  assert.equal(r4[0].action.snippetId, "builtin-qemu-guest-agent");

  // 7e. U5 Rule 5: Storage Capacity (>85% Warn, >=95% Crit, shared dedup) + Enterprise Repo Nag
  const storList = [
    { id: "storage/pve-01/local", storage: "local", node: "pve-01", shared: 0, disk: 80 * GIB, maxdisk: 100 * GIB },
    { id: "storage/pve-01/pbs-backup", storage: "pbs-backup", node: "pve-01", shared: 1, disk: 21 * TIB, maxdisk: 24 * TIB },
    { id: "storage/pve-02/pbs-backup", storage: "pbs-backup", node: "pve-02", shared: 1, disk: 21 * TIB, maxdisk: 24 * TIB },
    { id: "storage/pve-02/full-local", storage: "full-local", node: "pve-02", shared: 0, disk: 96 * GIB, maxdisk: 100 * GIB },
  ];
  const aptList = [
    { node: "pve-01", pve_enterprise_enabled: true, ceph_enterprise_enabled: false, pve_no_subscription_enabled: false, subscription_status: "NotFound", subscription_active: false },
    { node: "pve-02", pve_enterprise_enabled: true, ceph_enterprise_enabled: false, pve_no_subscription_enabled: false, subscription_status: "Active", subscription_active: true },
    { node: "pve-03", pve_enterprise_enabled: false, ceph_enterprise_enabled: false, pve_no_subscription_enabled: false, subscription_status: "NotFound", subscription_active: false },
  ];
  const r5 = advisorMod.evaluateStorageAndRepoHealth(storList, aptList);
  const pbsFindings = r5.filter((f) => f.storage === "pbs-backup");
  assert.equal(pbsFindings.length, 1, "shared storage must be deduplicated");
  assert.deepEqual(pbsFindings[0].scopeNodes.sort(), ["pve-01", "pve-02"]);
  assert.equal(pbsFindings[0].severity, "warning");
  assert.equal(r5.find((f) => f.storage === "full-local")?.severity, "critical");
  assert.equal(r5.filter((f) => f.rule === "enterprise-repo-nag").length, 1);
  assert.equal(r5.find((f) => f.rule === "enterprise-repo-nag")?.node, "pve-01");
  assert.equal(r5.find((f) => f.rule === "apt-repo-info")?.severity, "info");

  // 7f. U5 Combined sorting & Dismiss / Snooze persistence & expiry
  const combined = advisorMod.evaluateClusterAdvisor({
    nodes: overcommitNodes,
    guests: overcommitGuests,
    storages: storList,
    advisorData: { backup_jobs: [], backed_up_vmids: [100, 200, 300, 301], guest_details: [], node_apt: aptList },
    nowUnixSecs: nowSecs,
  });
  assert.equal(combined[0].severity, "critical");
  assert.equal(combined[combined.length - 1].severity, "info");

  const baseNowMs = 1_770_000_000_000;
  advisorMod.snoozeFinding(combined[0].id, 3600_000, baseNowMs);
  advisorMod.dismissFinding(combined[1].id, baseNowMs);
  const d1 = advisorMod.loadAdvisorDismissals(baseNowMs + 1000);
  const vis1 = advisorMod.filterVisibleFindings(combined, d1, baseNowMs + 1000);
  assert.equal(vis1.suppressed.length, 2);
  assert.equal(vis1.active.length, combined.length - 2);
  // After snooze expires (2h later), snoozed item returns while dismissed item stays suppressed
  const d2 = advisorMod.loadAdvisorDismissals(baseNowMs + 7200_000);
  const vis2 = advisorMod.filterVisibleFindings(combined, d2, baseNowMs + 7200_000);
  assert.equal(vis2.suppressed.length, 1);
  assert.equal(vis2.suppressed[0].id, combined[1].id);
  advisorMod.restoreFinding(combined[1].id, baseNowMs + 7200_000);
  assert.equal(
    advisorMod.filterVisibleFindings(combined, advisorMod.loadAdvisorDismissals(baseNowMs + 7200_000)).suppressed.length,
    0
  );
  advisorMod.dismissFinding(combined[0].id, baseNowMs);
  advisorMod.clearAllAdvisorDismissals();
  assert.deepEqual(advisorMod.loadAdvisorDismissals(baseNowMs), {});

  const sumRes = advisorMod.summarizeFindings(combined);
  assert.equal(sumRes.total, combined.length);
  assert.equal(sumRes.highestSeverity, "critical");

  // 7g. U5 Palette command parsing (`advisor`, `health pve-01`, `doctor`)
  const palAdv = paletteMod.parsePaletteCommand("advisor", { nodes: [{ node: "pve-01" }] });
  assert.equal(palAdv?.kind, "advisor");
  assert.equal(palAdv?.valid, true);
  assert.equal(palAdv?.node, null);
  const palHealthNode = paletteMod.parsePaletteCommand("/health pve-01", { nodes: [{ node: "pve-01" }] });
  assert.equal(palHealthNode?.kind, "advisor");
  assert.equal(palHealthNode?.node, "pve-01");
  assert.equal(palHealthNode?.valid, true);
  const palBadNode = paletteMod.parsePaletteCommand("advisor bogus", { nodes: [{ node: "pve-01" }] });
  assert.equal(palBadNode?.valid, false);

  // 7h. U6 What-If Placement & Capacity Simulator math (Create, Mass-Clone N, Migrate, Best Fit, Warnings)
  const simNodes = [
    { node: "pve-01", status: "online", maxmem: 44 * GIB, maxcpu: 32 },
    { node: "pve-02", status: "online", maxmem: 128 * GIB, maxcpu: 32 },
  ];
  const simGuests = [
    { vmid: 100, type: "qemu", node: "pve-01", status: "running", template: 0, maxmem: 8 * GIB, maxcpu: 4 },
    { vmid: 101, type: "qemu", node: "pve-01", status: "running", template: 0, maxmem: 32 * GIB, maxcpu: 8 },
    { vmid: 200, type: "lxc", node: "pve-01", status: "running", template: 0, maxmem: 2 * GIB, maxcpu: 2 },
    { vmid: 102, type: "qemu", node: "pve-02", status: "running", template: 0, maxmem: 16 * GIB, maxcpu: 6 },
    { vmid: 201, type: "lxc", node: "pve-02", status: "running", template: 0, maxmem: 4 * GIB, maxcpu: 2 },
    { vmid: 202, type: "lxc", node: "pve-02", status: "running", template: 0, maxmem: 8 * GIB, maxcpu: 4 },
  ];
  const simStorages = [
    { storage: "local-nvme", node: "pve-01", shared: 0, disk: 710 * GIB, maxdisk: 2 * TIB },
    { storage: "local-nvme", node: "pve-02", shared: 0, disk: 710 * GIB, maxdisk: 2 * TIB },
    { storage: "tight-pool", node: "pve-02", shared: 0, disk: 920 * GIB, maxdisk: 1000 * GIB },
  ];

  // Create 2 GiB VM on pve-01 -> 44/44 = 100% (>90% warn), Best Fit must be pve-02
  const pCreateWarn = whatIfMod.computeWhatIfPlacement({
    mode: "create",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    targetNode: "pve-01",
    deltaMemBytes: 2 * GIB,
    deltaCores: 2,
    deltaDiskBytes: 32 * GIB,
    targetStorage: "local-nvme",
  });
  assert.equal(pCreateWarn.bestFitNode, "pve-02");
  assert.equal(pCreateWarn.warningLevel, "warn");
  assert.ok(Math.abs(pCreateWarn.selected.projectedMemPct - 100) < 0.01);

  // Create 4 GiB VM on pve-01 -> 46/44 = 104.5% (>100% critical), Best Fit stays pve-02
  const pCreateCrit = whatIfMod.computeWhatIfPlacement({
    mode: "create",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    targetNode: "pve-01",
    deltaMemBytes: 4 * GIB,
    deltaCores: 4,
    deltaDiskBytes: 64 * GIB,
    targetStorage: "local-nvme",
  });
  assert.equal(pCreateCrit.bestFitNode, "pve-02");
  assert.equal(pCreateCrit.warningLevel, "critical");
  assert.ok(pCreateCrit.selected.projectedMemPct > 100);

  // Switching targetNode to pve-02 clears warnings
  const pCreateOk = whatIfMod.computeWhatIfPlacement({
    mode: "create",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    targetNode: "pve-02",
    deltaMemBytes: 4 * GIB,
    deltaCores: 4,
    deltaDiskBytes: 64 * GIB,
    targetStorage: "local-nvme",
  });
  assert.equal(pCreateOk.bestFitNode, "pve-02");
  assert.equal(pCreateOk.warningLevel, "ok");

  // Mass-Clone N=10 x 16 GiB = 160 GiB exceeds both nodes -> bestFitNode null & critical
  const pMassOverflow = whatIfMod.computeWhatIfPlacement({
    mode: "mass-clone",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    targetNode: "pve-02",
    deltaMemBytes: 10 * 16 * GIB,
    deltaCores: 10 * 4,
    deltaDiskBytes: 10 * 64 * GIB,
    targetStorage: "local-nvme",
  });
  assert.equal(pMassOverflow.bestFitNode, null);
  assert.equal(pMassOverflow.warningLevel, "critical");

  // Target storage > 90% triggers warning even when node RAM is low
  const pStorWarn = whatIfMod.computeWhatIfPlacement({
    mode: "create",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    targetNode: "pve-02",
    deltaMemBytes: 2 * GIB,
    deltaCores: 2,
    deltaDiskBytes: 30 * GIB,
    targetStorage: "tight-pool",
  });
  assert.equal(pStorWarn.warningLevel, "warn");
  assert.equal(pStorWarn.selectedStorage.exceeds90, true);

  // Migrate mode excludes sourceNode from candidates and reports sourceRelief
  const pMigrate = whatIfMod.computeWhatIfPlacement({
    mode: "migrate",
    nodes: simNodes,
    guests: simGuests,
    storages: simStorages,
    sourceNode: "pve-01",
    targetNode: "pve-02",
    deltaMemBytes: 8 * GIB,
    deltaCores: 4,
    deltaDiskBytes: 64 * GIB,
    targetStorage: "local-nvme",
  });
  assert.equal(pMigrate.candidates.length, 1);
  assert.equal(pMigrate.candidates[0].node, "pve-02");
  assert.equal(pMigrate.bestFitNode, "pve-02");
  assert.ok(pMigrate.sourceRelief.afterMemPct < pMigrate.sourceRelief.beforeMemPct);

  globalThis.localStorage.clear();
}

// ---------------------------------------------------------------------------
// 8. Wave 2 Stage W5 (U8 PWA, Dynamic Canvas Favicon & UPID Notifications)
// ---------------------------------------------------------------------------
{
  globalThis.localStorage.clear();
  const pwaMod = await import("../web/js/ui/pwa-notify.js");
  const apiMod = await import("../web/js/lib/api.js");

  // 8a. Service Worker environment guard (HTTPS or localhost/127.0.0.1/::1 only)
  assert.equal(
    pwaMod.canRegisterServiceWorker({
      hasServiceWorker: true,
      isSecureContext: true,
      protocol: "https:",
      hostname: "pve.example.com",
    }),
    true
  );
  assert.equal(
    pwaMod.canRegisterServiceWorker({
      hasServiceWorker: true,
      isSecureContext: false,
      protocol: "http:",
      hostname: "127.0.0.1",
    }),
    true
  );
  assert.equal(
    pwaMod.canRegisterServiceWorker({
      hasServiceWorker: true,
      isSecureContext: false,
      protocol: "http:",
      hostname: "localhost",
    }),
    true
  );
  assert.equal(
    pwaMod.canRegisterServiceWorker({
      hasServiceWorker: true,
      isSecureContext: false,
      protocol: "http:",
      hostname: "192.168.10.11",
    }),
    false,
    "Insecure LAN HTTP must skip Service Worker registration cleanly"
  );
  assert.equal(
    pwaMod.canRegisterServiceWorker({
      hasServiceWorker: false,
      isSecureContext: true,
      protocol: "https:",
      hostname: "pve.example.com",
    }),
    false
  );

  // 8b. Static-only SW cache path allowlist & strict /api + /ws + /api/events exclusion
  for (const allowed of [
    "/css/base.css",
    "/js/main.js",
    "/js/ui/pwa-notify.js",
    "/vendor/xterm/xterm.js",
    "/vendor/novnc/core/rfb.js",
    "/icons/icon.svg",
  ]) {
    assert.equal(pwaMod.shouldSwCachePath(allowed), true, `expected static cacheable: ${allowed}`);
  }
  for (const denied of [
    "/",
    "/index.html",
    "/sw.js",
    "/manifest.webmanifest",
    "/api",
    "/api/meta",
    "/api/events",
    "/api/auth/login",
    "/api/auth/status",
    "/api/pve/cluster/resources",
    "/api2/json/version",
    "/ws",
    "/ws/node/pve-01/term",
    "/ws/qemu/pve-01/100/vnc",
  ]) {
    assert.equal(pwaMod.shouldSwCachePath(denied), false, `expected SW passthrough: ${denied}`);
  }
  assert.equal(pwaMod.shouldSwCachePath("/js/main.js", { method: "POST" }), false);
  assert.equal(pwaMod.shouldSwCachePath("/js/main.js", { sameOrigin: false }), false);
  assert.equal(
    pwaMod.shouldSwCachePath("/js/main.js", { accept: "text/event-stream" }),
    false
  );
  assert.equal(pwaMod.shouldSwCachePath("/js/main.js", { hasRange: true }), false);

  // Validate web/manifest.webmanifest, web/icons/icon.svg, and web/sw.js on disk
  const manifestRaw = fs.readFileSync(path.join(REPO_ROOT, "web", "manifest.webmanifest"), "utf8");
  const manifest = JSON.parse(manifestRaw);
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.start_url, "/");
  assert.ok(
    Array.isArray(manifest.icons) &&
      manifest.icons.some((i) => i.src === "/icons/icon.svg" && i.type === "image/svg+xml"),
    "manifest.webmanifest must reference /icons/icon.svg as image/svg+xml"
  );
  const iconSvg = fs.readFileSync(path.join(REPO_ROOT, "web", "icons", "icon.svg"), "utf8");
  assert.ok(iconSvg.includes("<svg") && iconSvg.includes("</svg>"));
  const swSrc = fs.readFileSync(path.join(REPO_ROOT, "web", "sw.js"), "utf8");
  assert.ok(swSrc.includes('"/css/"') && swSrc.includes('"/js/"') && swSrc.includes('"/vendor/"') && swSrc.includes('"/icons/"'));
  assert.ok(swSrc.includes('"/api/"') && swSrc.includes('"/ws/"') && swSrc.includes("text/event-stream"));

  // 8c. Dynamic Status Favicon state derivation (idle, green, amber pulsing, red priority)
  assert.deepEqual(
    pwaMod.deriveFaviconStatus({ authenticated: false, sseState: "idle" }),
    { status: "idle", pulse: false, reason: "unauthenticated" }
  );
  assert.deepEqual(
    pwaMod.deriveFaviconStatus({
      authenticated: true,
      sseState: "live",
      connected: true,
      runningTaskCount: 0,
      advisorSummary: { critical: 0, warning: 0, info: 1 },
    }),
    { status: "green", pulse: false, reason: "healthy" }
  );
  const amberTask = pwaMod.deriveFaviconStatus({
    authenticated: true,
    sseState: "live",
    connected: true,
    runningTaskCount: 1,
    advisorSummary: { critical: 0, warning: 0 },
  });
  assert.equal(amberTask.status, "amber");
  assert.equal(amberTask.pulse, true);
  const amberWarn = pwaMod.deriveFaviconStatus({
    authenticated: true,
    sseState: "live",
    connected: true,
    runningTaskCount: 0,
    advisorSummary: { critical: 0, warning: 2 },
  });
  assert.equal(amberWarn.status, "amber");
  assert.equal(amberWarn.pulse, true);
  const redSse = pwaMod.deriveFaviconStatus({
    authenticated: true,
    sseState: "reconnecting",
    connected: false,
    runningTaskCount: 1,
    advisorSummary: { critical: 0, warning: 2 },
  });
  assert.equal(redSse.status, "red");
  assert.equal(redSse.pulse, false);
  const redCrit = pwaMod.deriveFaviconStatus({
    authenticated: true,
    sseState: "live",
    connected: true,
    runningTaskCount: 1,
    advisorSummary: { critical: 1, warning: 3 },
  });
  assert.equal(redCrit.status, "red");
  assert.equal(redCrit.reason, "advisor-critical");

  // 8d. UPID parsing, extraction, secret scrubbing & notification formatting
  const upid = "UPID:pve-01:0001C9F0:004F3A00:6789ABCD:vzdump:100:root@pam:";
  const parsedUpid = pwaMod.parseUpid(upid);
  assert.equal(parsedUpid.node, "pve-01");
  assert.equal(parsedUpid.type, "vzdump");
  assert.equal(parsedUpid.id, "100");
  assert.deepEqual(apiMod.extractUpidsFromPayload({ data: upid }), [upid]);
  assert.deepEqual(apiMod.extractUpidsFromPayload({ data: { upid } }), [upid]);
  assert.deepEqual(apiMod.extractUpidsFromPayload({ data: { upids: [upid, upid] } }), [upid]);

  const scrubbed = pwaMod.sanitizeNotificationText(
    "Error PVEAPIToken=root@pam!p=SuperSecret123 PVEAuthCookie=PVE:root@pam:abc password=MyPass cipassword=CloudPass PVEVNC:secret"
  );
  assert.ok(!scrubbed.includes("SuperSecret123"));
  assert.ok(!scrubbed.includes("MyPass"));
  assert.ok(!scrubbed.includes("CloudPass"));
  assert.ok(!scrubbed.includes("PVEVNC:secret"));

  const okFmt = pwaMod.formatTaskNotification({
    upid,
    node: "pve-01",
    type: "vzdump",
    id: "100",
    starttime: 1000,
    endtime: 1012,
    status: "OK",
  });
  assert.ok(okFmt.title.includes("Backup") && okFmt.title.includes("Completed"));
  assert.ok(okFmt.body.includes("100") && okFmt.body.includes("pve-01") && okFmt.body.includes("12s"));
  assert.equal(okFmt.variant, "ok");

  const warnFmt = pwaMod.formatTaskNotification({
    upid,
    node: "pve-01",
    type: "qmigrate",
    id: "100",
    status: "WARNINGS: aborted by user",
  });
  assert.equal(warnFmt.variant, "warn");
  assert.ok(warnFmt.title.includes("Migration"));

  const errFmt = pwaMod.formatTaskNotification({
    upid,
    node: "pve-02",
    type: "download",
    id: "local",
    status: "checksum mismatch password=LeakMeNot",
  });
  assert.equal(errFmt.variant, "err");
  assert.ok(!errFmt.body.includes("LeakMeNot"));

  // 8e. Opt-in persistence & background UPID notification state machine
  assert.equal(pwaMod.loadNotifyOptIn(), false);
  pwaMod.saveNotifyOptIn(true);
  assert.equal(pwaMod.loadNotifyOptIn(), true);
  pwaMod.saveNotifyOptIn(false);
  assert.equal(pwaMod.loadNotifyOptIn(), false);

  let enabledFlag = true;
  const firedTasks = [];
  const tracker = pwaMod.createTaskNotificationTracker({
    isEnabled: () => enabledFlag,
    onNotify: (t) => firedTasks.push(t),
  });

  const histUpid = "UPID:pve-01:00000001:00000001:67890001:vzdump:101:root@pam:";
  const runUpid = "UPID:pve-01:00000002:00000002:67890002:vzdump:100:root@pam:";
  const fastUpid = "UPID:pve-01:00000003:00000003:67890003:qmigrate:102:root@pam:";

  // Initial snapshot with 1 historical finished task and 1 running task -> 0 startup spam
  tracker.processTasks([
    { upid: histUpid, node: "pve-01", type: "vzdump", id: "101", endtime: 1000, status: "OK" },
    { upid: runUpid, node: "pve-01", type: "vzdump", id: "100", endtime: null, status: "" },
  ]);
  assert.equal(firedTasks.length, 0, "Pre-existing finished tasks must never spam on boot");

  // Running task transitions to finished -> 1 notification; repeated ticks -> still 1 (dedup)
  tracker.processTasks([
    { upid: histUpid, node: "pve-01", type: "vzdump", id: "101", endtime: 1000, status: "OK" },
    { upid: runUpid, node: "pve-01", type: "vzdump", id: "100", endtime: 1050, status: "OK" },
  ]);
  tracker.processTasks([
    { upid: runUpid, node: "pve-01", type: "vzdump", id: "100", endtime: 1050, status: "OK" },
  ]);
  assert.equal(firedTasks.length, 1);
  assert.equal(firedTasks[0].upid, runUpid);

  // User-initiated sub-second task already finished in SSE diff -> notifies once immediately
  const fastTask = { upid: fastUpid, node: "pve-01", type: "qmigrate", id: "102", endtime: 1060, status: "OK" };
  tracker.trackUserUpid(fastUpid, [fastTask]);
  tracker.processTasks([fastTask]);
  assert.equal(firedTasks.length, 2);
  assert.equal(firedTasks[1].upid, fastUpid);

  // When muted (enabledFlag=false), completed tasks do not fire and do not retroactively fire on re-enable
  enabledFlag = false;
  const mutedUpid = "UPID:pve-01:00000004:00000004:67890004:vzdump:103:root@pam:";
  const mutedTask = { upid: mutedUpid, node: "pve-01", type: "vzdump", id: "103", endtime: 1070, status: "OK" };
  tracker.trackUserUpid(mutedUpid, [mutedTask]);
  assert.equal(firedTasks.length, 2);
  enabledFlag = true;
  tracker.snapshotSettledOnEnable([mutedTask]);
  tracker.processTasks([mutedTask]);
  assert.equal(firedTasks.length, 2, "Re-enabling notifications must not retroactively fire muted tasks");

  globalThis.localStorage.clear();
}

// ---------------------------------------------------------------------------
// 9. Wave 2 Stage W6: Memory/Leak Cleanup & Diagnostics Unit Tests
// ---------------------------------------------------------------------------
{
  const advisorMod = await import("../web/js/lib/advisor.js");

  // 9a. RRD Chart cleanup & detached-canvas guard (prevents ResizeObserver/window/syncGroup leaks)
  const fakeWinListeners = new Map();
  const prevWin = globalThis.window;
  const prevRo = globalThis.ResizeObserver;
  let activeFakeRos = 0;

  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(type, fn) {
      if (!fakeWinListeners.has(type)) fakeWinListeners.set(type, new Set());
      fakeWinListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      fakeWinListeners.get(type)?.delete(fn);
    },
    dispatchEvent() {},
  };
  globalThis.ResizeObserver = class FakeRO {
    constructor() {
      this._connected = false;
    }
    observe() {
      if (!this._connected) {
        this._connected = true;
        activeFakeRos += 1;
      }
    }
    disconnect() {
      if (this._connected) {
        this._connected = false;
        activeFakeRos -= 1;
      }
    }
  };

  function makeFakeCanvas(connected = true) {
    const cListeners = new Map();
    const ctx = {
      setTransform() {},
      clearRect() {},
      fillText() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      stroke() {},
      closePath() {},
      fill() {},
      fillRect() {},
      strokeRect() {},
      arc() {},
      setLineDash() {},
      measureText: (s) => ({ width: String(s || "").length * 6 }),
    };
    return {
      isConnected: connected,
      dataset: {},
      width: 300,
      height: 160,
      clientWidth: 300,
      clientHeight: 160,
      parentElement: null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 300, height: 160 }),
      getContext: () => ctx,
      addEventListener(t, fn) {
        cListeners.set(t, fn);
      },
      removeEventListener(t) {
        cListeners.delete(t);
      },
    };
  }

  try {
    const detachedCanvas = makeFakeCanvas(false);
    chartsMod.renderRrdChart(
      detachedCanvas,
      [{ time: 1000, cpu: 0.25 }],
      [{ key: "cpu", label: "CPU" }],
      { unit: "pct", syncGroup: "w6-test-sync" }
    );
    assert.equal(activeFakeRos, 0, "Detached canvas must not attach ResizeObserver");
    assert.equal(chartsMod.getChartDiagnostics().activeRrdCharts, 0);
    assert.equal(chartsMod.getChartDiagnostics().syncSubscriberCount, 0);

    const liveCanvas = makeFakeCanvas(true);
    chartsMod.renderRrdChart(
      liveCanvas,
      [{ time: 1000, cpu: 0.25 }, { time: 1060, cpu: 0.45 }],
      [{ key: "cpu", label: "CPU" }],
      { unit: "pct", syncGroup: "w6-test-sync" }
    );
    assert.equal(activeFakeRos, 1);
    assert.equal(chartsMod.getChartDiagnostics().activeRrdCharts, 1);
    assert.equal(chartsMod.getChartDiagnostics().syncSubscriberCount, 1);
    assert.equal(fakeWinListeners.get("pve-theme-change")?.size, 1);
    assert.equal(fakeWinListeners.get("blur")?.size, 1);

    chartsMod.destroyRrdChart(liveCanvas);
    assert.equal(activeFakeRos, 0, "destroyRrdChart must disconnect ResizeObserver");
    assert.equal(chartsMod.getChartDiagnostics().activeRrdCharts, 0);
    assert.equal(chartsMod.getChartDiagnostics().syncSubscriberCount, 0);
    assert.equal(fakeWinListeners.get("pve-theme-change")?.size, 0);
    assert.equal(fakeWinListeners.get("blur")?.size, 0);
  } finally {
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    if (prevRo === undefined) delete globalThis.ResizeObserver;
    else globalThis.ResizeObserver = prevRo;
  }

  // 9b. Store, Advisor & ConsoleDock diagnostics
  const stDiag = storeMod.getStoreDiagnostics();
  assert.equal(typeof stDiag.subscriberCount, "number");
  assert.equal(stDiag.hasEventSource, false);

  advisorMod.initAdvisorController();
  assert.equal(advisorMod.getAdvisorDiagnostics().hasPollTimer, true);
  assert.equal(advisorMod.getAdvisorDiagnostics().hasStoreSub, true);
  advisorMod.stopAdvisorController();
  assert.equal(advisorMod.getAdvisorDiagnostics().hasPollTimer, false);
  assert.equal(advisorMod.getAdvisorDiagnostics().hasStoreSub, false);

  const dockDiag = consoleDockMod.getConsoleDockDiagnostics();
  assert.equal(dockDiag.hasPip, false);
  assert.equal(dockDiag.pipSubscriberCount, 0);
}

// ---------------------------------------------------------------------------
// 10. Wave 3 Stage W3-1: Basalt 3D Prism Matrix Math, Hit-Testing & Lifecycle
// ---------------------------------------------------------------------------
{
  const prismMod = await import("../web/js/ui/prism-3d.js");

  // 10a. Constants, camera clamping (360 deg yaw wrap, pitch/zoom bounds) & 3D projection
  assert.equal(prismMod.DECAY, 0.85);
  assert.equal(prismMod.METRIC_MODES.length, 4);
  assert.deepEqual(
    prismMod.METRIC_MODES.map((m) => m.id),
    ["allocated", "cpu", "memory", "io"]
  );

  const cam = prismMod.clampCamera({ yaw: Math.PI * 3.5, pitch: 9.0, zoom: 99 });
  assert.ok(cam.yaw >= -Math.PI && cam.yaw <= Math.PI, "yaw must wrap into [-pi, pi]");
  assert.ok(cam.pitch <= 1.38 && cam.pitch >= 0.22, "pitch must clamp cleanly");
  assert.ok(cam.zoom <= 2.8 && cam.zoom >= 0.42, "zoom must clamp cleanly");

  const defaultCam = prismMod.createDefaultCamera();
  const vp = { width: 1000, height: 600 };
  const pFloor = prismMod.projectPoint3D({ x: 0, y: 0, z: 0 }, defaultCam, vp);
  const pTop = prismMod.projectPoint3D({ x: 0, y: 100, z: 0 }, defaultCam, vp);
  assert.equal(pFloor.visible, true);
  assert.equal(pTop.visible, true);
  assert.ok(pTop.y < pFloor.y, "+Y prism height must project higher (smaller screenY) than deck y=0");

  // 10b. Geometry & Basalt Matrix Scene Layout (Hex QEMU, Oct LXC, Wide Storage)
  const hexPoly = prismMod.generatePolygonXZ(0, 0, 20, 6);
  const octPoly = prismMod.generatePolygonXZ(0, 0, 20, 8);
  assert.equal(hexPoly.length, 6);
  assert.equal(octPoly.length, 8);

  const sampleNodes = [
    { id: "node/pve-01", type: "node", node: "pve-01", status: "online", cpu: 0.25, maxcpu: 32, mem: 20e9, maxmem: 44e9 },
    { id: "node/pve-02", type: "node", node: "pve-02", status: "online", cpu: 0.18, maxcpu: 32, mem: 48e9, maxmem: 128e9 },
  ];
  const sampleGuests = [
    {
      id: "qemu/100",
      type: "qemu",
      vmid: 100,
      name: "k8s-cp-01",
      node: "pve-01",
      status: "running",
      cpu: 0.72,
      maxcpu: 8,
      mem: 12e9,
      maxmem: 16e9,
      diskread: 25e6,
      diskwrite: 15e6,
      netin: 40e6,
      netout: 20e6,
    },
    {
      id: "lxc/200",
      type: "lxc",
      vmid: 200,
      name: "edge-proxy",
      node: "pve-01",
      status: "running",
      cpu: 0.12,
      maxcpu: 2,
      mem: 1e9,
      maxmem: 2e9,
      diskread: 1e6,
      diskwrite: 1e6,
      netin: 5e6,
      netout: 4e6,
    },
    {
      id: "qemu/103",
      type: "qemu",
      vmid: 103,
      name: "ci-runner-01",
      node: "pve-02",
      status: "stopped",
      cpu: 0,
      maxcpu: 4,
      mem: 0,
      maxmem: 8e9,
      diskread: 0,
      diskwrite: 0,
      netin: 0,
      netout: 0,
    },
  ];
  const sampleStorages = [
    { id: "storage/pve-01/pbs-backup", type: "storage", node: "pve-01", storage: "pbs-backup", plugintype: "pbs", content: "backup", shared: 1, disk: 21e12, maxdisk: 24e12, status: "available" },
    { id: "storage/pve-02/local-nvme", type: "storage", node: "pve-02", storage: "local-nvme", plugintype: "zfspool", content: "images,rootdir", shared: 0, disk: 700e9, maxdisk: 2000e9, status: "available" },
  ];

  const clusterScene = prismMod.buildBasaltMatrixScene({
    nodes: sampleNodes,
    guests: sampleGuests,
    storages: sampleStorages,
    metricMode: "cpu",
  });
  assert.equal(clusterScene.islands.length, 2);
  assert.equal(clusterScene.prisms.length, 5);
  assert.equal(clusterScene.prismsById.get("qemu/100").sides, 6, "QEMU VM must be hexagonal prism");
  assert.equal(clusterScene.prismsById.get("lxc/200").sides, 8, "LXC CT must be octagonal prism");
  assert.equal(clusterScene.prismsById.get("storage/pve-01/pbs-backup").sides, 6);
  assert.equal(clusterScene.prismsById.get("qemu/100").draggable, true);

  const singleNodeScene = prismMod.buildBasaltMatrixScene({
    nodes: sampleNodes,
    guests: sampleGuests,
    storages: sampleStorages,
    metricMode: "allocated",
    scopeNode: "pve-01",
  });
  assert.equal(singleNodeScene.islands.length, 1);
  assert.equal(singleNodeScene.islands[0].node, "pve-01");
  assert.equal(singleNodeScene.prismsById.get("qemu/100").draggable, false, "Single-node scene disables cross-node drag");

  // 10c. Metric heights across all 4 modes
  const mCpuRun = prismMod.computePrismMetric(sampleGuests[0], "cpu");
  const mCpuStop = prismMod.computePrismMetric(sampleGuests[2], "cpu");
  const mMemRun = prismMod.computePrismMetric(sampleGuests[0], "memory");
  const mIoRun = prismMod.computePrismMetric(sampleGuests[0], "io", { maxClusterIoBps: 100e6 });
  const mAllocStop = prismMod.computePrismMetric(sampleGuests[2], "allocated", { nodeMaxMem: 32e9, nodeMaxCpu: 16 });
  assert.ok(mCpuRun.targetHeight > mCpuStop.targetHeight, "Running high-CPU VM must be taller than stopped VM in cpu mode");
  assert.ok(mMemRun.normalized > 0.7, "Memory pressure reflects 12/16 GiB");
  assert.ok(mIoRun.normalized > 0.9, "High I/O VM reflects strong I/O heatmap ratio");
  assert.ok(mAllocStop.targetHeight > mCpuStop.targetHeight, "Stopped VM shows allocated footprint in allocated mode");

  // 10d. Physics spring convergence, exact DECAY = 0.85 luminescence decay & dirty-threshold sleep
  const anim = { currentHeight: 20, velocity: 0, targetHeight: 100, glow: 1.0 };
  const activeStep1 = prismMod.stepPrismPhysics(anim, 1);
  assert.equal(activeStep1, true);
  assert.ok(Math.abs(anim.glow - 0.85) < 1e-9, `Expected exact DECAY=0.85 on frame 1, got ${anim.glow}`);
  assert.ok(anim.currentHeight > 20, "Spring must advance height toward target");

  for (let i = 0; i < 120; i++) {
    prismMod.stepPrismPhysics(anim, 1);
  }
  assert.equal(anim.glow, 0, "Luminescence glow must decay below SLEEP_EPSILON and snap to 0");
  assert.equal(anim.currentHeight, 100, "Spring height must converge exactly to targetHeight");
  assert.equal(
    prismMod.shouldSceneSleep({ prismsSettled: true, activeArcCount: 0, autoRotate: false, isDragging: false, dirty: false }),
    true
  );
  assert.equal(
    prismMod.shouldSceneSleep({ prismsSettled: true, activeArcCount: 1, autoRotate: false, isDragging: false, dirty: false }),
    false
  );

  // 10e. 2D-to-3D Hit-Testing (front-to-back occlusion & target node island drop)
  const backPrism = {
    id: "qemu/101",
    depth: 500,
    visible: true,
    topPoly: [{ x: 100, y: 100 }, { x: 160, y: 100 }, { x: 160, y: 160 }, { x: 100, y: 160 }],
    sidePolys: [],
  };
  const frontPrism = {
    id: "qemu/100",
    depth: 420,
    visible: true,
    topPoly: [{ x: 120, y: 120 }, { x: 180, y: 120 }, { x: 180, y: 180 }, { x: 120, y: 180 }],
    sidePolys: [],
  };
  assert.equal(prismMod.hitTestPrismAtPoint(140, 140, [backPrism, frontPrism])?.id, "qemu/100");
  assert.equal(prismMod.hitTestPrismAtPoint(105, 105, [backPrism, frontPrism])?.id, "qemu/101");
  assert.equal(prismMod.hitTestPrismAtPoint(10, 10, [backPrism, frontPrism]), null);

  const hitIsl = prismMod.hitTestNodeIslandAtPoint(320, 220, [
    { node: "pve-01", depth: 450, visible: true, deckPoly: [{ x: 50, y: 150 }, { x: 200, y: 150 }, { x: 200, y: 300 }, { x: 50, y: 300 }], skirtPolys: [] },
    { node: "pve-02", depth: 450, visible: true, deckPoly: [{ x: 250, y: 150 }, { x: 420, y: 150 }, { x: 420, y: 300 }, { x: 250, y: 300 }], skirtPolys: [] },
  ]);
  assert.equal(hitIsl?.node, "pve-02");

  // 10f. 3D Parabolic Particle Energy Arcs & UPID task extraction
  const arcMid = prismMod.sampleParabolicArc3D({ x: 0, y: 40, z: 0 }, { x: 200, y: 40, z: 0 }, 0.5, 100);
  assert.equal(arcMid.x, 100);
  assert.equal(arcMid.y, 140, "Parabolic apex at t=0.5 must lift by apexLift");

  const extractedArcs = prismMod.extractTaskEnergyArcs({
    tasks: [
      { upid: "UPID:pve-01:1:1:1:vzdump:100:root@pam:", node: "pve-01", type: "vzdump", id: "100", endtime: null, starttime: 1000 },
      { upid: "UPID:pve-01:2:2:2:qmigrate:100:root@pam:", node: "pve-01", type: "qmigrate", id: "100", endtime: null, starttime: 1000 },
      { upid: "UPID:pve-01:3:3:3:zfssync:200-0:root@pam:", node: "pve-01", type: "zfssync", id: "200-0", endtime: 1002, starttime: 1000 },
    ],
    prismsById: clusterScene.prismsById,
    islandsByNode: clusterScene.islandsByNode,
    nowSec: 1005,
  });
  assert.equal(extractedArcs.length, 3);
  assert.ok(extractedArcs.some((a) => a.kind === "backup" && a.targetPrismId === "storage/pve-01/pbs-backup"));
  assert.ok(extractedArcs.some((a) => a.kind === "migration" && a.targetNode === "pve-02"));
  assert.ok(extractedArcs.some((a) => a.kind === "replication" && a.sourcePrismId === "lxc/200" && a.targetNode === "pve-02"));

  // 10g. Ctrl+K Command Palette commands: 3d, matrix, matrix pve-01, unknown node error
  const pal3d = paletteMod.parsePaletteCommand("3d", { nodes: sampleNodes });
  assert.equal(pal3d.kind, "nav");
  assert.equal(pal3d.resourceId, "datacenter");
  assert.equal(pal3d.tab, "matrix");
  assert.equal(pal3d.valid, true);

  const palMatrix = paletteMod.parsePaletteCommand("/matrix", { nodes: sampleNodes });
  assert.equal(palMatrix.resourceId, "datacenter");
  assert.equal(palMatrix.tab, "matrix");

  const palNode3d = paletteMod.parsePaletteCommand("matrix pve-01", { nodes: sampleNodes });
  assert.equal(palNode3d.resourceId, "node/pve-01");
  assert.equal(palNode3d.tab, "summary");
  assert.equal(palNode3d.openNode3d, true);
  assert.equal(palNode3d.valid, true);

  const palBadNode = paletteMod.parsePaletteCommand("3d ghost-99", { nodes: sampleNodes });
  assert.equal(palBadNode.valid, false);

  // 10h. Strict Lifecycle Diagnostics (mount -> visibilitychange pause -> resume -> destroy)
  const idleDiag = prismMod.getPrism3dDiagnostics();
  assert.equal(idleDiag.activeInstances, 0);
  assert.equal(idleDiag.rafActive, false);

  const prevDoc = globalThis.document;
  const prevWin2 = globalThis.window;
  const prevRo2 = globalThis.ResizeObserver;
  const prevRaf = globalThis.requestAnimationFrame;
  const prevCancelRaf = globalThis.cancelAnimationFrame;
  const prevNodeCtor = globalThis.Node;

  class FakeDomNode {}
  globalThis.Node = FakeDomNode;

  const docListeners = new Map();
  const winListeners = new Map();
  let nextRafHandle = 1;
  const activeRafHandles = new Set();
  let roCount = 0;

  function makeStubEl(tag) {
    const elListeners = new Map();
    const ctxStub = {
      setTransform() {},
      createLinearGradient: () => ({ addColorStop() {} }),
      createRadialGradient: () => ({ addColorStop() {} }),
      fillRect() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      closePath() {},
      stroke() {},
      fill() {},
      arc() {},
      rect() {},
      roundRect() {},
      save() {},
      restore() {},
      setLineDash() {},
      quadraticCurveTo() {},
      fillText() {},
      measureText: (s) => ({ width: String(s || "").length * 6 }),
    };
    const node = Object.assign(new FakeDomNode(), {
      tagName: String(tag || "div").toUpperCase(),
      className: "",
      textContent: "",
      hidden: false,
      disabled: false,
      isConnected: true,
      dataset: {},
      style: {},
      children: [],
      childNodes: [],
      clientWidth: 800,
      clientHeight: 500,
      offsetWidth: 220,
      offsetHeight: 110,
      width: 800,
      height: 500,
      parentNode: null,
      get firstChild() {
        return this.childNodes[0] || null;
      },
      appendChild(ch) {
        if (ch && typeof ch === "object") {
          ch.parentNode = this;
          this.children.push(ch);
          this.childNodes.push(ch);
        }
        return ch;
      },
      append(...items) {
        for (const it of items) {
          if (it) this.appendChild(it);
        }
      },
      removeChild(ch) {
        const i = this.childNodes.indexOf(ch);
        if (i >= 0) this.childNodes.splice(i, 1);
        const j = this.children.indexOf(ch);
        if (j >= 0) this.children.splice(j, 1);
      },
      setAttribute() {},
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 500 }),
      getContext: () => ctxStub,
      addEventListener(t, fn) {
        elListeners.set(t, fn);
      },
      removeEventListener(t) {
        elListeners.delete(t);
      },
    });
    return node;
  }

  globalThis.document = {
    hidden: false,
    documentElement: { dataset: { theme: "dark" } },
    createElement: (tag) => makeStubEl(tag),
    createTextNode: (t) => Object.assign(new FakeDomNode(), { textContent: String(t) }),
    addEventListener(t, fn) {
      if (!docListeners.has(t)) docListeners.set(t, new Set());
      docListeners.get(t).add(fn);
    },
    removeEventListener(t, fn) {
      docListeners.get(t)?.delete(fn);
    },
  };
  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(t, fn) {
      if (!winListeners.has(t)) winListeners.set(t, new Set());
      winListeners.get(t).add(fn);
    },
    removeEventListener(t, fn) {
      winListeners.get(t)?.delete(fn);
    },
  };
  globalThis.ResizeObserver = class StubRo {
    observe() {
      roCount += 1;
    }
    disconnect() {
      roCount -= 1;
    }
  };
  globalThis.requestAnimationFrame = () => {
    const id = nextRafHandle++;
    activeRafHandles.add(id);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    activeRafHandles.delete(id);
  };

  try {
    const view = prismMod.createPrism3dView({ scope: "cluster" });
    assert.equal(prismMod.getPrism3dDiagnostics().activeInstances, 1);
    assert.equal(prismMod.getPrism3dDiagnostics().rafActive, true);
    assert.equal(activeRafHandles.size, 1);
    assert.equal(roCount, 1);

    // document.hidden = true must immediately cancelAnimationFrame & pause RAF
    globalThis.document.hidden = true;
    for (const fn of docListeners.get("visibilitychange") || []) fn();
    assert.equal(prismMod.getPrism3dDiagnostics().rafActive, false);
    assert.equal(activeRafHandles.size, 0);
    assert.equal(view.getDiagnostics().hiddenPaused, true);

    // Returning visible must resume cleanly
    globalThis.document.hidden = false;
    for (const fn of docListeners.get("visibilitychange") || []) fn();
    assert.equal(prismMod.getPrism3dDiagnostics().rafActive, true);
    assert.equal(activeRafHandles.size, 1);
    assert.equal(view.getDiagnostics().hiddenPaused, false);

    // destroy() must cancel RAF, disconnect RO, and remove all document/window listeners
    view.destroy();
    assert.equal(prismMod.getPrism3dDiagnostics().activeInstances, 0);
    assert.equal(prismMod.getPrism3dDiagnostics().rafActive, false);
    assert.equal(activeRafHandles.size, 0);
    assert.equal(roCount, 0);
    assert.equal(docListeners.get("visibilitychange")?.size || 0, 0);
    assert.equal(winListeners.get("pve-theme-change")?.size || 0, 0);
    assert.equal(winListeners.get("blur")?.size || 0, 0);
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    if (prevWin2 === undefined) delete globalThis.window;
    else globalThis.window = prevWin2;
    if (prevRo2 === undefined) delete globalThis.ResizeObserver;
    else globalThis.ResizeObserver = prevRo2;
    if (prevRaf === undefined) delete globalThis.requestAnimationFrame;
    else globalThis.requestAnimationFrame = prevRaf;
    if (prevCancelRaf === undefined) delete globalThis.cancelAnimationFrame;
    else globalThis.cancelAnimationFrame = prevCancelRaf;
    if (prevNodeCtor === undefined) delete globalThis.Node;
    else globalThis.Node = prevNodeCtor;
  }
}

// =============================================================================
// 11. Wave 3 Stage W3-2: Multi-Cluster Fleet Switcher, Galaxy Aggregation &
//     Multi-Archipelago 3D Scene Unit Tests
// =============================================================================
{
  const fleetMod = await import("../web/js/ui/fleet-switcher.js");
  const prismMod = await import("../web/js/ui/prism-3d.js");
  const paletteMod = await import("../web/js/ui/palette.js");

  // 11a. Cluster profile input validation (valid, bad id, bad urls, bad token, zero secret leak)
  const okProfile = fleetMod.validateClusterProfileInput({
    id: "dr-tokyo-01",
    name: "Tokyo DR Site",
    pveUrls: "https://10.90.0.11:8006, https://10.90.0.12:8006",
    token: "root@pam!dr=11112222-3333-4444-5555-666677778888",
    insecure: true,
  });
  assert.equal(okProfile.valid, true);
  assert.equal(okProfile.payload.id, "dr-tokyo-01");
  assert.equal(okProfile.payload.pve_urls.length, 2);

  const badProfile = fleetMod.validateClusterProfileInput({
    id: "../bad-id",
    name: "Bad",
    pveUrls: "ftp://not-http.local:8006",
    token: "malformed-secret-value-9999",
  });
  assert.equal(badProfile.valid, false);
  assert.ok(badProfile.errors.length >= 3);
  assert.ok(
    !badProfile.errors.join(" ").includes("malformed-secret-value-9999"),
    "Validation errors must never echo raw token secrets"
  );

  // 11b. Fleet Galaxy multi-cluster aggregation (3 clusters, 5 nodes, shared storage dedup, cross-cluster advisor, Top-N)
  const nowSec = Math.floor(Date.now() / 1000);
  const fleetEntries = [
    {
      id: "prod-dc1",
      name: "Production DC-1",
      active: true,
      source: "mock",
      runtime: false,
      health: { online: true, quorate: true, pve_version: "8.4.1" },
      snapshot: {
        connected: true,
        cluster_status: [{ type: "cluster", name: "prod-dc-01", quorate: 1 }],
        resources: [
          { id: "node/pve-01", type: "node", node: "pve-01", status: "online", cpu: 0.25, maxcpu: 32, mem: 20e9, maxmem: 44e9 },
          { id: "node/pve-02", type: "node", node: "pve-02", status: "online", cpu: 0.2, maxcpu: 32, mem: 40e9, maxmem: 128e9 },
          { id: "qemu/100", type: "qemu", vmid: 100, node: "pve-01", name: "k8s-cp-01", status: "running", cpu: 0.4, maxcpu: 8, mem: 12e9, maxmem: 42e9, diskread: 20e6, diskwrite: 10e6, netin: 5e6, netout: 5e6 },
          { id: "lxc/200", type: "lxc", vmid: 200, node: "pve-02", name: "edge-proxy", status: "running", cpu: 0.1, maxcpu: 2, mem: 2e9, maxmem: 4e9, diskread: 1e6, diskwrite: 1e6, netin: 2e6, netout: 2e6 },
          { id: "storage/pve-01/ceph-rbd", type: "storage", node: "pve-01", storage: "ceph-rbd", shared: 1, disk: 4e12, maxdisk: 16e12 },
          { id: "storage/pve-02/ceph-rbd", type: "storage", node: "pve-02", storage: "ceph-rbd", shared: 1, disk: 4e12, maxdisk: 16e12 },
        ],
        tasks: [],
      },
      advisorData: { timestamp: nowSec, backup_jobs: [], backed_up_vmids: [], guest_details: [], node_apt: [] },
    },
    {
      id: "edge-vn",
      name: "Vietnam Edge Cluster",
      active: false,
      source: "mock",
      runtime: false,
      health: { online: true, quorate: true, pve_version: "8.3.2" },
      snapshot: {
        connected: true,
        cluster_status: [{ type: "cluster", name: "edge-vn-01", quorate: 1 }],
        resources: [
          { id: "node/edge-sgn-01", type: "node", node: "edge-sgn-01", status: "online", cpu: 0.3, maxcpu: 24, mem: 30e9, maxmem: 64e9 },
          { id: "node/edge-han-02", type: "node", node: "edge-han-02", status: "online", cpu: 0.25, maxcpu: 24, mem: 24e9, maxmem: 64e9 },
          { id: "qemu/301", type: "qemu", vmid: 301, node: "edge-sgn-01", name: "sgn-api-gw", status: "running", cpu: 0.35, maxcpu: 4, mem: 8e9, maxmem: 12e9, diskread: 4e6, diskwrite: 2e6, netin: 8e6, netout: 8e6 },
          { id: "storage/edge-sgn-01/edge-zfs", type: "storage", node: "edge-sgn-01", storage: "edge-zfs", shared: 0, disk: 500e9, maxdisk: 2e12 },
        ],
        tasks: [],
      },
      advisorData: { timestamp: nowSec, backup_jobs: [], backed_up_vmids: [], guest_details: [], node_apt: [] },
    },
    {
      id: "homelab-gpu",
      name: "AI GPU Lab",
      active: false,
      source: "mock",
      runtime: false,
      health: { online: true, quorate: true, pve_version: "9.0.1" },
      snapshot: {
        connected: true,
        cluster_status: [{ type: "cluster", name: "homelab-gpu-01", quorate: 1 }],
        resources: [
          { id: "node/gpu-node-01", type: "node", node: "gpu-node-01", status: "online", cpu: 0.7, maxcpu: 64, mem: 180e9, maxmem: 256e9 },
          { id: "qemu/401", type: "qemu", vmid: 401, node: "gpu-node-01", name: "vllm-llama3-70b", status: "running", cpu: 0.82, maxcpu: 24, mem: 86e9, maxmem: 96e9, diskread: 90e6, diskwrite: 30e6, netin: 20e6, netout: 25e6 },
          { id: "storage/gpu-node-01/nvme-models", type: "storage", node: "gpu-node-01", storage: "nvme-models", shared: 0, disk: 3.6e12, maxdisk: 4e12 },
        ],
        tasks: [],
      },
      advisorData: { timestamp: nowSec, backup_jobs: [], backed_up_vmids: [], guest_details: [], node_apt: [] },
    },
  ];

  const agg = fleetMod.aggregateFleetGalaxyMetrics(fleetEntries);
  assert.equal(agg.totals.totalClusters, 3);
  assert.equal(agg.totals.onlineClusters, 3);
  assert.equal(agg.totals.quorateClusters, 3);
  assert.equal(agg.totals.totalNodes, 5);
  assert.equal(agg.totals.totalVms, 3);
  assert.equal(agg.totals.totalCts, 1);
  assert.equal(agg.totals.maxCpu, 32 + 32 + 24 + 24 + 64);
  // Shared ceph-rbd counted ONCE (4e12), not twice!
  assert.equal(agg.totals.diskUsed, 4e12 + 500e9 + 3.6e12);
  assert.equal(agg.topConsumers.cpu[0].name, "vllm-llama3-70b");
  assert.equal(agg.topConsumers.cpu[0].clusterId, "homelab-gpu");
  assert.equal(agg.topConsumers.mem[0].name, "vllm-llama3-70b");
  assert.equal(agg.topConsumers.io[0].name, "vllm-llama3-70b");
  assert.ok(agg.advisor.activeFindings.some((f) => f.clusterId === "prod-dc1" && f.rule === "memory-overcommit"));
  assert.ok(agg.advisor.activeFindings.some((f) => f.clusterId === "homelab-gpu" && f.rule === "storage-capacity"));

  // 11c. Multi-Archipelago 3D Basalt Galaxy Scene
  const galaxyScene = prismMod.buildGalaxyBasaltScene(agg.galaxySceneClusters, { metricMode: "cpu" });
  assert.equal(galaxyScene.archipelagos.length, 3, "Must render 3 separate cluster archipelagos");
  assert.equal(galaxyScene.islands.length, 5, "Must render all 5 node islands across the 3 archipelagos");
  assert.ok(galaxyScene.prismsById.has("prod-dc1:qemu/100"));
  assert.ok(galaxyScene.prismsById.has("edge-vn:qemu/301"));
  assert.ok(galaxyScene.prismsById.has("homelab-gpu:qemu/401"));
  const [a0, a1, a2] = galaxyScene.archipelagos;
  assert.ok(Math.hypot(a1.cx - a0.cx, a1.cz - a0.cz) > 200, "Archipelagos must be spatially separated");
  assert.ok(Math.hypot(a2.cx - a1.cx, a2.cz - a1.cz) > 200, "Archipelagos must be spatially separated");

  // 11d. Ctrl+K Command Palette W3-2 commands
  const mockClusters = [
    { id: "prod-dc1", name: "Production DC-1" },
    { id: "edge-vn", name: "Vietnam Edge Cluster" },
    { id: "homelab-gpu", name: "AI GPU Lab" },
  ];
  const palGalaxy = paletteMod.parsePaletteCommand("galaxy", { clusters: mockClusters });
  assert.equal(palGalaxy.kind, "nav");
  assert.equal(palGalaxy.resourceId, "datacenter");
  assert.equal(palGalaxy.tab, "galaxy");
  assert.equal(palGalaxy.valid, true);

  const palFleet = paletteMod.parsePaletteCommand("/fleet", { clusters: mockClusters });
  assert.equal(palFleet.kind, "nav");
  assert.equal(palFleet.tab, "galaxy");

  const palSwitch = paletteMod.parsePaletteCommand("cluster edge-vn", { clusters: mockClusters });
  assert.equal(palSwitch.kind, "fleet-switch");
  assert.equal(palSwitch.clusterId, "edge-vn");
  assert.equal(palSwitch.valid, true);

  const palManage = paletteMod.parsePaletteCommand("clusters", { clusters: mockClusters });
  assert.equal(palManage.kind, "fleet-manage");
  assert.equal(palManage.valid, true);

  const palUnknownCluster = paletteMod.parsePaletteCommand("switch unknown-site", { clusters: mockClusters });
  assert.equal(palUnknownCluster.kind, "fleet-switch");
  assert.equal(palUnknownCluster.valid, false);
}

// ---------------------------------------------------------------------------
// 12. Wave 3 Stage W3-3: Visual Firewall Packet Tracer / Dry-Run Simulator
// ---------------------------------------------------------------------------
{
  const fwSimMod = await import("../web/js/ui/firewall-sim.js");

  // 12a. Presets & Single-IP validation
  assert.equal(fwSimMod.FIREWALL_SIM_PRESETS.length, 5);
  assert.deepEqual(
    fwSimMod.FIREWALL_SIM_PRESETS.map((p) => p.id),
    ["ssh", "https", "pve", "rdp", "icmp"]
  );
  assert.equal(fwSimMod.isValidSingleIp("192.168.10.25"), true);
  assert.equal(fwSimMod.isValidSingleIp("2001:db8::1"), true);
  assert.equal(fwSimMod.isValidSingleIp("::1"), true);
  assert.equal(fwSimMod.isValidSingleIp("192.168.10.0/24"), false);
  assert.equal(fwSimMod.isValidSingleIp("999.1.2.3"), false);
  assert.equal(fwSimMod.isValidSingleIp("not-an-ip"), false);
  assert.equal(fwSimMod.isValidSingleIp(""), false);

  // 12b. applyPresetToFormState preserves target fields while updating packet fields
  const baseState = {
    node: "pve-01",
    vmid: 100,
    guest_type: "qemu",
    nic: "net0",
    assume_enabled: true,
    direction: "OUT",
    protocol: "UDP",
    source_ip: "1.1.1.1",
    dest_port: "53",
    icmp_type: "",
  };
  const sshState = fwSimMod.applyPresetToFormState(baseState, "ssh");
  assert.equal(sshState.direction, "IN");
  assert.equal(sshState.protocol, "TCP");
  assert.equal(sshState.dest_port, "22");
  assert.equal(sshState.source_ip, "10.99.0.10");
  assert.equal(sshState.vmid, 100);
  assert.equal(sshState.assume_enabled, true);

  const icmpState = fwSimMod.applyPresetToFormState(baseState, "icmp");
  assert.equal(icmpState.protocol, "ICMP");
  assert.equal(icmpState.dest_port, "");
  assert.equal(icmpState.icmp_type, "echo-request");

  // 12c. validateSimInputClient
  const validGuest = fwSimMod.validateSimInputClient(sshState);
  assert.equal(validGuest.ok, true);
  assert.equal(validGuest.payload.dest_port, 22);
  assert.equal(validGuest.payload.target.vmid, 100);
  assert.equal(validGuest.payload.target.nic, "net0");
  assert.equal(validGuest.payload.assume_enabled, true);

  const validIcmp = fwSimMod.validateSimInputClient({
    direction: "IN",
    protocol: "ICMP",
    source_ip: "192.168.10.25",
    icmp_type: "echo-request",
    node: "pve-01",
  });
  assert.equal(validIcmp.ok, true);
  assert.equal(validIcmp.payload.dest_port, null);
  assert.equal(validIcmp.payload.icmp_type, "echo-request");
  assert.equal(validIcmp.payload.target.vmid, undefined);

  assert.equal(
    fwSimMod.validateSimInputClient({ ...sshState, source_ip: "192.168.10.0/24" }).ok,
    false
  );
  assert.equal(
    fwSimMod.validateSimInputClient({ ...sshState, dest_port: "70000" }).ok,
    false
  );
  assert.equal(
    fwSimMod.validateSimInputClient({ ...sshState, nic: "eth0" }).ok,
    false
  );
  assert.equal(
    fwSimMod.validateSimInputClient({ ...sshState, node: "" }).ok,
    false
  );

  // 12d. formatVerdictPresentation & formatHopPresentation
  const dropPres = fwSimMod.formatVerdictPresentation({
    verdict: "DROP",
    reason: "rule",
    summary: "Dropped by guest rule #5",
    packet: { direction: "IN", protocol: "TCP", source_ip: "203.0.113.200", dest_port: 8080 },
    winning_rule: { scope: "guest", pos: 5, action: "DROP" },
  });
  assert.equal(dropPres.variant, "err");
  assert.equal(dropPres.isDenied, true);
  assert.equal(dropPres.canJumpToRule, true);
  assert.equal(dropPres.canQuickAllow, true);

  const bypassPres = fwSimMod.formatVerdictPresentation({
    verdict: "ACCEPT",
    reason: "nic_firewall_disabled",
    summary: "NIC net1 has firewall=0",
    winning_rule: null,
  });
  assert.equal(bypassPres.variant, "warn");
  assert.equal(bypassPres.isBypass, true);
  assert.equal(bypassPres.canJumpToRule, false);
  assert.equal(bypassPres.canQuickAllow, false);

  const hopWin = fwSimMod.formatHopPresentation({
    outcome: "match",
    verdict: "REJECT",
    is_terminal: true,
    rule_pos: 3,
    group: "ssh-bastion",
    group_rule_pos: 1,
  });
  assert.equal(hopWin.isWinner, true);
  assert.equal(hopWin.variant, "err");
  assert.ok(hopWin.ruleLabel.includes("ssh-bastion"));

  // 12e. buildQuickAllowRuleInitialValues
  const quickTcp = fwSimMod.buildQuickAllowRuleInitialValues(
    { direction: "IN", protocol: "TCP", source_ip: "198.51.100.42", dest_port: 3389 },
    { packet: { direction: "IN", protocol: "TCP", source_ip: "198.51.100.42", dest_port: 3389 } }
  );
  assert.equal(quickTcp.type, "in");
  assert.equal(quickTcp.action, "ACCEPT");
  assert.equal(quickTcp.source, "198.51.100.42/32");
  assert.equal(quickTcp.proto, "tcp");
  assert.equal(quickTcp.dport, "3389");
  assert.equal(quickTcp.enable, true);

  const quickIcmp = fwSimMod.buildQuickAllowRuleInitialValues(
    { direction: "IN", protocol: "ICMP", source_ip: "2001:db8::9", icmp_type: "echo-request" },
    null
  );
  assert.equal(quickIcmp.source, "2001:db8::9/128");
  assert.equal(quickIcmp.macro, "Ping");
  assert.equal(quickIcmp.dport, "");

  // 12f. Ctrl+K Command Palette `trace` command parsing
  const traceCtx = {
    nodes: [{ node: "pve-01" }, { node: "pve-02" }],
    guests: [
      { id: "qemu/100", type: "qemu", vmid: 100, name: "k8s-cp-01", node: "pve-01", template: 0 },
      { id: "qemu/9000", type: "qemu", vmid: 9000, name: "ubuntu-tmpl", node: "pve-01", template: 1 },
    ],
  };
  const palTraceCurr = paletteMod.parsePaletteCommand("trace", traceCtx);
  assert.equal(palTraceCurr.kind, "firewall-trace");
  assert.equal(palTraceCurr.targetScope, "current");
  assert.equal(palTraceCurr.valid, true);

  const palTraceVm = paletteMod.parsePaletteCommand("trace 100", traceCtx);
  assert.equal(palTraceVm.kind, "firewall-trace");
  assert.equal(palTraceVm.targetScope, "guest");
  assert.equal(palTraceVm.resourceId, "qemu/100");
  assert.equal(palTraceVm.valid, true);

  const palTraceNode = paletteMod.parsePaletteCommand("/trace pve-01", traceCtx);
  assert.equal(palTraceNode.kind, "firewall-trace");
  assert.equal(palTraceNode.targetScope, "node");
  assert.equal(palTraceNode.resourceId, "node/pve-01");
  assert.equal(palTraceNode.valid, true);

  const palTraceDc = paletteMod.parsePaletteCommand("trace dc", traceCtx);
  assert.equal(palTraceDc.kind, "firewall-trace");
  assert.equal(palTraceDc.targetScope, "datacenter");
  assert.equal(palTraceDc.resourceId, "datacenter");
  assert.equal(palTraceDc.valid, true);

  const palTraceTmpl = paletteMod.parsePaletteCommand("trace 9000", traceCtx);
  assert.equal(palTraceTmpl.kind, "firewall-trace");
  assert.equal(palTraceTmpl.valid, false);

  const palTraceBad = paletteMod.parsePaletteCommand("trace bogus-host", traceCtx);
  assert.equal(palTraceBad.kind, "firewall-trace");
  assert.equal(palTraceBad.valid, false);
}

// ============================================================================
// 13. Wave 3 Stage W3-4 — Blueprint Studio, Stack Planner & IaC Exporter Helpers
// ============================================================================
{
  const bpMod = await import("../web/js/views/blueprints.js");

  // 13a. 4 format tabs contract
  assert.equal(bpMod.IAC_EXPORT_TABS.length, 4);
  assert.deepEqual(
    bpMod.IAC_EXPORT_TABS.map((t) => t.id),
    ["cli", "terraform", "ansible", "cloud_init"]
  );

  // 13b. IPv4 CIDR parser & sequential allocator
  const cidrOk = bpMod.allocateSequentialCidrs("192.168.10.210/24", 3, "192.168.10.1");
  assert.equal(cidrOk.ok, true);
  assert.deepEqual(cidrOk.ips, [
    "192.168.10.210/24",
    "192.168.10.211/24",
    "192.168.10.212/24",
  ]);
  assert.equal(bpMod.allocateSequentialCidrs("192.168.10.254/24", 2).ok, false);
  assert.equal(bpMod.allocateSequentialCidrs("192.168.10.1/24", 2, "192.168.10.1").ok, false);
  assert.equal(bpMod.allocateSequentialCidrs("not-a-cidr", 1).ok, false);

  // 13c. Client stack preview (3-node K3s skipping used VMID 105)
  const k3sMockBp = {
    id: "builtin-k3s-stack",
    kind: "stack",
    hostname_prefix: "k3s-node",
    tiers: [
      { role: "k3s-server", guest_type: "qemu", default_count: 1, cores: 4, sockets: 1, memory_mib: 4096, disk_gib: 40 },
      { role: "k3s-agent", guest_type: "qemu", default_count: 2, cores: 2, sockets: 1, memory_mib: 4096, disk_gib: 32 },
    ],
  };
  const preview = bpMod.computeClientStackPreview({
    blueprint: k3sMockBp,
    count: 3,
    startVmid: 104,
    usedVmids: [100, 101, 102, 103, 105],
    cidrStart: "10.20.0.50/24",
    gateway: "10.20.0.1",
    targetNode: "pve-02",
  });
  assert.equal(preview.ok, true);
  assert.deepEqual(
    preview.instances.map((i) => i.vmid),
    [104, 106, 107]
  );
  assert.deepEqual(
    preview.instances.map((i) => i.hostname),
    ["k3s-node-1", "k3s-node-2", "k3s-node-3"]
  );
  assert.deepEqual(
    preview.instances.map((i) => i.ip_cidr),
    ["10.20.0.50/24", "10.20.0.51/24", "10.20.0.52/24"]
  );
  assert.equal(preview.aggregate.total_cores, 8);
  assert.equal(preview.aggregate.total_memory_mib, 12288);
  assert.equal(preview.aggregate.total_disk_gib, 104);

  // 13d. Syntax highlighter + <REDACTED_PASSWORD> token + XSS-safe raw text preservation
  const cliSample = `#!/usr/bin/env bash\nqm create 100 --name '<img src=x onerror=alert(1)>' --cipassword '<REDACTED_PASSWORD>'`;
  const tokLines = bpMod.tokenizeIacCode(cliSample, "bash");
  assert.equal(tokLines.length, 2);
  assert.equal(tokLines[0][0].type, "comment");
  assert.ok(tokLines[1].some((t) => t.type === "keyword" && t.text === "qm"));
  assert.ok(tokLines[1].some((t) => t.type === "flag" && t.text === "--cipassword"));
  assert.ok(tokLines[1].some((t) => t.type === "redacted" && t.text.includes("<REDACTED_PASSWORD>")));
  const joinedLine1 = tokLines[1].map((t) => t.text).join("");
  assert.equal(joinedLine1, `qm create 100 --name '<img src=x onerror=alert(1)>' --cipassword '<REDACTED_PASSWORD>'`);

  // 13e. Client redaction & form validation
  const rawCli = "qm create 100 --cipassword 'TopSecret99'";
  assert.equal(
    bpMod.redactIacSnippetClient(rawCli, false),
    "qm create 100 --cipassword '<REDACTED_PASSWORD>'"
  );
  assert.equal(bpMod.redactIacSnippetClient(rawCli, true), rawCli);
  assert.equal(
    bpMod.validateBlueprintFormClient({ title: "OK", guestType: "qemu", hostnamePrefix: "app-node", cores: 2, memoryMib: 2048, diskGib: 32 }),
    ""
  );
  assert.notEqual(
    bpMod.validateBlueprintFormClient({ title: "", guestType: "qemu", hostnamePrefix: "app-node", cores: 2, memoryMib: 2048, diskGib: 32 }),
    ""
  );

  // 13f. Ctrl+K Command Palette W3-4 commands
  const bpCtx = {
    nodes: [{ node: "pve-01" }],
    guests: [
      { id: "qemu/100", type: "qemu", vmid: 100, name: "k8s-cp-01", node: "pve-01" },
      { id: "lxc/200", type: "lxc", vmid: 200, name: "edge-proxy", node: "pve-01" },
    ],
  };
  const palBp = paletteMod.parsePaletteCommand("blueprints", bpCtx);
  assert.equal(palBp.kind, "nav");
  assert.equal(palBp.resourceId, "datacenter");
  assert.equal(palBp.tab, "blueprints");

  const palStack = paletteMod.parsePaletteCommand("stack deploy builtin-k3s-stack", bpCtx);
  assert.equal(palStack.kind, "stack-deploy");
  assert.equal(palStack.blueprintId, "builtin-k3s-stack");
  assert.equal(palStack.valid, true);

  const palExpGuest = paletteMod.parsePaletteCommand("export iac 100", bpCtx);
  assert.equal(palExpGuest.kind, "export-iac");
  assert.equal(palExpGuest.guest.vmid, 100);
  assert.equal(palExpGuest.valid, true);

  const palIacLxc = paletteMod.parsePaletteCommand("/iac 200", bpCtx);
  assert.equal(palIacLxc.kind, "export-iac");
  assert.equal(palIacLxc.guest.vmid, 200);
}

// ============================================================================
// 14. Wave 3 Stage W3-5 — Config Time-Machine Diff, Masking & Palette Helpers
// ============================================================================
{
  const tmMod = await import("../web/js/ui/time-machine.js");

  // 14a. Secret key detection & masking
  assert.equal(tmMod.isSecretConfigKey("cipassword"), true);
  assert.equal(tmMod.isSecretConfigKey("password"), true);
  assert.equal(tmMod.isSecretConfigKey("api_token"), true);
  assert.equal(tmMod.isSecretConfigKey("memory"), false);

  assert.deepEqual(tmMod.maskConfigValue("cipassword", "SuperSecret123"), {
    value: tmMod.SECRET_MASK,
    masked: true,
  });
  const scrubbedNote = tmMod.maskConfigValue(
    "description",
    "token PVEAPIToken=root@pam!a=12345678-1234-1234-1234-1234567890ab"
  );
  assert.equal(scrubbedNote.masked, true);
  assert.ok(!String(scrubbedNote.value).includes("12345678-1234"));

  // 14b. Client diff classification (+ / ~ / -) with masked cipassword
  const diffRows = tmMod.computeClientConfigDiff(
    { memory: 8192, serial0: "socket", cipassword: "old" },
    { memory: 12288, onboot: 1, cipassword: "new" }
  );
  assert.equal(diffRows.length, 4);
  const byKey = Object.fromEntries(diffRows.map((r) => [r.key, r]));
  assert.equal(byKey.onboot.op, "added");
  assert.equal(byKey.onboot.symbol, "+");
  assert.equal(byKey.memory.op, "modified");
  assert.equal(byKey.memory.symbol, "~");
  assert.equal(byKey.memory.beforeText, "8192");
  assert.equal(byKey.memory.afterText, "12288");
  assert.equal(byKey.serial0.op, "removed");
  assert.equal(byKey.serial0.symbol, "-");
  assert.equal(byKey.cipassword.op, "modified");
  assert.equal(byKey.cipassword.masked, true);
  assert.equal(byKey.cipassword.beforeText, tmMod.SECRET_MASK);
  assert.equal(byKey.cipassword.afterText, tmMod.SECRET_MASK);

  // 14c. Server revision normalization, timestamp & URL builder
  const normalized = tmMod.normalizeRevisionDiffRows({
    diff: {
      changes: [
        { key: "cipassword", op: "modified", symbol: "~", before: "raw1", after: "raw2", masked: true },
        { key: "vmbr1", op: "added", symbol: "+", after: { type: "bridge", cidr: "10.20.0.11/24" }, masked: false },
      ],
    },
  });
  assert.equal(normalized[0].beforeText, tmMod.SECRET_MASK);
  assert.equal(normalized[0].afterText, tmMod.SECRET_MASK);
  assert.ok(normalized[1].afterText.includes("cidr=10.20.0.11/24"));
  assert.match(tmMod.formatRevisionTimestamp(1700000000), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.deepEqual(tmMod.buildJournalPaths("guest", "100", "rev-1"), {
    listUrl: "/api/journal/guest/100",
    restoreUrl: "/api/journal/guest/100/restore/rev-1",
  });
  assert.deepEqual(tmMod.buildJournalPaths("firewall", "node:pve-01"), {
    listUrl: "/api/journal/firewall/node%3Apve-01",
    restoreUrl: null,
  });

  // 14d. Ctrl+K Command Palette Time-Machine commands
  const tmCtx = {
    nodes: [{ node: "pve-01" }, { node: "pve-02" }],
    guests: [{ id: "qemu/100", type: "qemu", vmid: 100, name: "k8s-cp-01", node: "pve-01" }],
    selectedId: "node/pve-01",
  };
  const palTmGuest = paletteMod.parsePaletteCommand("timemachine 100", tmCtx);
  assert.equal(palTmGuest.kind, "nav");
  assert.equal(palTmGuest.resourceId, "qemu/100");
  assert.equal(palTmGuest.tab, "timemachine");
  assert.equal(palTmGuest.valid, true);

  const palTmNode = paletteMod.parsePaletteCommand("journal pve-01", tmCtx);
  assert.equal(palTmNode.kind, "nav");
  assert.equal(palTmNode.resourceId, "node/pve-01");
  assert.equal(palTmNode.tab, "network");
  assert.equal(palTmNode.networkSubTab, "timemachine");
  assert.equal(palTmNode.valid, true);

  const palTmActive = paletteMod.parsePaletteCommand("time-machine", tmCtx);
  assert.equal(palTmActive.kind, "nav");
  assert.equal(palTmActive.resourceId, "node/pve-01");
  assert.equal(palTmActive.networkSubTab, "timemachine");
}

// ============================================================================
// 15. Wave 3 Stage W3-6 — Security, Secret Redaction & 3D Multi-Scope Lifecycle
// ============================================================================
{
  const fleetMod = await import("../web/js/ui/fleet-switcher.js");
  const tmMod = await import("../web/js/ui/time-machine.js");
  const bpMod = await import("../web/js/views/blueprints.js");
  const pwaMod = await import("../web/js/ui/pwa-notify.js");
  const prismMod = await import("../web/js/ui/prism-3d.js");

  // 15a. Fleet URL userinfo rejected without echoing credentials
  const userinfoCheck = fleetMod.validateClusterProfileInput({
    id: "dr-creds",
    name: "DR Site",
    pveUrls: "https://admin:SuperUrlSecret99@10.0.0.5:8006",
    token: "",
  });
  assert.equal(userinfoCheck.valid, false);
  assert.ok(!userinfoCheck.errors.join(" ").includes("SuperUrlSecret99"));
  assert.ok(userinfoCheck.errors.some((e) => e.includes("Embedded credentials")));

  const badSchemeUserinfo = fleetMod.validateClusterProfileInput({
    id: "dr-ftp",
    name: "DR FTP",
    pveUrls: "ftp://ops:FtpSecret42@10.0.0.5:8006",
  });
  assert.equal(badSchemeUserinfo.valid, false);
  assert.ok(!badSchemeUserinfo.errors.join(" ").includes("FtpSecret42"));

  // 15b. Bare PVE API tokens & URL userinfo redacted in Time-Machine, IaC & PWA notifications
  const bareTok = "root@pam!w36tok=11223344-5566-7788-99aa-bbccddeeff00";
  const tmBare = tmMod.maskConfigValue("description", `using ${bareTok} and https://u:Pw99@host:8006`);
  assert.equal(tmBare.masked, true);
  assert.ok(!String(tmBare.value).includes("11223344-5566"));
  assert.ok(!String(tmBare.value).includes("Pw99"));
  assert.equal(tmMod.isSecretConfigKey("bind_pw"), true);
  assert.equal(tmMod.isSecretConfigKey("totp_secret"), true);
  assert.equal(tmMod.isSecretConfigKey("vncticket"), true);

  const iacWithTok = `qm create 100 --cipassword 'CiPass123' # ${bareTok} PVEAPIToken=ops@pve!a=SecretTok88`;
  const iacRedacted = bpMod.redactIacSnippetClient(iacWithTok, false);
  assert.ok(!iacRedacted.includes("CiPass123"));
  assert.ok(!iacRedacted.includes("11223344-5566"));
  assert.ok(!iacRedacted.includes("SecretTok88"));
  // Even when revealSecrets === true, PVE API tokens MUST NEVER be exported
  const iacRevealed = bpMod.redactIacSnippetClient(iacWithTok, true);
  assert.ok(iacRevealed.includes("CiPass123"));
  assert.ok(!iacRevealed.includes("11223344-5566"));
  assert.ok(!iacRevealed.includes("SecretTok88"));

  const notifBare = pwaMod.sanitizeNotificationText(`Failed ${bareTok} https://u:UrlPw77@10.0.0.1:8006`);
  assert.ok(!notifBare.includes("11223344-5566"));
  assert.ok(!notifBare.includes("UrlPw77"));

  // 15c. prism-3d.js 1-frame RAF pause/resume & destroy across ALL 3 scopes (cluster, node, galaxy)
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevRo = globalThis.ResizeObserver;
  const prevRaf = globalThis.requestAnimationFrame;
  const prevCancelRaf = globalThis.cancelAnimationFrame;
  const prevNodeCtor = globalThis.Node;

  class FakeNodeW36 {}
  globalThis.Node = FakeNodeW36;

  const docListeners = new Map();
  const winListeners = new Map();
  let nextRaf = 1;
  const liveRafs = new Set();
  let liveRos = 0;

  function makeW36El(tag) {
    const ctx = {
      setTransform() {},
      createLinearGradient: () => ({ addColorStop() {} }),
      createRadialGradient: () => ({ addColorStop() {} }),
      fillRect() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      closePath() {},
      stroke() {},
      fill() {},
      arc() {},
      rect() {},
      roundRect() {},
      save() {},
      restore() {},
      setLineDash() {},
      quadraticCurveTo() {},
      fillText() {},
      measureText: (s) => ({ width: String(s || "").length * 6 }),
    };
    return Object.assign(new FakeNodeW36(), {
      tagName: String(tag || "div").toUpperCase(),
      className: "",
      textContent: "",
      hidden: false,
      disabled: false,
      isConnected: true,
      dataset: {},
      style: {},
      children: [],
      childNodes: [],
      clientWidth: 640,
      clientHeight: 380,
      offsetWidth: 200,
      offsetHeight: 100,
      width: 640,
      height: 380,
      parentNode: null,
      get firstChild() {
        return this.childNodes[0] || null;
      },
      appendChild(ch) {
        if (ch && typeof ch === "object") {
          ch.parentNode = this;
          this.children.push(ch);
          this.childNodes.push(ch);
        }
        return ch;
      },
      append(...items) {
        for (const it of items) if (it) this.appendChild(it);
      },
      removeChild(ch) {
        const i = this.childNodes.indexOf(ch);
        if (i >= 0) this.childNodes.splice(i, 1);
        const j = this.children.indexOf(ch);
        if (j >= 0) this.children.splice(j, 1);
      },
      setAttribute() {},
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 640, height: 380 }),
      getContext: () => ctx,
      addEventListener() {},
      removeEventListener() {},
    });
  }

  globalThis.document = {
    hidden: false,
    documentElement: { dataset: { theme: "dark" } },
    createElement: (tag) => makeW36El(tag),
    createTextNode: (t) => Object.assign(new FakeNodeW36(), { textContent: String(t) }),
    addEventListener(t, fn) {
      if (!docListeners.has(t)) docListeners.set(t, new Set());
      docListeners.get(t).add(fn);
    },
    removeEventListener(t, fn) {
      docListeners.get(t)?.delete(fn);
    },
  };
  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(t, fn) {
      if (!winListeners.has(t)) winListeners.set(t, new Set());
      winListeners.get(t).add(fn);
    },
    removeEventListener(t, fn) {
      winListeners.get(t)?.delete(fn);
    },
  };
  globalThis.ResizeObserver = class W36Ro {
    observe() {
      liveRos += 1;
    }
    disconnect() {
      liveRos -= 1;
    }
  };
  globalThis.requestAnimationFrame = () => {
    const id = nextRaf++;
    liveRafs.add(id);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    liveRafs.delete(id);
  };

  try {
    for (const opts of [
      { scope: "cluster" },
      { scope: "node", nodeName: "pve-01", compact: true },
      {
        scope: "galaxy",
        galaxyClusters: [
          {
            id: "prod-dc1",
            name: "Production DC-1",
            online: true,
            quorate: true,
            nodes: [{ id: "node/pve-01", node: "pve-01", status: "online", cpu: 0.2, maxcpu: 16, mem: 8e9, maxmem: 32e9 }],
            guests: [],
            storages: [],
            tasks: [],
          },
        ],
      },
    ]) {
      const v = prismMod.createPrism3dView(opts);
      assert.equal(prismMod.getPrism3dDiagnostics().activeInstances, 1);
      assert.equal(prismMod.getPrism3dDiagnostics().rafActive, true);
      assert.equal(liveRafs.size, 1);

      globalThis.document.hidden = true;
      for (const fn of docListeners.get("visibilitychange") || []) fn();
      assert.equal(prismMod.getPrism3dDiagnostics().rafActive, false, `scope=${opts.scope} must pause RAF on hidden`);
      assert.equal(liveRafs.size, 0, `scope=${opts.scope} must have 0 live RAF handles when hidden`);

      globalThis.document.hidden = false;
      for (const fn of docListeners.get("visibilitychange") || []) fn();
      assert.equal(prismMod.getPrism3dDiagnostics().rafActive, true, `scope=${opts.scope} must resume RAF on visible`);
      assert.equal(liveRafs.size, 1);

      v.destroy();
      assert.equal(prismMod.getPrism3dDiagnostics().activeInstances, 0);
      assert.equal(prismMod.getPrism3dDiagnostics().rafActive, false);
      assert.equal(liveRafs.size, 0);
      assert.equal(liveRos, 0);
      assert.equal(docListeners.get("visibilitychange")?.size || 0, 0);
      assert.equal(winListeners.get("pve-theme-change")?.size || 0, 0);
      assert.equal(winListeners.get("blur")?.size || 0, 0);
    }
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    if (prevRo === undefined) delete globalThis.ResizeObserver;
    else globalThis.ResizeObserver = prevRo;
    if (prevRaf === undefined) delete globalThis.requestAnimationFrame;
    else globalThis.requestAnimationFrame = prevRaf;
    if (prevCancelRaf === undefined) delete globalThis.cancelAnimationFrame;
    else globalThis.cancelAnimationFrame = prevCancelRaf;
    if (prevNodeCtor === undefined) delete globalThis.Node;
    else globalThis.Node = prevNodeCtor;
  }
}

// ============================================================================
// 16. Wave 4 Stage W4-1 — Advisor Pill Presentation & Workspace Tab Grouping
// ============================================================================
{
  const advisorMod = await import("../web/js/lib/advisor.js");
  const workspaceMod = await import("../web/js/ui/workspace.js");

  // 16a. formatAdvisorPillPresentation — single clean badge, zero duplicate count
  const healthy = advisorMod.formatAdvisorPillPresentation({
    total: 0,
    critical: 0,
    warning: 0,
    info: 0,
  });
  assert.equal(healthy.displayText, "✓ Healthy");
  assert.equal(healthy.count, 0);
  assert.equal(healthy.severity, "ok");
  assert.equal(healthy.className, "advisor-pill badge badge-ok");

  const warn4 = advisorMod.formatAdvisorPillPresentation({
    total: 4,
    critical: 0,
    warning: 4,
    info: 0,
  });
  assert.equal(warn4.displayText, "⚠ 4");
  assert.equal(warn4.countText, "4");
  assert.equal(warn4.labelText, null);
  assert.equal(warn4.severity, "warning");
  assert.equal(warn4.className, "advisor-pill badge badge-warn");
  assert.equal(/\b(\d+)\s+\1\b/.test(warn4.displayText), false);
  assert.equal(/Issues/i.test(warn4.displayText), false);
  assert.ok(warn4.title.includes("0 Critical, 4 Warning, 0 Info"));

  const crit3 = advisorMod.formatAdvisorPillPresentation({
    total: 3,
    critical: 1,
    warning: 2,
    info: 0,
  });
  assert.equal(crit3.displayText, "✕ 3");
  assert.equal(crit3.severity, "critical");
  assert.equal(crit3.className, "advisor-pill badge badge-err");
  assert.ok(crit3.title.includes("1 Critical, 2 Warning, 0 Info"));

  const info2 = advisorMod.formatAdvisorPillPresentation({
    total: 2,
    critical: 0,
    warning: 0,
    info: 2,
  });
  assert.equal(info2.displayText, "ℹ 2");
  assert.equal(info2.severity, "info");
  assert.equal(info2.className, "advisor-pill badge badge-info");

  // 16b. Datacenter tab consolidation (16 leaf tabs -> 8 primary groups, incl. Stage M2 mappings)
  const dcGroups = workspaceMod.tabGroupsForContext({ kind: "datacenter" });
  const dcLeafIds = workspaceMod.tabsForContext({ kind: "datacenter" }).map((t) => t.id);
  assert.equal(dcGroups.length, 8, "Datacenter must have <= 8 primary tabs (8)");
  assert.equal(dcLeafIds.length, 16, "All 16 Datacenter views must remain reachable");
  for (const id of [
    "summary",
    "galaxy",
    "matrix",
    "topology",
    "blueprints",
    "bulk",
    "backup",
    "storage",
    "sdn",
    "ha",
    "firewall",
    "access",
    "advisor",
    "notifications",
    "mappings",
    "compat",
  ]) {
    assert.ok(dcLeafIds.includes(id), `Missing Datacenter leaf tab: ${id}`);
  }
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "mappings").activeGroup.id, "system");

  // Deep-link resolution maps leaf IDs to parent primary group
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "blueprints").activeGroup.id, "ops");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "galaxy").activeGroup.id, "fleet");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "matrix").activeGroup.id, "fleet");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "3d").activeTab, "matrix");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "firewall").activeGroup.id, "security");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "compat").activeGroup.id, "system");
  assert.equal(workspaceMod.resolveWorkspaceTab(dcGroups, "ops").activeTab, "blueprints");

  // 16c. Node tab consolidation (13 leaf tabs -> 8 primary groups)
  const nodeGroups = workspaceMod.tabGroupsForContext({ kind: "node", item: { node: "pve-01" } });
  const nodeLeafIds = workspaceMod.tabsForContext({ kind: "node", item: { node: "pve-01" } }).map((t) => t.id);
  assert.equal(nodeGroups.length, 8, "Node must have <= 8 primary tabs");
  assert.equal(nodeLeafIds.length, 13, "All 13 Node views must remain reachable");
  assert.equal(workspaceMod.resolveWorkspaceTab(nodeGroups, "apt").activeGroup.id, "system");
  assert.equal(workspaceMod.resolveWorkspaceTab(nodeGroups, "ceph").activeGroup.id, "disks-storage");

  // 16d. Guest tab consolidation (QEMU, LXC, and Template variants <= 8 primary groups)
  const qemuGroups = workspaceMod.tabGroupsForContext({ kind: "guest", item: { type: "qemu", template: 0 } });
  const qemuLeaves = workspaceMod.tabsForContext({ kind: "guest", item: { type: "qemu", template: 0 } });
  assert.equal(qemuGroups.length, 7);
  assert.equal(qemuLeaves.length, 12);
  assert.equal(qemuLeaves.find((t) => t.id === "hardware")?.label, "Hardware");
  assert.equal(workspaceMod.resolveWorkspaceTab(qemuGroups, "timemachine").activeGroup.id, "backup");

  const lxcLeaves = workspaceMod.tabsForContext({ kind: "guest", item: { type: "lxc", template: 0 } });
  assert.equal(lxcLeaves.find((t) => t.id === "hardware")?.label, "Resources");

  const tmplGroups = workspaceMod.tabGroupsForContext({ kind: "guest", item: { type: "qemu", template: 1 } });
  const tmplLeafIds = workspaceMod.tabsForContext({ kind: "guest", item: { type: "qemu", template: 1 } }).map((t) => t.id);
  assert.equal(tmplGroups.length, 6);
  assert.equal(tmplLeafIds.includes("console"), false);

  // 16e. Storage direct tabs (<= 4)
  const stGroups = workspaceMod.tabGroupsForContext({
    kind: "storage",
    item: { content: "iso,vztmpl,backup" },
  });
  assert.equal(stGroups.length, 4);
  assert.ok(stGroups.every((g) => g.children.length === 1));

  // 16f. Cluster switch preserves active Datacenter tab and resets per-cluster resource selection
  storeMod.selectResource("datacenter", "blueprints");
  storeMod.resetStoreForClusterSwitch("edge-vn");
  assert.equal(storeMod.getState().selectedId, "datacenter");
  assert.equal(storeMod.getState().activeTab, "blueprints");

  storeMod.selectResource("node/pve-01", "apt");
  storeMod.resetStoreForClusterSwitch("prod-dc1");
  assert.equal(storeMod.getState().selectedId, "datacenter");
  assert.equal(storeMod.getState().activeTab, "summary");
  storeMod.clearSessionData();
}

// ============================================================================
// 17. Wave 4 Stage W4-2 — KPI Health Semantics, Advisor Banner & Tree Declutter
// ============================================================================
{
  const dcMod = await import("../web/js/views/datacenter.js");
  const advisorMod = await import("../web/js/lib/advisor.js");

  // 17a. Inverted Quorum & Nodes health semantics (2/2 and 1/1 MUST be green 'ok')
  assert.deepEqual(dcMod.computeQuorumHealth(2, 2, true), {
    variant: "ok",
    ratio: 1,
    pct: 100,
  });
  assert.deepEqual(dcMod.computeQuorumHealth(1, 1, true), {
    variant: "ok",
    ratio: 1,
    pct: 100,
  });
  const partialQuorum = dcMod.computeQuorumHealth(2, 3, true);
  assert.equal(partialQuorum.variant, "warn");
  assert.equal(partialQuorum.pct, 67);
  const lostQuorum = dcMod.computeQuorumHealth(1, 3, false);
  assert.equal(lostQuorum.variant, "err");
  assert.equal(lostQuorum.pct, 33);
  assert.deepEqual(dcMod.computeQuorumHealth(0, 0, false), {
    variant: "err",
    ratio: 0,
    pct: 0,
  });

  // 17b. Inverted Running Guests health semantics (all -> ok, partial -> warn, none -> err)
  assert.deepEqual(dcMod.computeGuestsHealth(7, 7), {
    variant: "ok",
    ratio: 1,
    pct: 100,
  });
  const partialGuests = dcMod.computeGuestsHealth(6, 7);
  assert.equal(partialGuests.variant, "warn");
  assert.equal(partialGuests.pct, 86);
  assert.deepEqual(dcMod.computeGuestsHealth(0, 7), {
    variant: "err",
    ratio: 0,
    pct: 0,
  });
  assert.deepEqual(dcMod.computeGuestsHealth(0, 0), {
    variant: "err",
    ratio: 0,
    pct: 0,
  });

  // 17c. Resource utilization thresholds (<70% ok, 70-89% warn, >=90% err)
  assert.equal(dcMod.progressVariant(0.69), "ok");
  assert.equal(dcMod.progressVariant(0.7), "warn");
  assert.equal(dcMod.progressVariant(0.89), "warn");
  assert.equal(dcMod.progressVariant(0.9), "err");
  assert.equal(dcMod.progressVariant(1.0), "err");

  // 17d. Advisor category bucketing & compact banner formatter
  assert.equal(advisorMod.mapAdvisorCategoryBucket("Storage Capacity"), "Storage/Repo");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("APT Repositories"), "Storage/Repo");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("Backup Protection"), "Storage/Repo");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("Memory Overcommit"), "Guest Config");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("QEMU Guest Agent"), "Guest Config");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("Aged Snapshot"), "Guest Config");
  assert.equal(advisorMod.mapAdvisorCategoryBucket("Network Drift"), "Network Drift");
  assert.equal(advisorMod.mapAdvisorCategoryBucket(""), "Other");

  const bannerHealthy = advisorMod.formatAdvisorBannerSummary([]);
  assert.equal(bannerHealthy.severity, "ok");
  assert.equal(bannerHealthy.icon, "✓");
  assert.equal(bannerHealthy.headlineText, "All Advisor Checks Healthy");
  assert.equal(bannerHealthy.breakdownText, "");
  assert.equal(bannerHealthy.displayText, "✓ All Advisor Checks Healthy");

  const bannerFourWarn = advisorMod.formatAdvisorBannerSummary([
    { severity: "warning", category: "Storage Capacity", rule: "storage-capacity" },
    { severity: "warning", category: "APT Repositories", rule: "enterprise-repo-nag" },
    { severity: "warning", category: "QEMU Guest Agent", rule: "guest-agent-mismatch" },
    { severity: "warning", category: "Aged Snapshot", rule: "aged-snapshot" },
  ]);
  assert.equal(bannerFourWarn.severity, "warning");
  assert.equal(bannerFourWarn.icon, "⚠");
  assert.equal(bannerFourWarn.headlineText, "4 Advisor Warnings");
  assert.equal(bannerFourWarn.breakdownText, "2 Guest Config, 2 Storage/Repo");
  assert.equal(bannerFourWarn.displayText, "⚠ 4 Advisor Warnings · 2 Guest Config, 2 Storage/Repo");
  assert.equal(/\b(\d+)\s+\1\b/.test(bannerFourWarn.displayText), false);

  const bannerCritMixed = advisorMod.formatAdvisorBannerSummary([
    { severity: "critical", category: "Aged Snapshot", rule: "aged-snapshot" },
    { severity: "warning", category: "APT Repositories", rule: "enterprise-repo-nag" },
    { severity: "warning", category: "Backup Protection", rule: "unprotected-guest" },
    { severity: "warning", category: "QEMU Guest Agent", rule: "guest-agent-mismatch" },
  ]);
  assert.equal(bannerCritMixed.severity, "critical");
  assert.equal(bannerCritMixed.icon, "✕");
  assert.equal(bannerCritMixed.headlineText, "1 Critical, 3 Warnings");
  assert.equal(bannerCritMixed.breakdownText, "2 Guest Config, 2 Storage/Repo");
  assert.ok(bannerCritMixed.title.includes("1 Critical, 3 Warning, 0 Info"));

  // 17e. Resource tree meter rail constant & checkbox visibility predicate
  assert.equal(treeMod.TREE_METER_RAIL_WIDTH_PX, 58);
  assert.equal(
    treeMod.shouldShowTreeCheckbox({
      checkable: false,
      selectMode: true,
      checked: true,
      hovered: true,
      focusedWithin: true,
    }),
    false
  );
  assert.equal(
    treeMod.shouldShowTreeCheckbox({
      checkable: true,
      selectMode: false,
      checked: false,
      hovered: false,
      focusedWithin: false,
    }),
    false
  );
  assert.equal(treeMod.shouldShowTreeCheckbox({ checkable: true, selectMode: true }), true);
  assert.equal(treeMod.shouldShowTreeCheckbox({ checkable: true, checked: true }), true);
  assert.equal(treeMod.shouldShowTreeCheckbox({ checkable: true, hovered: true }), true);
  assert.equal(treeMod.shouldShowTreeCheckbox({ checkable: true, focusedWithin: true }), true);
}

// ============================================================================
// 18. Stage S1 — Preferences Engine, Dynamic Thresholds & Zero-Hardcode Helpers
// ============================================================================
{
  const prefsMod = await import("../web/js/lib/prefs.js");
  const apiMod = await import("../web/js/lib/api.js");
  const advisorMod = await import("../web/js/lib/advisor.js");
  const fwSimMod = await import("../web/js/ui/firewall-sim.js");
  const fleetMod = await import("../web/js/ui/fleet-switcher.js");
  const pwaMod = await import("../web/js/ui/pwa-notify.js");

  // Provide an isolated in-memory localStorage shim for Node tests
  const memStore = new Map();
  const prevLs = globalThis.localStorage;
  globalThis.localStorage = {
    getItem: (k) => (memStore.has(k) ? memStore.get(k) : null),
    setItem: (k, v) => memStore.set(k, String(v)),
    removeItem: (k) => memStore.delete(k),
    clear: () => memStore.clear(),
  };

  try {
    // 18a. Brand resolution & server default extraction
    assert.equal(prefsMod.resolveBrandTitle(null), "PVE Panel");
    assert.equal(prefsMod.resolveBrandTitle({ brand_title: "  " }), "PVE Panel");
    assert.equal(prefsMod.resolveBrandTitle({ brand_title: "Orion Ops" }), "Orion Ops");

    const sampleMeta = {
      brand_title: "Orion Ops",
      public_mode: false,
      profile_label: "Local / LAN Comfort",
      listen: { host: "127.0.0.1", port: 9443, address: "127.0.0.1:9443" },
      pve_port: 8443,
      pve_ports: [8443],
      management_ports: [8443, 9443, 22],
      failover: { active_url: "https://pve-01.example.internal:8443", total_nodes: 2 },
      poll_interval_ms: 2500,
      ws_keepalive_secs: 30,
      session_idle_mins: 480,
      remember_me_days: 7,
      max_login_failures: 5,
      login_window_secs: 300,
      ban_duration_secs: 900,
      advisor_mem_warn_pct: 88,
      advisor_storage_warn_pct: 82,
      advisor_snapshot_age_days: 21,
      tls_enabled: false,
      tls_mode: "disabled",
      data_dir: "./data",
    };
    const srvDefs = prefsMod.extractServerDefaultsFromMeta(sampleMeta);
    assert.deepEqual(srvDefs, {
      advisorMemWarnPct: 88,
      advisorStorageWarnPct: 82,
      advisorSnapshotAgeDays: 21,
      consoleFontSize: 13,
      consoleScrollback: 5000,
      consoleCopyOnSelect: false,
    });

    // 18b. Validation rejects out-of-range inputs and accepts clean overrides
    assert.equal(
      prefsMod.validatePrefsInput({
        advisorMemWarnPct: 0,
        advisorStorageWarnPct: 85,
        advisorSnapshotAgeDays: 14,
        consoleFontSize: 13,
        consoleScrollback: 5000,
      }).valid,
      false
    );
    assert.equal(
      prefsMod.validatePrefsInput({
        advisorMemWarnPct: 85,
        advisorStorageWarnPct: 80,
        advisorSnapshotAgeDays: 14,
        consoleFontSize: 16,
        consoleScrollback: 10000,
        consoleCopyOnSelect: true,
      }).valid,
      true
    );

    // 18c. Sanitization drops corrupt/out-of-range stored values gracefully
    const sanitized = prefsMod.sanitizeStoredPrefs({
      advisorMemWarnPct: 120,
      advisorStorageWarnPct: 77,
      advisorSnapshotAgeDays: "bad",
      consoleFontSize: 18,
      consoleScrollback: 200,
      consoleCopyOnSelect: true,
    });
    assert.equal(sanitized.advisorMemWarnPct, undefined);
    assert.equal(sanitized.advisorStorageWarnPct, 77);
    assert.equal(sanitized.advisorSnapshotAgeDays, undefined);
    assert.equal(sanitized.consoleFontSize, 18);
    assert.equal(sanitized.consoleScrollback, undefined);
    assert.equal(sanitized.consoleCopyOnSelect, true);

    // 18d. Save / Reset preserves unrelated localStorage keys & notifies subscribers
    globalThis.localStorage.setItem("pve_panel_unrelated_key", "keep-me");
    let subCalls = 0;
    const unsub = prefsMod.subscribePrefs(() => {
      subCalls += 1;
    });
    const saved = prefsMod.saveStoredPrefs(
      {
        advisorMemWarnPct: 80,
        advisorStorageWarnPct: 75,
        advisorSnapshotAgeDays: 10,
        consoleFontSize: 15,
        consoleScrollback: 8000,
        consoleCopyOnSelect: true,
      },
      sampleMeta
    );
    assert.equal(saved.ok, true);
    assert.equal(saved.effective.advisorMemWarnPct, 80);
    assert.equal(saved.effective.advisorSnapshotAgeDays, 10);
    assert.equal(saved.effective.consoleFontSize, 15);
    assert.equal(saved.effective.consoleCopyOnSelect, true);
    assert.equal(subCalls, 1);

    const afterAdvReset = prefsMod.resetAdvisorThresholdOverrides(sampleMeta);
    assert.equal(afterAdvReset.advisorMemWarnPct, 88);
    assert.equal(afterAdvReset.advisorStorageWarnPct, 82);
    assert.equal(afterAdvReset.advisorSnapshotAgeDays, 21);
    assert.equal(afterAdvReset.consoleFontSize, 15);

    const afterFullReset = prefsMod.resetStoredPrefs(sampleMeta);
    assert.equal(afterFullReset.consoleFontSize, 13);
    assert.equal(afterFullReset.consoleScrollback, 5000);
    assert.equal(afterFullReset.consoleCopyOnSelect, false);
    assert.equal(globalThis.localStorage.getItem("pve_panel_unrelated_key"), "keep-me");
    unsub();

    // 18e. Read-only Server Profile summary handles both null and populated meta
    const nullProfile = prefsMod.formatServerProfileSummary(null);
    assert.equal(nullProfile.brandTitle, "PVE Panel");
    assert.equal(nullProfile.profileMode, "Local / LAN Comfort");
    assert.equal(nullProfile.bindAddress, "—");
    const fullProfile = prefsMod.formatServerProfileSummary(sampleMeta);
    assert.equal(fullProfile.brandTitle, "Orion Ops");
    assert.equal(fullProfile.profileMode, "Local / LAN Comfort");
    assert.equal(fullProfile.bindAddress, "127.0.0.1:9443");
    assert.equal(fullProfile.wsKeepaliveText, "30 s");
    assert.ok(fullProfile.sessionPolicyText.includes("480 min"));

    // 18f. Advisor threshold sensitivity (memWarnPct, storageWarnPct, snapshotAgeDays)
    const nowSec = Math.floor(Date.now() / 1000);
    const snapGuests = [{ id: "qemu/100", type: "qemu", vmid: 100, node: "pve-01", name: "k8s-cp-01" }];
    const snapDetails = [
      { type: "qemu", vmid: 100, snapshots: [{ name: "snap-20d", snaptime: nowSec - 20 * 86400 }] },
    ];
    assert.equal(advisorMod.evaluateAgedSnapshots(snapGuests, snapDetails, nowSec, 30).length, 0);
    assert.equal(advisorMod.evaluateAgedSnapshots(snapGuests, snapDetails, nowSec, 14).length, 1);

    const memNodes = [{ node: "pve-01", status: "online", maxmem: 100 * 1024 ** 3 }];
    const memGuests = [{ vmid: 100, type: "qemu", node: "pve-01", status: "running", maxmem: 86 * 1024 ** 3 }];
    assert.equal(advisorMod.evaluateMemoryOvercommit(memNodes, memGuests, 90).length, 0);
    assert.equal(advisorMod.evaluateMemoryOvercommit(memNodes, memGuests, 85).length, 1);

    const storList = [
      { id: "storage/pve-01/nvme", storage: "nvme", node: "pve-01", disk: 800, maxdisk: 1000 },
    ];
    assert.equal(advisorMod.evaluateStorageAndRepoHealth(storList, [], 85).length, 0);
    assert.equal(advisorMod.evaluateStorageAndRepoHealth(storList, [], 78).length, 1);

    // 18g. Firewall simulator dynamic PVE port preset resolution (zero hardcoded 8006)
    assert.equal(fwSimMod.resolveActivePvePort(sampleMeta), 8443);
    assert.equal(
      fwSimMod.resolveActivePvePort(sampleMeta, { active_url: "http://127.0.0.1:54321" }),
      54321
    );
    const dynPresets = fwSimMod.buildFirewallSimPresets({
      meta: sampleMeta,
      failover: { active_url: "http://127.0.0.1:54321" },
    });
    const pvePreset = dynPresets.find((p) => p.id === "pve");
    assert.equal(pvePreset.label, "PVE :54321");
    assert.equal(pvePreset.dest_port, 54321);
    const applied = fwSimMod.applyPresetToFormState({}, "pve", {
      meta: sampleMeta,
      failover: { active_url: "http://127.0.0.1:54321" },
    });
    assert.equal(applied.dest_port, "54321");

    // 18h. Fleet switcher validation message & PWA notification custom brand prefix
    const emptyFleet = fleetMod.validateClusterProfileInput({
      id: "lab-1",
      name: "Lab 1",
      pveUrls: "",
    });
    assert.equal(emptyFleet.valid, false);
    assert.ok(!emptyFleet.errors.join(" ").includes(":8006"));
    const notif = pwaMod.formatTaskNotification(
      { upid: "UPID:pve-01:00001:00002:00003:vzdump:100:root@pam:", status: "OK" },
      "Orion Ops"
    );
    assert.ok(notif.title.startsWith("Orion Ops · "));

    // 18i. Command Palette `settings` command & catalog entry
    const palSettings = paletteMod.parsePaletteCommand("settings", {});
    assert.equal(palSettings.kind, "settings");
    assert.equal(palSettings.valid, true);
    const palPrefs = paletteMod.parsePaletteCommand("/prefs", {});
    assert.equal(palPrefs.kind, "settings");
    assert.ok(
      paletteMod.COMMAND_HELP_ITEMS.some((it) => it.syntax.includes("settings"))
    );
  } finally {
    if (prevLs === undefined) {
      delete globalThis.localStorage;
    } else {
      globalThis.localStorage = prevLs;
    }
  }
}

// ---------------------------------------------------------------------------
// 19. Stage S2: Dual-Profile Security Engine (Remember-Me, 429 Retry-After, Profile/TLS Summary)
// ---------------------------------------------------------------------------
{
  const prefsMod = await import("../web/js/lib/prefs.js");
  const apiMod = await import("../web/js/lib/api.js");

  // 19a. Login remember-me defaults & dynamic days label
  const localDef = prefsMod.resolveLoginRememberDefaults(null);
  assert.equal(localDef.publicMode, false);
  assert.equal(localDef.defaultChecked, true);
  assert.equal(localDef.rememberMeDays, 7);
  assert.equal(localDef.labelText, "Keep me signed in for 7 days");

  const oneDayDef = prefsMod.resolveLoginRememberDefaults({
    public_mode: false,
    remember_me_days: 1,
  });
  assert.equal(oneDayDef.defaultChecked, true);
  assert.equal(oneDayDef.labelText, "Keep me signed in for 1 day");

  const pubDef = prefsMod.resolveLoginRememberDefaults({
    public_mode: true,
    remember_me_days: 14,
  });
  assert.equal(pubDef.publicMode, true);
  assert.equal(pubDef.defaultChecked, false);
  assert.equal(pubDef.rememberMeDays, 14);
  assert.equal(pubDef.labelText, "Keep me signed in for 14 days");

  // 19b. Retry-After duration & 429 login error banner formatting
  assert.equal(prefsMod.formatRetryAfterDuration(1), "1 second");
  assert.equal(prefsMod.formatRetryAfterDuration(45), "45 seconds");
  assert.equal(prefsMod.formatRetryAfterDuration(60), "1 minute");
  assert.equal(prefsMod.formatRetryAfterDuration(120), "2 minutes");
  assert.equal(prefsMod.formatRetryAfterDuration(125), "2m 5s");

  const rlBanner = prefsMod.formatLoginErrorBanner({
    status: 429,
    code: "RATE_LIMITED",
    message: "Too many failed login attempts",
    details: { retry_after_secs: 125 },
  });
  assert.equal(rlBanner.isRateLimited, true);
  assert.equal(rlBanner.retryAfterSecs, 125);
  assert.ok(rlBanner.text.includes("Too many failed login attempts"));
  assert.ok(rlBanner.text.includes("2m 5s"));
  assert.ok(rlBanner.text.includes("125s"));

  const authFailBanner = prefsMod.formatLoginErrorBanner({
    status: 401,
    code: "UNAUTHORIZED",
    message: "Invalid username or password",
  });
  assert.equal(authFailBanner.isRateLimited, false);
  assert.equal(authFailBanner.retryAfterSecs, null);
  assert.equal(authFailBanner.text, "Invalid username or password");

  // 19c. Server profile summary S2 real TLS/HSTS/Trusted Proxies/Profile fields (zero stale S1 text)
  const localSummary = prefsMod.formatServerProfileSummary({
    public_mode: false,
    profile_label: "Local / LAN Comfort",
    tls_enabled: false,
    tls_mode: "disabled",
    require_tfa: false,
    trusted_proxies: [],
  });
  assert.equal(localSummary.profileMode, "Local / LAN Comfort");
  assert.equal(localSummary.tlsEnabled, false);
  assert.equal(localSummary.tlsMode, "disabled");
  assert.equal(localSummary.tlsStatus, "Disabled (Plain HTTP)");
  assert.equal(localSummary.trustedProxiesCount, 0);
  assert.equal(localSummary.trustedProxiesText, "None configured (direct peer only)");
  assert.ok(!localSummary.trustedProxiesText.includes("Loopback only"));
  assert.ok(localSummary.securityPostureText.includes("HSTS inactive (HTTP)"));
  assert.ok(localSummary.securityPostureText.includes("2FA optional"));

  const pubAutoSummary = prefsMod.formatServerProfileSummary({
    public_mode: true,
    tls_enabled: true,
    tls_mode: "auto-generated",
    require_tfa: true,
    trusted_proxies: ["10.0.0.1/32"],
  });
  assert.equal(pubAutoSummary.profileMode, "Public / Internet Fortress");
  assert.equal(pubAutoSummary.tlsEnabled, true);
  assert.equal(pubAutoSummary.tlsStatus, "Enabled (TLS 1.3 · auto-generated ECDSA)");
  assert.equal(pubAutoSummary.trustedProxiesCount, 1);
  assert.ok(pubAutoSummary.securityPostureText.includes("HSTS active (TLS)"));
  assert.ok(pubAutoSummary.securityPostureText.includes("2FA required"));

  const pveReuseSummary = prefsMod.formatServerProfileSummary({
    public_mode: true,
    profile_label: "Public / Internet Fortress",
    tls_enabled: true,
    tls_mode: "pve-reused",
  });
  assert.equal(pveReuseSummary.tlsStatus, "Enabled (TLS 1.3 · PVE cert reuse)");

  const explicitSummary = prefsMod.formatServerProfileSummary({
    public_mode: false,
    tls_enabled: true,
    tls_mode: "explicit",
  });
  assert.equal(explicitSummary.tlsStatus, "Enabled (TLS 1.3 · explicit PEM)");

  // 19d. apiRequest extracts Retry-After header into ApiError.details.retry_after_secs
  const prevFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: "RATE_LIMITED",
            message: "Locked out",
          },
        }),
        {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "95",
          },
        }
      );
    let caught = null;
    try {
      await apiMod.apiPost("/api/auth/login", { username: "root", password: "bad" });
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof apiMod.ApiError);
    assert.equal(caught.status, 429);
    assert.equal(caught.code, "RATE_LIMITED");
    assert.equal(caught.details?.retry_after_secs, 95);
  } finally {
    if (prevFetch === undefined) delete globalThis.fetch;
    else globalThis.fetch = prevFetch;
  }

  // 19e. HTTP 413 returns clean Cloudflare 100 MB cap guidance pointing to Download from URL
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: "PAYLOAD_TOO_LARGE",
            message: "Request payload exceeds maximum allowed size",
          },
        }),
        { status: 413, headers: { "Content-Type": "application/json" } }
      );
    let caught = null;
    try {
      await apiMod.apiPost("/api/nodes/pve-01/storage/local/download-url", { url: "x" });
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof apiMod.ApiError);
    assert.equal(caught.status, 413);
    assert.equal(caught.code, "PAYLOAD_TOO_LARGE");
    assert.equal(caught.message, apiMod.PAYLOAD_TOO_LARGE_MESSAGE);
    assert.ok(caught.message.includes("Cloudflare"));
    assert.ok(caught.message.includes("100 MB"));
    assert.ok(caught.message.includes("Download from URL"));
  } finally {
    if (prevFetch === undefined) delete globalThis.fetch;
    else globalThis.fetch = prevFetch;
  }
}

// ============================================================================
// 20. Stage S3 DOM Sink & URI Scheme Hardening (S3-F09)
// ============================================================================
{
  const domMod = await import("../web/js/lib/dom.js");

  // 20a. isUnsafeUri blocks WHATWG control-char obfuscation, vbscript, data:text/html
  for (const dangerous of [
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "java\tscript:alert(1)",
    "java\r\nscript:alert(1)",
    " \x00java\x0bscript:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,<script>alert(1)</script>",
    "data:text/html;base64,PHNjcmlwdD4=",
  ]) {
    assert.equal(
      domMod.isUnsafeUri(dangerous),
      true,
      `Expected isUnsafeUri to block: ${JSON.stringify(dangerous)}`
    );
  }

  for (const safe of [
    "https://panel.example.internal/nodes/pve-01",
    "http://127.0.0.1:18007/",
    "/api/meta",
    "#datacenter/summary",
    "data:image/png;base64,iVBORw0KGgo=",
  ]) {
    assert.equal(
      domMod.isUnsafeUri(safe),
      false,
      `Expected isUnsafeUri to allow: ${JSON.stringify(safe)}`
    );
  }

  // 20b. el() strips blocked DOM props (case-insensitive) and unsafe URI attributes
  const prevDoc = globalThis.document;
  try {
    globalThis.document = {
      createElement(tag) {
        const attrs = new Map();
        return {
          tagName: tag.toUpperCase(),
          dataset: {},
          style: {},
          classList: { add() {} },
          _attrs: attrs,
          setAttribute(k, v) {
            attrs.set(k, String(v));
          },
          getAttribute(k) {
            return attrs.get(k) ?? null;
          },
          appendChild() {},
          addEventListener() {},
        };
      },
      createTextNode(s) {
        return { nodeType: 3, textContent: String(s) };
      },
    };

    const a = domMod.el("a", {
      href: "java\tscript:alert(1)",
      formaction: "javascript:evil()",
      "xlink:href": "vbscript:evil()",
      src: "data:text/html,<svg onload=alert(1)>",
      INNERHTML: "<img src=x onerror=alert(1)>",
      SRCDOC: "<script>alert(1)</script>",
      onclick: "alert(1)",
      title: "Safe Label",
    });
    assert.equal(a.getAttribute("href"), null);
    assert.equal(a.getAttribute("formaction"), null);
    assert.equal(a.getAttribute("xlink:href"), null);
    assert.equal(a.getAttribute("src"), null);
    assert.equal(a.getAttribute("INNERHTML"), null);
    assert.equal(a.getAttribute("SRCDOC"), null);
    assert.equal(a.getAttribute("onclick"), null);
    assert.equal(a.getAttribute("title"), "Safe Label");

    const okLink = domMod.el("a", {
      href: "https://panel.example.internal/docs",
      src: "data:image/png;base64,AAAA",
    });
    assert.equal(okLink.getAttribute("href"), "https://panel.example.internal/docs");
    assert.equal(okLink.getAttribute("src"), "data:image/png;base64,AAAA");
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  }
}

// ============================================================================
// 21. Stage M1 — In-Panel MCP Agent API Key Manager Pure Helpers
// ============================================================================
{
  const mcpMod = await import("../web/js/ui/mcp-tokens.js");

  // 21a. Scopes list
  assert.deepEqual(Array.from(mcpMod.MCP_SCOPES), ["read", "operator", "admin"]);

  // 21b. Valid form payload normalization (dedup clusters, optional expiry)
  const validRes = mcpMod.validateMcpTokenFormInput({
    name: "  claude-code-prod  ",
    scope: "OPERATOR",
    expiresDays: "90",
    allowedClusters: "prod-dc1, edge-vn, prod-dc1",
  });
  assert.equal(validRes.valid, true);
  assert.deepEqual(validRes.errors, []);
  assert.deepEqual(validRes.payload, {
    name: "claude-code-prod",
    scope: "operator",
    expires_days: 90,
    allowed_clusters: ["prod-dc1", "edge-vn"],
  });

  // 21c. Blank expiry & blank clusters allowed
  const noExp = mcpMod.validateMcpTokenFormInput({
    name: "readonly-audit",
    scope: "read",
    expiresDays: "",
    allowedClusters: "",
  });
  assert.equal(noExp.valid, true);
  assert.equal("expires_days" in noExp.payload, false);
  assert.deepEqual(noExp.payload.allowed_clusters, []);

  // 21d. Rejects empty name, control chars, unknown scope, invalid expiry, bad cluster ID
  assert.equal(mcpMod.validateMcpTokenFormInput({ name: "   ", scope: "read" }).valid, false);
  assert.equal(mcpMod.validateMcpTokenFormInput({ name: "bad\nname", scope: "read" }).valid, false);
  assert.equal(mcpMod.validateMcpTokenFormInput({ name: "ok", scope: "superadmin" }).valid, false);
  assert.equal(mcpMod.validateMcpTokenFormInput({ name: "ok", scope: "read", expiresDays: "0" }).valid, false);
  assert.equal(mcpMod.validateMcpTokenFormInput({ name: "ok", scope: "read", expiresDays: "99999" }).valid, false);
  assert.equal(
    mcpMod.validateMcpTokenFormInput({ name: "ok", scope: "read", allowedClusters: "../bad" }).valid,
    false
  );

  // 21e. Safe prefix display, CLI setup hint (dynamic origin, zero secrets) & secret scrubbing
  assert.equal(mcpMod.formatMcpTokenPrefix({ id: "tok_ab12cd34", prefix: "ab12cd34" }), "pvep_ab12cd34_…");
  assert.equal(mcpMod.formatMcpTokenPrefix("pvep_ab12cd34_SuperSecretValue"), "pvep_ab12cd34_…");

  const hintRo = mcpMod.buildMcpSetupCliHint({
    origin: "https://pve.example.internal:8443/",
    scope: "read",
    target: "cursor",
  });
  assert.ok(hintRo.includes("pve-panel mcp setup cursor --transport http --url https://pve.example.internal:8443/mcp --read-only --print"));
  assert.ok(!hintRo.includes("pvep_"));

  const scrubbed = mcpMod.scrubMcpSecretText("Bearer pvep_ab12cd34_SecretTokenPayload1234567890 done");
  assert.equal(scrubbed, "Bearer [REDACTED_MCP_TOKEN] done");
  assert.ok(!scrubbed.includes("SecretTokenPayload"));
}

// ============================================================================
// 22. Stage M2 — EN/VI i18n, OCI Reference Validator & PBS 4-State Classifier
// ============================================================================
{
  globalThis.localStorage.clear();
  const prevDoc = globalThis.document;
  globalThis.document = {
    documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
  };
  try {
    const i18nMod = await import("../web/js/lib/i18n.js");
    const enMod = await import("../web/js/locales/en.js");
    const viMod = await import("../web/js/locales/vi.js");
    const prefsMod = await import("../web/js/lib/prefs.js");

    // 22a. 100% key parity between EN_MESSAGES and VI_MESSAGES
    const enKeys = Object.keys(enMod.EN_MESSAGES).sort();
    const viKeys = Object.keys(viMod.VI_MESSAGES).sort();
    assert.ok(enKeys.length >= 60, `Expected >=60 i18n keys, got ${enKeys.length}`);
    assert.deepEqual(viKeys, enKeys, "VI_MESSAGES must have 100% key parity with EN_MESSAGES");

    // 22b. Default locale is 'en', interpolation & missing-key fallback
    i18nMod.resetLocale();
    assert.equal(i18nMod.getLocale(), "en");
    assert.equal(globalThis.document.documentElement.lang, "en");
    assert.equal(i18nMod.t("auth.rememberDays", { days: 14 }), "Keep me signed in for 14 days");
    assert.equal(i18nMod.t("missing.key.example"), "missing.key.example");

    // 22c. Live switch to 'vi' updates storage, <html lang>, and subscriber
    let lastNotified = null;
    const unsub = i18nMod.subscribeLocale((loc) => {
      lastNotified = loc;
    });
    assert.equal(i18nMod.setLocale("vi"), "vi");
    assert.equal(i18nMod.getLocale(), "vi");
    assert.equal(globalThis.document.documentElement.lang, "vi");
    assert.equal(globalThis.localStorage.getItem(i18nMod.LOCALE_STORAGE_KEY), "vi");
    assert.equal(lastNotified, "vi");
    assert.equal(i18nMod.t("auth.signIn"), "Đăng nhập");
    assert.ok(i18nMod.t("auth.rememberDays", { days: 7 }).includes("7"));
    unsub();

    // 22d. Contributor registerLocale extensibility + fallback to English for partial catalogs
    i18nMod.registerLocale("fr", {
      label: "French",
      nativeLabel: "Français",
      messages: { "auth.signIn": "Connexion" },
    });
    i18nMod.setLocale("fr");
    assert.equal(i18nMod.t("auth.signIn"), "Connexion");
    assert.equal(i18nMod.t("topbar.signOut"), enMod.EN_MESSAGES["topbar.signOut"]);

    // 22e. resetStoredPrefs resets locale to 'en' while leaving preferences key null
    prefsMod.resetStoredPrefs();
    assert.equal(i18nMod.getLocale(), "en");
    assert.equal(globalThis.localStorage.getItem("pve_panel_preferences_v1"), null);
    assert.equal(globalThis.localStorage.getItem(i18nMod.LOCALE_STORAGE_KEY), null);
  } finally {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
    globalThis.localStorage.clear();
  }

  // 22f. OCI reference validator & PBS 4-state backup protection classifier
  const storageMod = await import("../web/js/views/storage.js");
  assert.equal(storageMod.validateOciReferenceInput("docker.io/library/alpine:3.20").valid, true);
  assert.equal(
    storageMod.validateOciReferenceInput(
      "ghcr.io/org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ).valid,
    true
  );
  for (const bad of [
    "",
    "../evil:latest",
    "user:pass@docker.io/library/alpine:3.20",
    "alpine:latest;id",
    "https://docker.io/library/alpine:3.20",
  ]) {
    assert.equal(
      storageMod.validateOciReferenceInput(bad).valid,
      false,
      `Expected OCI validator to reject: ${bad}`
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  assert.equal(
    storageMod.classifyPbsBackupState({
      newestCtime: nowSec - 3600,
      verification: { state: "ok" },
      nowSecs: nowSec,
    }).state,
    "Verified"
  );
  assert.equal(
    storageMod.classifyPbsBackupState({
      newestCtime: nowSec - 3600,
      verification: { state: "failed" },
      nowSecs: nowSec,
    }).state,
    "Unverified"
  );
  assert.equal(
    storageMod.classifyPbsBackupState({
      newestCtime: nowSec - 10 * 86400,
      verification: { state: "ok" },
      nowSecs: nowSec,
    }).state,
    "Stale > 7d"
  );
  assert.equal(
    storageMod.classifyPbsBackupState({
      newestCtime: null,
      jobCovered: false,
      nowSecs: nowSec,
    }).state,
    "Unprotected"
  );
}

// ============================================================================
// 23. Stage M3 — Config Schema v2 Summary, Update/CVE Formatter & URL Guard
// ============================================================================
{
  const prefsMod = await import("../web/js/lib/prefs.js");

  // 23a. Server profile exposes configSchemaVersion & configSchemaText
  const prof = prefsMod.formatServerProfileSummary({
    panel: { version: "0.1.0" },
    config_schema_version: 2,
    public_mode: false,
  });
  assert.equal(prof.configSchemaVersion, 2);
  assert.equal(prof.configSchemaText, "v2");

  // 23b. sanitizeAdvisoryUrl accepts safe HTTP(S) and blocks dangerous schemes
  assert.equal(
    prefsMod.sanitizeAdvisoryUrl("https://github.com/darkness184/pve-panel/security/advisories/GHSA-1"),
    "https://github.com/darkness184/pve-panel/security/advisories/GHSA-1"
  );
  for (const badUrl of [
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "ftp://example.com/advisory",
    "https://example.com/bad url",
    "",
    null,
  ]) {
    assert.equal(
      prefsMod.sanitizeAdvisoryUrl(badUrl),
      null,
      `Expected sanitizeAdvisoryUrl to reject: ${String(badUrl)}`
    );
  }

  // 23c. formatUpdateStatusSummary parses normal, security advisory, and container states
  const upToDate = prefsMod.formatUpdateStatusSummary({
    panel: { version: "0.1.0" },
    in_container: true,
    self_update_supported: false,
    update_status: {
      enabled: true,
      channel: "stable",
      current_version: "0.1.0",
      latest_version: "0.1.0",
      update_available: false,
      security_advisory_required: false,
    },
  });
  assert.equal(upToDate.statusKey, "up-to-date");
  assert.equal(upToDate.securityAdvisoryRequired, false);
  assert.equal(upToDate.inContainer, true);
  assert.equal(upToDate.selfUpdateSupported, false);

  const cveMeta = prefsMod.formatUpdateStatusSummary({
    panel: { version: "0.1.0" },
    in_container: false,
    self_update_supported: true,
    security_advisory_required: true,
    security_min_version: "0.2.0",
    cve_ids: ["CVE-2026-99999"],
    advisory_url: "javascript:alert(1)",
    advisory_notes_summary: "Critical\x00 patch required",
    update_status: {
      enabled: true,
      channel: "stable",
      current_version: "0.1.0",
      latest_version: "0.2.0",
      update_available: true,
      security_advisory_required: true,
    },
  });
  assert.equal(cveMeta.statusKey, "security");
  assert.equal(cveMeta.securityAdvisoryRequired, true);
  assert.equal(cveMeta.securityMinVersion, "0.2.0");
  assert.deepEqual(cveMeta.cveIds, ["CVE-2026-99999"]);
  assert.equal(cveMeta.advisoryUrl, null);
  assert.equal(cveMeta.advisoryNotesSummary, "Critical patch required");
  assert.equal(cveMeta.selfUpdateSupported, true);

  // 23d. U21-3 flat /api/system/update payload fields parse correctly
  const flatStatus = prefsMod.formatUpdateStatusSummary({
    current_version: "0.2.1",
    latest_version: "9.9.9",
    update_available: true,
    security_required: true,
    security_min_version: "9.9.9",
    cve_ids: ["CVE-2026-99999"],
    checked_at: "2026-01-02T03:04:05Z",
    release_url: "https://github.com/darkness184/pve-panel/releases/tag/v9.9.9",
    runtime_mode: "Host Service",
    self_update_writable: true,
    upgrade_command: "pve-panel self-update --yes && systemctl restart pve-panel",
  });
  assert.equal(flatStatus.currentVersion, "0.2.1");
  assert.equal(flatStatus.latestVersion, "9.9.9");
  assert.equal(flatStatus.updateAvailable, true);
  assert.equal(flatStatus.securityAdvisoryRequired, true);
  assert.equal(flatStatus.lastCheckedAt, "2026-01-02T03:04:05Z");
  assert.equal(
    flatStatus.releaseUrl,
    "https://github.com/darkness184/pve-panel/releases/tag/v9.9.9"
  );
  assert.equal(flatStatus.runtimeMode, "Host Service");
  assert.equal(flatStatus.selfUpdateSupported, true);
  assert.equal(flatStatus.selfUpdateWritable, true);
  assert.equal(flatStatus.statusKey, "security");

  // 23e. U21-3 per-version update toast snooze helpers
  prefsMod.clearUpdateSnooze();
  assert.equal(prefsMod.isUpdateVersionSnoozed("9.9.9"), false);
  assert.equal(prefsMod.snoozeUpdateVersion("v9.9.9"), true);
  assert.equal(prefsMod.getSnoozedUpdateVersion(), "9.9.9");
  assert.equal(prefsMod.isUpdateVersionSnoozed("9.9.9"), true);
  assert.equal(prefsMod.isUpdateVersionSnoozed("v9.9.9"), true);
  assert.equal(prefsMod.isUpdateVersionSnoozed("9.9.10"), false);
  assert.equal(prefsMod.clearUpdateSnooze(), true);
  assert.equal(prefsMod.isUpdateVersionSnoozed("9.9.9"), false);
}

// ============================================================================
// 24. Wave 7 Stage R1 — Standalone Single-Node Quorum & Perl Flex Booleans
// ============================================================================
{
  const storeMod = await import("../web/js/lib/store.js");
  const dcMod = await import("../web/js/views/datacenter.js");
  const fleetMod = await import("../web/js/ui/fleet-switcher.js");

  // 24a. parseFlexBool handles Perl ints, strings, booleans, and rejects JS Boolean("0") trap
  for (const truthy of [true, 1, "1", "true", "TRUE", "yes", "on", " 1 "]) {
    assert.equal(storeMod.parseFlexBool(truthy), true, `Expected truthy: ${String(truthy)}`);
  }
  for (const falsy of [false, 0, "0", "false", "FALSE", "no", "off", " 0 "]) {
    assert.equal(storeMod.parseFlexBool(falsy), false, `Expected falsy: ${String(falsy)}`);
  }
  for (const invalid of [null, undefined, "", "maybe", 2, {}]) {
    assert.equal(storeMod.parseFlexBool(invalid), null, `Expected null: ${String(invalid)}`);
  }

  // 24b. Standalone single-node online (from cluster_status with NO cluster row)
  const standaloneStatus = storeMod.deriveQuorumStatus(
    [{ type: "node", name: "pve-solo", online: "1" }],
    []
  );
  assert.equal(standaloneStatus.standalone, true);
  assert.equal(standaloneStatus.quorate, true);
  assert.equal(standaloneStatus.onlineNodes, 1);
  assert.equal(standaloneStatus.totalNodes, 1);
  assert.equal(standaloneStatus.label, "1/1 Quorate (Standalone)");
  assert.equal(standaloneStatus.variant, "ok");

  // 24c. Standalone single-node online fallback from resources when cluster_status is empty
  const standaloneFallback = storeMod.deriveQuorumStatus([], [
    { type: "node", node: "pve-solo", status: "online" },
  ]);
  assert.equal(standaloneFallback.standalone, true);
  assert.equal(standaloneFallback.quorate, true);
  assert.equal(standaloneFallback.label, "1/1 Quorate (Standalone)");
  assert.equal(standaloneFallback.variant, "ok");

  // 24d. Standalone single-node offline => red err
  const standaloneOffline = storeMod.deriveQuorumStatus(
    [{ type: "node", name: "pve-solo", online: "0" }],
    []
  );
  assert.equal(standaloneOffline.standalone, true);
  assert.equal(standaloneOffline.quorate, false);
  assert.equal(standaloneOffline.variant, "err");

  // 24e. Clustered quorate with Perl string "1" vs non-quorate with Perl string "0"
  const clusteredOk = storeMod.deriveQuorumStatus(
    [
      { type: "cluster", name: "prod-dc1", quorate: "1" },
      { type: "node", name: "pve-01", online: "1" },
      { type: "node", name: "pve-02", online: 1 },
    ],
    []
  );
  assert.equal(clusteredOk.standalone, false);
  assert.equal(clusteredOk.quorate, true);
  assert.equal(clusteredOk.variant, "ok");

  const clusteredDegraded = storeMod.deriveQuorumStatus(
    [
      { type: "cluster", name: "prod-dc1", quorate: "0" },
      { type: "node", name: "pve-01", online: "1" },
      { type: "node", name: "pve-02", online: "0" },
    ],
    []
  );
  assert.equal(clusteredDegraded.standalone, false);
  assert.equal(clusteredDegraded.quorate, false);
  assert.equal(clusteredDegraded.variant, "err");

  // 24f. Multi-node without cluster row must NOT report standalone or quorate
  const brokenMulti = storeMod.deriveQuorumStatus(
    [
      { type: "node", name: "pve-01", online: 1 },
      { type: "node", name: "pve-02", online: 1 },
    ],
    []
  );
  assert.equal(brokenMulti.standalone, false);
  assert.equal(brokenMulti.quorate, false);
  assert.equal(brokenMulti.variant, "err");

  // 24g. computeQuorumHealth renders healthy green standalone badge and red on non-quorate
  const qSolo = dcMod.computeQuorumHealth(1, 1, true, true);
  assert.equal(qSolo.variant, "ok");
  assert.equal(qSolo.pct, 100);
  assert.equal(qSolo.standalone, true);
  assert.equal(qSolo.label, "1/1 Quorate (Standalone)");

  const qSoloOff = dcMod.computeQuorumHealth(0, 1, false, true);
  assert.equal(qSoloOff.variant, "err");
  assert.equal(qSoloOff.standalone, true);

  const qClusterPerlZero = dcMod.computeQuorumHealth(1, 2, "0", false);
  assert.equal(qClusterPerlZero.variant, "err");

  // 24h. Fleet Galaxy aggregates standalone single-node cluster as quorate & standalone
  const agg = fleetMod.aggregateFleetGalaxyMetrics([
    {
      id: "home-solo",
      name: "Home Solo",
      snapshot: {
        connected: true,
        cluster_status: [{ type: "node", name: "pve-solo", online: "1" }],
        resources: [
          { type: "node", node: "pve-solo", status: "online", cpu: 0.1, maxcpu: 8, mem: 4e9, maxmem: 16e9 },
          { type: "storage", id: "storage/pve-solo/local", storage: "local", shared: "0", disk: 1e9, maxdisk: 10e9 },
        ],
      },
    },
    {
      id: "broken-cluster",
      name: "Broken Cluster",
      snapshot: {
        connected: true,
        cluster_status: [
          { type: "cluster", name: "broken", quorate: "0" },
          { type: "node", name: "n1", online: "1" },
          { type: "node", name: "n2", online: "0" },
        ],
        resources: [
          { type: "node", node: "n1", status: "online", cpu: 0.1, maxcpu: 4, mem: 1e9, maxmem: 8e9 },
          { type: "node", node: "n2", status: "offline", cpu: 0, maxcpu: 4, mem: 0, maxmem: 8e9 },
        ],
      },
    },
  ]);
  assert.equal(agg.totals.quorateClusters, 1);
  const soloCard = agg.perCluster.find((c) => c.id === "home-solo");
  assert.equal(soloCard.standalone, true);
  assert.equal(soloCard.quorate, true);
  assert.equal(soloCard.quorumLabel, "1/1 Quorate (Standalone)");
  const brokenCard = agg.perCluster.find((c) => c.id === "broken-cluster");
  assert.equal(brokenCard.standalone, false);
  assert.equal(brokenCard.quorate, false);
}

// ============================================================================
// 25. Wave 7 Stage R3 — Host Sensors Badges & 1-Click pveum Token Wizard
// ============================================================================
{
  const i18nMod = await import("../web/js/lib/i18n.js");
  const enMod = await import("../web/js/locales/en.js");
  const viMod = await import("../web/js/locales/vi.js");
  const nodeMod = await import("../web/js/views/node.js");
  const pveumMod = await import("../web/js/ui/pveum-wizard.js");

  // 25a. Explicit EN/VI parity for sensors.* and pveum.* keys
  const r3Keys = Object.keys(enMod.EN_MESSAGES).filter(
    (k) => k.startsWith("sensors.") || k.startsWith("pveum.")
  );
  assert.ok(r3Keys.length >= 25, `Expected >=25 R3 i18n keys, got ${r3Keys.length}`);
  for (const key of r3Keys) {
    assert.ok(
      typeof viMod.VI_MESSAGES[key] === "string" && viMod.VI_MESSAGES[key].length > 0,
      `Missing VI translation for R3 key: ${key}`
    );
  }

  // 25b. Temperature threshold classification (<70 ok, 70-84 warn, >=85 err)
  assert.equal(nodeMod.classifySensorTemp(41.0), "ok");
  assert.equal(nodeMod.classifySensorTemp(69.9), "ok");
  assert.equal(nodeMod.classifySensorTemp(70.0), "warn");
  assert.equal(nodeMod.classifySensorTemp(84.9), "warn");
  assert.equal(nodeMod.classifySensorTemp(85.0), "err");
  assert.equal(nodeMod.classifySensorTemp(98.0), "err");
  assert.equal(nodeMod.classifySensorTemp(NaN), "muted");

  // 25c. Node sensors model formatting, sanitization & EN/VI localization
  const prevDoc = globalThis.document;
  globalThis.document = {
    documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
  };
  try {
    i18nMod.setLocale("en");
    const sampleSensors = {
      available: true,
      hottest_celsius: 58.5,
      temperatures: [
        { label: "Package\tid\x07 0", celsius: 58.5, source: "hwmon:coretemp" },
        { label: "NVMe Composite", celsius: 41.0, source: "hwmon:nvme" },
      ],
      power_watts: 64.2,
      power_components: [
        { label: "package-0", watts: 48.7, source: "rapl" },
        { label: "dram", watts: 15.5, source: "rapl" },
      ],
      collected_at: 1735689600,
    };
    const mEn = nodeMod.formatNodeSensorsModel(sampleSensors);
    assert.equal(mEn.available, true);
    assert.equal(mEn.tempBadge.text, "Thermal: 58.5°C");
    assert.equal(mEn.tempBadge.variant, "ok");
    assert.equal(mEn.powerBadge.text, "Power: 64.2 W");
    assert.equal(mEn.temperatures[0].label, "Package id 0");
    assert.ok(mEn.tooltip.includes("Package id 0: 58.5°C"));
    assert.ok(mEn.tooltip.includes("package-0: 48.7 W"));

    i18nMod.setLocale("vi");
    const mVi = nodeMod.formatNodeSensorsModel({
      ...sampleSensors,
      hottest_celsius: 86.2,
    });
    assert.equal(mVi.tempBadge.text, "Nhiệt độ: 86.2°C");
    assert.equal(mVi.tempBadge.variant, "err");
    assert.equal(mVi.powerBadge.text, "Công suất: 64.2 W");

    assert.equal(nodeMod.formatNodeSensorsModel(null).available, false);
    assert.equal(nodeMod.formatNodeSensorsModel({ available: false }).available, false);

    // 25d. 1-Click pveum command exactness across all 3 presets
    i18nMod.setLocale("en");
    const aud = pveumMod.buildPveumCommand({ preset: "auditor" });
    assert.equal(aud.valid, true);
    assert.equal(aud.requiresWarning, false);
    assert.equal(
      aud.command,
      "pveum user token add 'root@pam' 'pvepanel' --privsep 1 && pveum acl modify / --tokens 'root@pam!pvepanel' --roles 'PVEAuditor'"
    );

    const op = pveumMod.buildPveumCommand({ preset: "operator" });
    assert.equal(op.valid, true);
    assert.equal(op.requiresWarning, false);
    assert.equal(
      op.command,
      "pveum user token add 'root@pam' 'pvepanel' --privsep 1 && pveum acl modify / --tokens 'root@pam!pvepanel' --roles 'PVEVMAdmin,PVEDatastoreUser,PVEAuditor'"
    );

    const adm = pveumMod.buildPveumCommand({ preset: "admin" });
    assert.equal(adm.valid, true);
    assert.equal(adm.requiresWarning, true);
    assert.equal(
      adm.command,
      "pveum user token add 'root@pam' 'pvepanel' --privsep 1 && pveum acl modify / --tokens 'root@pam!pvepanel' --roles 'Administrator'"
    );

    // 25e. Dynamic username, realm, and tokenid updates
    const dyn = pveumMod.buildPveumCommand({
      username: "ops.user-1",
      realm: "pve",
      tokenid: "ci_runner-01",
      preset: "operator",
    });
    assert.equal(dyn.valid, true);
    assert.equal(
      dyn.command,
      "pveum user token add 'ops.user-1@pve' 'ci_runner-01' --privsep 1 && pveum acl modify / --tokens 'ops.user-1@pve!ci_runner-01' --roles 'PVEVMAdmin,PVEDatastoreUser,PVEAuditor'"
    );

    // 25f. Strict injection & invalid character rejection (spaces, quotes, shell metachars, control chars)
    const badPayloads = [
      "",
      " root",
      "root ",
      "ro ot",
      "root'evil",
      'root"evil',
      "root;id",
      "root&id",
      "root|id",
      "root$(id)",
      "root`id`",
      "root\\x",
      "root/x",
      "root\nid",
      "root\x00",
    ];
    for (const bad of badPayloads) {
      const rU = pveumMod.buildPveumCommand({ username: bad, realm: "pam", tokenid: "pvepanel", preset: "auditor" });
      assert.equal(rU.valid, false, `Expected username rejection for ${JSON.stringify(bad)}`);
      assert.equal(rU.command, "");

      const rR = pveumMod.buildPveumCommand({ username: "root", realm: bad, tokenid: "pvepanel", preset: "auditor" });
      assert.equal(rR.valid, false, `Expected realm rejection for ${JSON.stringify(bad)}`);
      assert.equal(rR.command, "");

      const rT = pveumMod.buildPveumCommand({ username: "root", realm: "pam", tokenid: bad, preset: "auditor" });
      assert.equal(rT.valid, false, `Expected tokenid rejection for ${JSON.stringify(bad)}`);
      assert.equal(rT.command, "");
    }
    // Token ID must start with a letter; length limits enforced; unknown preset rejected
    assert.equal(pveumMod.buildPveumCommand({ tokenid: "1tok" }).valid, false);
    assert.equal(pveumMod.buildPveumCommand({ tokenid: "-tok" }).valid, false);
    assert.equal(pveumMod.buildPveumCommand({ username: "a".repeat(65) }).valid, false);
    assert.equal(pveumMod.buildPveumCommand({ realm: "r".repeat(33) }).valid, false);
    assert.equal(pveumMod.buildPveumCommand({ tokenid: "t".repeat(65) }).valid, false);
    assert.equal(pveumMod.buildPveumCommand({ preset: "superuser" }).valid, false);

    // 25g. Pure-DOM textContent-safe createPveumWizard behavior (admin warning + error disables copy)
    const prevNodeCtor = globalThis.Node;
    class FakeNode {
      constructor(tag) {
        this.tagName = tag;
        this.children = [];
        this.dataset = {};
        this.attrs = {};
        this.style = {};
        this.listeners = new Map();
        this.classList = {
          set: new Set(),
          toggle(cls, force) {
            if (force) this.set.add(cls);
            else this.set.delete(cls);
          },
        };
        this.textContent = "";
        this.value = "";
        this.hidden = false;
        this.disabled = false;
      }
      appendChild(child) {
        this.children.push(child);
        return child;
      }
      setAttribute(k, v) {
        this.attrs[k] = String(v);
      }
      addEventListener(type, fn) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(fn);
      }
      dispatch(type, ev = {}) {
        for (const fn of this.listeners.get(type) || []) fn({ target: this, ...ev });
      }
      find(pred) {
        if (pred(this)) return this;
        for (const ch of this.children) {
          if (ch instanceof FakeNode) {
            const found = ch.find(pred);
            if (found) return found;
          }
        }
        return null;
      }
    }
    globalThis.Node = FakeNode;
    globalThis.document = {
      documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
      createElement: (tag) => new FakeNode(tag),
      createTextNode: (txt) => {
        const n = new FakeNode("#text");
        n.textContent = String(txt);
        return n;
      },
    };
    try {
      const wiz = pveumMod.createPveumWizard({ mountId: "unit", collapsed: true });
      const toggle = wiz.element.find((n) => n.dataset.pveumToggle === "1");
      const body = wiz.element.find((n) => n.dataset.pveumBody === "1");
      const adminBtn = wiz.element.find((n) => n.dataset.pveumPreset === "admin");
      const adminWarn = wiz.element.find((n) => n.dataset.pveumAdminWarning === "1");
      const userInp = wiz.element.find((n) => n.dataset.pveumInput === "username");
      const cmdCode = wiz.element.find((n) => n.dataset.pveumCommand === "1");
      const errBox = wiz.element.find((n) => n.dataset.pveumError === "1");
      const copyBtn = wiz.element.find((n) => n.dataset.pveumCopy === "1");

      assert.equal(body.hidden, true);
      toggle.dispatch("click");
      assert.equal(body.hidden, false);
      assert.equal(adminWarn.hidden, true);

      adminBtn.dispatch("click");
      assert.equal(adminWarn.hidden, false);
      assert.ok(cmdCode.textContent.includes("--roles 'Administrator'"));

      // Injection attempt clears command, disables Copy, shows localized error
      userInp.value = "root;rm -rf /";
      userInp.dispatch("input");
      assert.equal(cmdCode.textContent, "");
      assert.equal(copyBtn.disabled, true);
      assert.equal(errBox.hidden, false);

      // Valid recovery re-enables Copy & renders exact command
      userInp.value = "deploy_bot";
      userInp.dispatch("input");
      assert.equal(copyBtn.disabled, false);
      assert.equal(errBox.hidden, true);
      assert.ok(cmdCode.textContent.includes("'deploy_bot@pam!pvepanel'"));

      wiz.destroy();
    } finally {
      if (prevNodeCtor === undefined) delete globalThis.Node;
      else globalThis.Node = prevNodeCtor;
    }
  } finally {
    i18nMod.resetLocale();
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  }
}

// =============================================================================
// 26. v0.2.0 — Living Stellar Cosmos 3D Engine & Self-Telemetry Unit Tests
// =============================================================================
{
  const prismMod = await import("../web/js/ui/prism-3d.js");
  const prefsMod = await import("../web/js/lib/prefs.js");
  const i18nMod = await import("../web/js/lib/i18n.js");

  // 26a. Lens modes & Reactor Sun thermal/CPU appearance
  assert.deepEqual(
    prismMod.LENS_MODES.map((m) => m.id),
    ["cosmos", "basalt"]
  );
  const coolSun = prismMod.computeReactorSunAppearance({
    cpu: 0.15,
    status: "online",
    sensors: { available: true, hottest_celsius: 46.0, power_watts: 38.5 },
  });
  const hotSun = prismMod.computeReactorSunAppearance({
    cpu: 0.88,
    status: "online",
    sensors: { available: true, hottest_celsius: 88.4, power_watts: 142.0 },
  });
  assert.equal(coolSun.thermalTempC, 46.0);
  assert.equal(coolSun.powerWatts, 38.5);
  assert.equal(coolSun.heatLevel, "ok");
  assert.equal(hotSun.thermalTempC, 88.4);
  assert.equal(hotSun.powerWatts, 142.0);
  assert.equal(hotSun.heatLevel, "err");
  assert.ok(hotSun.coronaScale > coolSun.coronaScale, "Hotter/busier reactor sun should have larger corona");
  assert.notEqual(coolSun.rimHex, hotSun.rimHex);

  // 26b. Stellar Cosmos scene builder (Reactor Suns, orbiting guests, snapshot moonlets, stopped asteroids, storage arcs, I/O beams)
  const cosmosNodes = [
    { id: "node/pve-01", type: "node", node: "pve-01", status: "online", cpu: 0.32, maxcpu: 16, mem: 24e9, maxmem: 64e9, sensors: { available: true, hottest_celsius: 58.5, power_watts: 64.2 } },
    { id: "node/pve-02", type: "node", node: "pve-02", status: "online", cpu: 0.65, maxcpu: 16, mem: 48e9, maxmem: 64e9, sensors: { available: true, hottest_celsius: 76.2, power_watts: 98.4 } },
  ];
  const cosmosGuests = [
    { id: "qemu/100", type: "qemu", vmid: 100, node: "pve-01", name: "k8s-cp-01", status: "running", cpu: 0.42, maxcpu: 8, mem: 12e9, maxmem: 16e9, diskread: 12e6, diskwrite: 8e6, netin: 4e6, netout: 3e6 },
    { id: "lxc/200", type: "lxc", vmid: 200, node: "pve-01", name: "edge-proxy", status: "running", cpu: 0.12, maxcpu: 2, mem: 1e9, maxmem: 2e9, diskread: 1e6, diskwrite: 1e6, netin: 2e6, netout: 2e6 },
    { id: "qemu/109", type: "qemu", vmid: 109, node: "pve-02", name: "cold-archive", status: "stopped", cpu: 0, maxcpu: 4, mem: 0, maxmem: 8e9 },
  ];
  const cosmosStorages = [
    { id: "storage/pve-01/local-nvme", type: "storage", node: "pve-01", storage: "local-nvme", status: "available", disk: 400e9, maxdisk: 1e12, content: "images,rootdir" },
    { id: "storage/pve-02/pbs-backup", type: "storage", node: "pve-02", storage: "pbs-backup", status: "available", disk: 1.2e12, maxdisk: 4e12, content: "backup" },
  ];
  const cosmosSnapshots = { "qemu/100": 2 };
  const cosmosScene = prismMod.buildStellarCosmosScene({
    nodes: cosmosNodes,
    guests: cosmosGuests,
    storages: cosmosStorages,
    snapshotCountsByGuestId: cosmosSnapshots,
    metricMode: "cpu",
  });
  assert.equal(cosmosScene.reactorSuns.length, 2);
  assert.equal(cosmosScene.islands.length, 2);
  assert.ok(cosmosScene.moonlets.length >= 2, "VM 100 with 2 snapshots must generate >=2 moonlets");
  assert.ok(cosmosScene.storageArcs.length >= 2, "Each node storage must emit a capacity arc");
  assert.ok(cosmosScene.ioBeams.length >= 1, "Active disk/net I/O guest must emit plasma I/O beam");
  const stoppedPrism = cosmosScene.prismsById.get("qemu/109");
  assert.equal(stoppedPrism?.isAsteroid, true, "Stopped guest must be classified as outer-belt asteroid");

  // 26c. Multi-cluster Stellar Galaxy builder
  const galaxyStellar = prismMod.buildGalaxyStellarScene(
    [
      { id: "c1", name: "DC-1", nodes: [cosmosNodes[0]], guests: [cosmosGuests[0]], storages: [cosmosStorages[0]] },
      { id: "c2", name: "DC-2", nodes: [cosmosNodes[1]], guests: [cosmosGuests[2]], storages: [cosmosStorages[1]] },
    ],
    { snapshotCountsByGuestId: cosmosSnapshots }
  );
  assert.equal(galaxyStellar.archipelagos.length, 2);
  assert.equal(galaxyStellar.reactorSuns.length, 2);
  assert.ok(galaxyStellar.prismsById.has("c1:qemu/100"));
  assert.ok(galaxyStellar.prismsById.has("c2:qemu/109"));

  // 26d. Camera zoom-to-cursor, pan, inertia physics, Fly-To convergence, and contextmenu rule
  const baseCam = prismMod.createDefaultCamera();
  const vp = { width: 1000, height: 600 };
  const zoomedCam = prismMod.zoomCameraAtPoint(baseCam, vp, { x: 820, y: 140 }, 1.35);
  assert.ok(zoomedCam.zoom > baseCam.zoom, "zoomCameraAtPoint must increase zoom");
  assert.ok(
    Math.hypot(zoomedCam.panX - baseCam.panX, zoomedCam.panY - baseCam.panY) > 1,
    "Off-center zoomCameraAtPoint must shift pan toward cursor"
  );

  const pannedCam = prismMod.panCameraByScreenDelta(baseCam, vp, 100, -50);
  const worldPanDelta = Math.hypot(
    pannedCam.targetX - baseCam.targetX,
    pannedCam.targetY - baseCam.targetY,
    pannedCam.targetZ - baseCam.targetZ
  );
  assert.ok(worldPanDelta > 10, `Expected 3D world pan delta > 10, got ${worldPanDelta}`);

  const camState = {
    camera: prismMod.createDefaultCamera(),
    velYaw: 0.08,
    velPitch: -0.04,
    velTargetX: 0,
    velTargetY: 0,
    velTargetZ: 0,
  };
  let moved = prismMod.stepCameraPhysics(camState, 1, null);
  assert.equal(moved, true);
  assert.ok(Math.abs(camState.velYaw) < 0.08, "Angular inertia must damp each step");
  for (let i = 0; i < 120; i++) {
    moved = prismMod.stepCameraPhysics(camState, 1, null);
  }
  assert.equal(moved, false, "Camera inertia must settle completely to rest");

  // Fly-To target convergence
  const flyState = {
    camera: prismMod.createDefaultCamera({ distance: 700 }),
    velYaw: 0,
    velPitch: 0,
    velTargetX: 0,
    velTargetY: 0,
    velTargetZ: 0,
    flyDistance: 340,
  };
  for (let i = 0; i < 90; i++) {
    prismMod.stepCameraPhysics(flyState, 1, { x: 120, y: 40, z: -80 });
  }
  assert.ok(Math.abs(flyState.camera.targetX - 120) < 2, "Fly-To should converge on lock target X");
  assert.ok(Math.abs(flyState.camera.targetZ - -80) < 2, "Fly-To should converge on lock target Z");
  assert.ok(Math.abs(flyState.camera.distance - 340) < 2, "Fly-To should converge on flyDistance");

  // Context menu suppression rule: ONLY suppress on right-drag
  assert.equal(prismMod.shouldSuppressContextMenu({ rightButtonDownMoved: true }), true);
  assert.equal(prismMod.shouldSuppressContextMenu({ rightButtonDownMoved: false }), false);
  assert.equal(prismMod.shouldSuppressContextMenu({}), false);

  // 26e. Self-telemetry formatting & EN/VI v0.2.0 keys
  const telSummary = prefsMod.formatSelfTelemetrySummary({
    runtime_mode: "Unprivileged LXC",
    pid: 4242,
    rss_memory_bytes: 24 * 1024 * 1024,
    uptime_secs: 3665,
  });
  assert.equal(telSummary.runtimeMode, "Unprivileged LXC");
  assert.equal(telSummary.runtimeVariant, "ok");
  assert.equal(telSummary.pidText, "4242");
  assert.ok(telSummary.rssText.includes("24"), `Expected 24 MiB RSS, got ${telSummary.rssText}`);
  assert.ok(telSummary.uptimeText.includes("1h 1m"), `Expected 1h 1m uptime, got ${telSummary.uptimeText}`);

  const telNoRss = prefsMod.formatSelfTelemetrySummary({
    runtime_mode: "Host Service",
    pid: 77,
    rss_memory_bytes: null,
    uptime_secs: 45,
  });
  assert.equal(telNoRss.runtimeMode, "Host Service");
  assert.equal(telNoRss.uptimeText, "45s");
  assert.ok(telNoRss.rssText.length > 0);

  try {
    for (const key of [
      "prism.lensCosmos",
      "prism.lensBasalt",
      "prism.fullscreen",
      "prism.hudToggle",
      "settings.selfTelemetry",
      "settings.runtimeMode",
      "settings.rssMemory",
      "settings.processPid",
      "settings.panelUptime",
      "settings.refreshTelemetry",
    ]) {
      i18nMod.setLocale("en");
      const enVal = i18nMod.t(key);
      assert.ok(typeof enVal === "string" && enVal.length > 0 && enVal !== key, `Missing EN key ${key}`);
      i18nMod.setLocale("vi");
      const viVal = i18nMod.t(key);
      assert.ok(typeof viVal === "string" && viVal.length > 0 && viVal !== key, `Missing VI key ${key}`);
    }
  } finally {
    i18nMod.resetLocale();
  }
}

// ============================================================================
// 27. v0.2.1 (U21-1..U21-4) — Volumetric 3D Spiral Galaxy, Login Cooldown
//     Countdown, Root/PAM Realm Hint & EN/VI Locale Parity
// ============================================================================
{
  const prismMod = await import("../web/js/ui/prism-3d.js");
  const loginMod = await import("../web/js/views/login.js");
  const i18nMod = await import("../web/js/lib/i18n.js");

  // 27a. 3D Volumetric Logarithmic Spiral Galaxy particle field
  const fieldA = prismMod.generateSpiralGalaxyField("test-u21");
  const fieldB = prismMod.generateSpiralGalaxyField("test-u21");
  assert.strictEqual(fieldA, fieldB, "generateSpiralGalaxyField must return O(1) cached field");
  assert.ok(
    fieldA.count >= 8000 && fieldA.count <= 15000,
    `Expected 8000..15000 spiral galaxy particles, got ${fieldA.count}`
  );
  assert.ok(fieldA.dustCount > 500, `Expected >500 dust lane particles, got ${fieldA.dustCount}`);
  assert.ok(
    fieldA.yRange.max - fieldA.yRange.min > 80,
    `Expected real 3D Gaussian disc thickness > 80 world units, got ${fieldA.yRange.max - fieldA.yRange.min}`
  );
  assert.equal(fieldA.packed.length, fieldA.count * fieldA.floatsPerParticle);
  const coreOmega = fieldA.packed[3]; // particle 0 is in core bulge
  const outerOmega = fieldA.packed[(fieldA.count - 1) * fieldA.floatsPerParticle + 3]; // outer halo
  assert.ok(coreOmega > 0 && outerOmega > 0, "Keplerian angular velocities must be positive");
  assert.ok(coreOmega > outerOmega, "Differential Keplerian rotation must spin inner core faster than outer halo");

  // 27b. Proxmox root + pve -> PAM realm hint detector
  assert.equal(loginMod.shouldShowRootPamHint("root", "pve"), true);
  assert.equal(loginMod.shouldShowRootPamHint("  ROOT ", "PVE"), true);
  assert.equal(loginMod.shouldShowRootPamHint("root", "pam"), false);
  assert.equal(loginMod.shouldShowRootPamHint("ops", "pve"), false);
  assert.equal(loginMod.shouldShowRootPamHint("", "pve"), false);

  // 27c. Humane cooldown text formatting (EN & VI)
  try {
    i18nMod.setLocale("en");
    const t14 = loginMod.formatLoginCooldownText(14);
    assert.ok(t14.includes("Too many failed login attempts"), `Unexpected EN 14s text: ${t14}`);
    assert.ok(t14.includes("Retry in 14s..."), `Expected live countdown in EN 14s text: ${t14}`);
    const t120 = loginMod.formatLoginCooldownText(120);
    assert.ok(t120.includes("2 minutes") && t120.includes("Retry in 120s..."), `Unexpected EN 120s text: ${t120}`);

    i18nMod.setLocale("vi");
    const v14 = loginMod.formatLoginCooldownText(14);
    assert.ok(v14.includes("Thử lại sau 14s..."), `Unexpected VI 14s text: ${v14}`);
    const v120 = loginMod.formatLoginCooldownText(120);
    assert.ok(v120.includes("2 phút") && v120.includes("Thử lại sau 120s..."), `Unexpected VI 120s text: ${v120}`);
  } finally {
    i18nMod.resetLocale();
  }

  // 27d. createLoginUiController live countdown & leak-free teardown
  const scheduled = new Map();
  let nextTimerId = 1;
  const fakeSubmit = { disabled: false };
  const fakeBanner = { textContent: "", className: "", dataset: {} };
  const ctrl = loginMod.createLoginUiController({
    submitBtnEl: fakeSubmit,
    bannerEl: fakeBanner,
    setIntervalFn: (fn) => {
      const id = nextTimerId++;
      scheduled.set(id, fn);
      return id;
    },
    clearIntervalFn: (id) => {
      scheduled.delete(id);
    },
  });
  ctrl.startCooldown(3);
  assert.equal(fakeSubmit.disabled, true);
  assert.equal(ctrl.getDiagnostics().activeIntervalCount, 1);
  assert.equal(ctrl.getDiagnostics().remainingSecs, 3);
  assert.ok(fakeBanner.textContent.includes("Retry in 3s..."));
  const tick = () => {
    for (const fn of Array.from(scheduled.values())) fn();
  };
  tick();
  assert.equal(ctrl.getDiagnostics().remainingSecs, 2);
  assert.ok(fakeBanner.textContent.includes("Retry in 2s..."));
  tick();
  assert.equal(ctrl.getDiagnostics().remainingSecs, 1);
  tick();
  assert.equal(ctrl.getDiagnostics().remainingSecs, 0);
  assert.equal(ctrl.getDiagnostics().activeIntervalCount, 0);
  assert.equal(scheduled.size, 0);
  assert.equal(fakeSubmit.disabled, false);

  // Mid-countdown destroy cleans up interval immediately
  ctrl.startCooldown(15);
  assert.equal(ctrl.getDiagnostics().activeIntervalCount, 1);
  ctrl.destroy();
  assert.equal(ctrl.getDiagnostics().activeIntervalCount, 0);
  assert.equal(scheduled.size, 0);

  // 27e. v0.2.1 EN/VI locale keys
  try {
    for (const key of [
      "galaxy.mode3d",
      "galaxy.modeDetails",
      "galaxy.allClusters",
      "auth.rootPamHint",
      "auth.switchToPam",
      "auth.tooManyAttempts",
      "auth.minuteUnit",
      "auth.minutesUnit",
      "auth.retryInSecs",
      "auth.cooldownReady",
    ]) {
      i18nMod.setLocale("en");
      const enVal = i18nMod.t(key);
      assert.ok(typeof enVal === "string" && enVal.length > 0 && enVal !== key, `Missing EN key ${key}`);
      i18nMod.setLocale("vi");
      const viVal = i18nMod.t(key);
      assert.ok(typeof viVal === "string" && viVal.length > 0 && viVal !== key, `Missing VI key ${key}`);
    }
  } finally {
    i18nMod.resetLocale();
  }
}

console.log("STAGE10_FRONTEND_UNIT_TESTS_PASS");

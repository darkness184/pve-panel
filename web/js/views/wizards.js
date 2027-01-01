/**
 * Phase 4: Guided Wizards & Lifecycle Modals (6-Step Create VM, 5-Step Create LXC,
 * Clone, Mass-Clone N Instances, Migrate, Convert to Template, Destroy with Protection Guard).
 * 100% XSS-safe DOM builders (zero innerHTML).
 */

import { apiDelete, apiGet, apiGetSwr, apiPost } from "../lib/api.js";
import { badge, clear, el, formatBytes } from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import { PropString } from "../lib/pve-propstring.js";
import { validateOciReferenceInput } from "./storage.js";
import {
  getNodes,
  getPools,
  getState,
  getStorages,
  openTaskInDrawer,
  selectResource,
} from "../lib/store.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { isValidCidr } from "../ui/schema-form.js";
import { createWhatIfSimulator, GIB_BYTES, MIB_BYTES } from "../ui/what-if.js";

function detectPrimaryStorageFromConfig(cfg) {
  if (!cfg || typeof cfg !== "object") return "";
  for (const key of ["scsi0", "virtio0", "sata0", "ide0", "rootfs"]) {
    const raw = cfg[key];
    if (typeof raw !== "string" || !raw.trim()) continue;
    const leading = PropString.parse(raw).leading() || raw.split(",")[0];
    if (leading && leading.includes(":")) {
      const st = leading.split(":")[0].trim();
      if (st && st !== "none" && st !== "cdrom") return st;
    }
  }
  return "";
}

const DNS_NAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,61}[a-zA-Z0-9])?$/;

function defaultNodeName(preferred) {
  const nodes = getNodes();
  if (preferred && nodes.some((n) => n.node === preferred)) {
    return preferred;
  }
  return nodes[0]?.node || "pve-01";
}

function getDefaultCpuType() {
  return (
    getState().meta?.capabilities?.vm_defaults?.default_cpu_type ||
    "x86-64-v2-AES"
  );
}

function getAutoMacHint() {
  const prefix = getState().meta?.capabilities?.vm_defaults?.auto_mac_prefix;
  return prefix ? `auto (${prefix}:XX:XX:XX)` : "auto (PVE generated)";
}

async function fetchNodeResources(node) {
  const enc = encodeURIComponent(node);
  const swrOpts = { freshMs: 5000 };
  const [imgRes, rootRes, isoRes, tmplRes, netRes] = await Promise.all([
    apiGetSwr(`/api/nodes/${enc}/storage?content=images`, swrOpts).catch(() => null),
    apiGetSwr(`/api/nodes/${enc}/storage?content=rootdir`, swrOpts).catch(() => null),
    apiGetSwr(`/api/nodes/${enc}/storage?content=iso`, swrOpts).catch(() => null),
    apiGetSwr(`/api/nodes/${enc}/storage?content=vztmpl`, swrOpts).catch(() => null),
    apiGetSwr(`/api/nodes/${enc}/network`, swrOpts).catch(() => null),
  ]);

  const imgStorages = imgRes?.data || [];
  const rootStorages = rootRes?.data || [];
  const isoStorages = isoRes?.data || [];
  const tmplStorages = tmplRes?.data || [];
  const bridges = (netRes?.data || []).filter((b) => String(b.type || "").includes("bridge"));

  const [isoResults, tmplResults] = await Promise.all([
    Promise.all(
      isoStorages.map((st) =>
        apiGetSwr(
          `/api/nodes/${enc}/storage/${encodeURIComponent(st.storage)}/content?content=iso`,
          swrOpts
        ).catch(() => null)
      )
    ),
    Promise.all(
      tmplStorages.map((st) =>
        apiGetSwr(
          `/api/nodes/${enc}/storage/${encodeURIComponent(st.storage)}/content?content=vztmpl`,
          swrOpts
        ).catch(() => null)
      )
    ),
  ]);

  const isos = [];
  for (const res of isoResults) {
    for (const item of res?.data || []) {
      isos.push(item);
    }
  }

  const templates = [];
  for (const res of tmplResults) {
    for (const item of res?.data || []) {
      templates.push(item);
    }
  }

  return {
    imgStorages,
    rootStorages,
    bridges,
    isos,
    templates,
  };
}

function makeField(label, control, { full = false, help = "", required = false } = {}) {
  return el(
    "div",
    { className: `sf-field ${full ? "full" : ""}` },
    el("label", {
      className: "sf-label",
      text: `${label}${required ? " *" : ""}`,
    }),
    control,
    help ? el("div", { className: "sf-help", text: help }) : null
  );
}

function makeSelect(options, value, onChange, placeholder = null) {
  const sel = el("select", {
    onChange: (ev) => onChange(ev.target.value),
  });
  if (placeholder !== null) {
    sel.appendChild(el("option", { value: "", text: placeholder }));
  }
  for (const opt of options) {
    const val = typeof opt === "object" ? String(opt.value) : String(opt);
    const lbl = typeof opt === "object" ? String(opt.label) : String(opt);
    const o = el("option", { value: val, text: lbl });
    if (String(value ?? "") === val) {
      o.selected = true;
    }
    sel.appendChild(o);
  }
  return sel;
}

function makeCheckbox(label, checked, onChange, { full = false, help = "" } = {}) {
  const cb = el("input", {
    type: "checkbox",
    checked: Boolean(checked),
    onChange: (ev) => onChange(ev.target.checked),
  });
  return el(
    "div",
    { className: `sf-field ${full ? "full" : ""}` },
    el("label", { className: "sf-checkbox-row" }, cb, el("span", { text: label })),
    help ? el("div", { className: "sf-help", text: help }) : null
  );
}

function renderStepper(steps, activeIndex, onJump) {
  const nav = el("div", { className: "wiz-steps", role: "tablist" });
  steps.forEach((step, idx) => {
    const cls =
      idx === activeIndex
        ? "wiz-step active"
        : idx < activeIndex
          ? "wiz-step done"
          : "wiz-step";
    nav.appendChild(
      el(
        "button",
        {
          type: "button",
          className: cls,
          onClick: () => {
            if (idx <= activeIndex) {
              onJump(idx);
            }
          },
        },
        el("span", { className: "wiz-step-num", text: String(idx + 1) }),
        el("span", { text: step.label })
      )
    );
  });
  return nav;
}

/**
 * 6-Step Create QEMU VM Wizard
 */
export function openCreateVmWizard({ defaultNode = null } = {}) {
  const steps = [
    { id: "general", label: "General" },
    { id: "os", label: "OS / ISO" },
    { id: "system", label: "System" },
    { id: "disks", label: "Disks" },
    { id: "compute", label: "CPU & RAM" },
    { id: "network", label: "Network & Confirm" },
  ];

  const vm = {
    node: defaultNodeName(defaultNode),
    vmid: 104,
    name: "",
    pool: "",
    tags: "",
    onboot: false,

    mediaMode: "iso", // iso | none | physical
    isoVolid: "",
    ostype: "l26",
    virtioIso: "",
    win11AutoApplied: false,

    vga: "default",
    machine: "i440fx",
    bios: "seabios",
    efiEnabled: false,
    efiStorage: "local-nvme",
    preEnrolledKeys: true,
    scsihw: "virtio-scsi-single",
    agent: true,
    tpmEnabled: false,
    tpmStorage: "local-nvme",
    tpmVersion: "v2.0",

    diskBus: "scsi0", // scsi0 | virtio0 | sata0 | none
    diskStorage: "local-nvme",
    diskSizeGib: 32,
    diskCache: "",
    diskDiscard: true,
    diskIothread: true,
    diskSsd: true,
    diskBackup: true,

    sockets: 1,
    cores: 2,
    cpu: getDefaultCpuType(),
    numa: false,
    memory: 2048,
    balloon: true,

    noNetwork: false,
    netBridge: "vmbr0",
    netTag: "",
    netModel: "virtio",
    netMac: "",
    netFirewall: true,
    startAfterCreate: false,
  };

  let stepIdx = 0;
  let nodeCache = { imgStorages: [], bridges: [], isos: [] };
  let loadingNode = true;
  let whatIf = null;

  function applyWin11Preset() {
    vm.ostype = "win11";
    vm.machine = "q35";
    vm.bios = "ovmf";
    vm.efiEnabled = true;
    vm.preEnrolledKeys = true;
    vm.tpmEnabled = true;
    vm.tpmVersion = "v2.0";
    if (Number(vm.diskSizeGib) < 64) vm.diskSizeGib = 64;
    if (Number(vm.memory) < 4096) vm.memory = 4096;
    if (Number(vm.cores) < 4) vm.cores = 4;
    vm.win11AutoApplied = true;
    const virtioCandidate = nodeCache.isos.find((i) =>
      String(i.volid || "").toLowerCase().includes("virtio")
    );
    if (virtioCandidate && !vm.virtioIso) {
      vm.virtioIso = virtioCandidate.volid;
    }
  }

  function buildVmPayload() {
    const payload = {
      vmid: Number(vm.vmid),
      name: vm.name.trim() || `vm-${vm.vmid}`,
      ostype: vm.ostype,
      machine: vm.machine,
      bios: vm.bios,
      scsihw: vm.scsihw,
      cores: Number(vm.cores),
      sockets: Number(vm.sockets),
      cpu: vm.cpu,
      memory: Number(vm.memory),
      win11_preset: vm.ostype === "win11",
    };

    if (vm.pool) payload.pool = vm.pool;
    if (vm.tags.trim()) payload.tags = vm.tags.trim();
    if (vm.onboot) payload.onboot = 1;
    if (vm.vga && vm.vga !== "default") payload.vga = vm.vga;
    if (vm.agent) payload.agent = "enabled=1,fstrim_cloned_disks=1";
    if (vm.numa) payload.numa = 1;
    if (!vm.balloon) payload.balloon = 0;

    if (vm.mediaMode === "iso" && vm.isoVolid) {
      payload.ide2 = `${vm.isoVolid},media=cdrom`;
    } else if (vm.mediaMode === "physical") {
      payload.ide2 = "cdrom,media=cdrom";
    } else {
      payload.ide2 = "none,media=cdrom";
    }
    if (vm.ostype === "win11" && vm.virtioIso) {
      payload.ide0 = `${vm.virtioIso},media=cdrom`;
    }

    if (vm.bios === "ovmf" && vm.efiEnabled && vm.efiStorage) {
      payload.efidisk0 = `${vm.efiStorage}:1,efitype=4m,pre-enrolled-keys=${vm.preEnrolledKeys ? 1 : 0}`;
    }
    if (vm.tpmEnabled && vm.tpmStorage) {
      payload.tpmstate0 = `${vm.tpmStorage}:1,version=${vm.tpmVersion}`;
    }

    if (vm.diskBus !== "none" && vm.diskStorage) {
      const ps = new PropString();
      ps.setLeading(`${vm.diskStorage}:${Number(vm.diskSizeGib)}`);
      if (vm.diskDiscard) ps.set("discard", "on");
      if (vm.diskIothread && (vm.diskBus.startsWith("scsi") || vm.diskBus.startsWith("virtio"))) {
        ps.set("iothread", "1");
      }
      if (vm.diskSsd && !vm.diskBus.startsWith("virtio")) ps.set("ssd", "1");
      if (vm.diskCache) ps.set("cache", vm.diskCache);
      if (!vm.diskBackup) ps.set("backup", "0");
      payload[vm.diskBus] = ps.toString();
      payload.boot = `order=${vm.diskBus};ide2${vm.noNetwork ? "" : ";net0"}`;
    }

    if (!vm.noNetwork && vm.netBridge) {
      const ps = new PropString();
      if (vm.netMac.trim()) {
        ps.set(vm.netModel, vm.netMac.trim());
      } else {
        ps.setLeading(vm.netModel);
      }
      ps.set("bridge", vm.netBridge);
      if (String(vm.netTag).trim() !== "") {
        ps.set("tag", String(vm.netTag).trim());
      }
      if (vm.netFirewall) ps.set("firewall", "1");
      payload.net0 = ps.toString();
    }

    if (vm.startAfterCreate) {
      payload.start = 1;
    }
    return payload;
  }

  function validateCurrentStep() {
    if (stepIdx === 0) {
      const id = Number(vm.vmid);
      if (!Number.isInteger(id) || id < 100 || id > 999999999) {
        return "VM ID must be an integer between 100 and 999999999.";
      }
      if (vm.name.trim() && !DNS_NAME_RE.test(vm.name.trim())) {
        return "VM Name must be a valid DNS hostname (letters, digits, hyphens).";
      }
    }
    if (stepIdx === 3 && vm.diskBus !== "none") {
      if (!vm.diskStorage) return "Select a target disk storage.";
      if (!(Number(vm.diskSizeGib) >= 1)) return "Disk size must be at least 1 GiB.";
    }
    if (stepIdx === 4) {
      if (!(Number(vm.cores) >= 1 && Number(vm.cores) <= 256)) {
        return "CPU cores must be between 1 and 256.";
      }
      if (!(Number(vm.memory) >= 128)) {
        return "Memory must be at least 128 MiB.";
      }
    }
    if (stepIdx === 5 && !vm.noNetwork && !vm.netBridge) {
      return "Select a network bridge or enable 'No network device'.";
    }
    return "";
  }

  openModal({
    title: "Create QEMU Virtual Machine",
    subtitle: "6-Step Guided Provisioning Wizard (PVE 6–9 compat defaults)",
    width: 760,
    closeOnBackdrop: false,
    onClose: () => {
      if (whatIf) {
        whatIf.destroy();
        whatIf = null;
      }
    },
    renderBody: (bodyEl, modal) => {
      const stepperHost = el("div");
      const errorBanner = el("div", { className: "notice error", hidden: true });
      const contentHost = el("div", { className: "wiz-body" });
      const whatIfHost = el("div", { className: "wiz-whatif-host" });
      const footerBar = el("div", { className: "wiz-footer" });

      bodyEl.append(stepperHost, errorBanner, contentHost, whatIfHost, footerBar);

      whatIf = createWhatIfSimulator({
        mode: "create",
        getParams: () => ({
          targetNode: vm.node,
          deltaMemBytes: (Number(vm.memory) || 0) * MIB_BYTES,
          deltaCores: Math.max(1, Number(vm.sockets) || 1) * Math.max(1, Number(vm.cores) || 1),
          deltaDiskBytes: vm.diskBus !== "none" ? (Number(vm.diskSizeGib) || 0) * GIB_BYTES : 0,
          targetStorage: vm.diskBus !== "none" ? vm.diskStorage : "",
        }),
        onSelectNode: (nextNode) => {
          vm.node = nextNode;
          reloadNodeData();
        },
      });
      whatIfHost.appendChild(whatIf.element);

      async function reloadNodeData() {
        loadingNode = true;
        render();
        nodeCache = await fetchNodeResources(vm.node);
        if (
          nodeCache.imgStorages.length > 0 &&
          !nodeCache.imgStorages.some((s) => s.storage === vm.diskStorage)
        ) {
          vm.diskStorage = nodeCache.imgStorages[0].storage;
          vm.efiStorage = vm.diskStorage;
          vm.tpmStorage = vm.diskStorage;
        }
        if (
          nodeCache.bridges.length > 0 &&
          !nodeCache.bridges.some((b) => b.iface === vm.netBridge)
        ) {
          vm.netBridge = nodeCache.bridges[0].iface;
        }
        if (!vm.isoVolid && nodeCache.isos.length > 0) {
          vm.isoVolid = nodeCache.isos[0].volid;
        }
        loadingNode = false;
        render();
      }

      apiGet("/api/cluster/nextid")
        .then((res) => {
          if (res?.data?.vmid) {
            vm.vmid = Number(res.data.vmid);
            render();
          }
        })
        .catch(() => {});
      reloadNodeData();

      function renderStepContent() {
        clear(contentHost);
        const grid = el("div", { className: "sf-grid" });

        if (stepIdx === 0) {
          const nodes = getNodes();
          const pools = getPools();
          grid.append(
            makeField(
              "Target Node",
              makeSelect(
                nodes.map((n) => ({
                  value: n.node,
                  label: `${n.node} (${n.status || "online"}, ${formatBytes(n.maxmem || 0)} RAM)`,
                })),
                vm.node,
                (v) => {
                  vm.node = v;
                  reloadNodeData();
                }
              ),
              { required: true }
            ),
            makeField(
              "VM ID",
              el("input", {
                type: "number",
                min: 100,
                max: 999999999,
                value: vm.vmid,
                onInput: (ev) => {
                  vm.vmid = Number(ev.target.value);
                },
              }),
              { required: true, help: "Auto-allocated from /cluster/nextid." }
            ),
            makeField(
              "VM Name",
              el("input", {
                type: "text",
                placeholder: `vm-${vm.vmid}`,
                value: vm.name,
                onInput: (ev) => {
                  vm.name = ev.target.value;
                },
              })
            ),
            makeField(
              "Resource Pool",
              makeSelect(
                pools.map((p) => ({ value: p.pool, label: p.pool })),
                vm.pool,
                (v) => {
                  vm.pool = v;
                },
                "None"
              )
            ),
            makeField(
              "Tags",
              el("input", {
                type: "text",
                placeholder: "prod;web",
                value: vm.tags,
                onInput: (ev) => {
                  vm.tags = ev.target.value;
                },
              }),
              { help: "Semicolon-separated tags for Tag View grouping." }
            ),
            makeCheckbox("Start at boot (onboot)", vm.onboot, (v) => {
              vm.onboot = v;
            })
          );
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 1) {
          if (vm.win11AutoApplied) {
            contentHost.appendChild(
              el(
                "div",
                { className: "notice warn" },
                "Windows 11 detected: automatically enabled Machine=q35, BIOS=OVMF (UEFI), EFI Disk with Secure Boot keys, and TPM 2.0 (v2.0)."
              )
            );
          }
          grid.append(
            makeField(
              "Guest OS Type",
              makeSelect(
                [
                  { value: "l26", label: "Linux 6.x - 2.6 Kernel (l26)" },
                  { value: "win11", label: "Microsoft Windows 11 / 2022 / 2025 (win11)" },
                  { value: "win10", label: "Microsoft Windows 10 / 2016 / 2019 (win10)" },
                  { value: "other", label: "Other OS (other)" },
                ],
                vm.ostype,
                (v) => {
                  vm.ostype = v;
                  if (v === "win11") {
                    applyWin11Preset();
                  } else {
                    vm.win11AutoApplied = false;
                  }
                  render();
                }
              )
            ),
            makeField(
              "Installation Media",
              makeSelect(
                [
                  { value: "iso", label: "Use CD/DVD disc image file (ISO)" },
                  { value: "none", label: "Do not use any media" },
                  { value: "physical", label: "Use physical CD/DVD drive" },
                ],
                vm.mediaMode,
                (v) => {
                  vm.mediaMode = v;
                  render();
                }
              )
            )
          );
          if (vm.mediaMode === "iso") {
            grid.appendChild(
              makeField(
                "ISO Image",
                makeSelect(
                  nodeCache.isos.map((i) => ({
                    value: i.volid,
                    label: `${i.volid} (${formatBytes(i.size || 0)})`,
                  })),
                  vm.isoVolid,
                  (v) => {
                    vm.isoVolid = v;
                    if (v.toLowerCase().includes("win11") && vm.ostype !== "win11") {
                      applyWin11Preset();
                      render();
                    }
                  },
                  loadingNode ? "Loading ISOs..." : "Select ISO image..."
                ),
                { full: true }
              )
            );
          }
          if (vm.ostype === "win11" || vm.ostype === "win10") {
            grid.appendChild(
              makeField(
                "Secondary VirtIO Drivers ISO (ide0)",
                makeSelect(
                  nodeCache.isos.map((i) => ({
                    value: i.volid,
                    label: `${i.volid} (${formatBytes(i.size || 0)})`,
                  })),
                  vm.virtioIso,
                  (v) => {
                    vm.virtioIso = v;
                  },
                  "None (optional)"
                ),
                { full: true, help: "Recommended for Windows VirtIO SCSI & Network drivers." }
              )
            );
          }
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 2) {
          const storageOpts = nodeCache.imgStorages.map((s) => ({
            value: s.storage,
            label: `${s.storage} (${s.type}, ${formatBytes(s.avail || 0)} free)`,
          }));
          grid.append(
            makeField(
              "Graphic Card (VGA)",
              makeSelect(
                [
                  { value: "default", label: "Default" },
                  { value: "std", label: "Standard VGA (std)" },
                  { value: "virtio", label: "VirtIO-GPU (virtio)" },
                  { value: "qxl", label: "SPICE (qxl)" },
                  { value: "serial0", label: "Serial terminal (serial0)" },
                ],
                vm.vga,
                (v) => {
                  vm.vga = v;
                }
              )
            ),
            makeField(
              "Machine Type",
              makeSelect(
                [
                  { value: "i440fx", label: "Default (i440fx)" },
                  { value: "q35", label: "q35 (PCIe / UEFI / Windows 11)" },
                ],
                vm.machine,
                (v) => {
                  vm.machine = v;
                }
              )
            ),
            makeField(
              "Firmware BIOS",
              makeSelect(
                [
                  { value: "seabios", label: "SeaBIOS (Default)" },
                  { value: "ovmf", label: "OVMF (UEFI)" },
                ],
                vm.bios,
                (v) => {
                  vm.bios = v;
                  if (v === "ovmf") vm.efiEnabled = true;
                  render();
                }
              )
            ),
            makeField(
              "SCSI Controller",
              makeSelect(
                [
                  { value: "virtio-scsi-single", label: "VirtIO SCSI single (Recommended)" },
                  { value: "virtio-scsi-pci", label: "VirtIO SCSI" },
                  { value: "lsi", label: "LSI 53C895A" },
                ],
                vm.scsihw,
                (v) => {
                  vm.scsihw = v;
                }
              )
            ),
            makeCheckbox("QEMU Guest Agent (enabled + fstrim)", vm.agent, (v) => {
              vm.agent = v;
            })
          );
          if (vm.bios === "ovmf") {
            grid.append(
              makeCheckbox("Add EFI Disk (efidisk0)", vm.efiEnabled, (v) => {
                vm.efiEnabled = v;
                render();
              }),
              vm.efiEnabled
                ? makeField(
                    "EFI Storage",
                    makeSelect(storageOpts, vm.efiStorage, (v) => {
                      vm.efiStorage = v;
                    })
                  )
                : null,
              vm.efiEnabled
                ? makeCheckbox("Pre-Enroll Secure Boot Keys", vm.preEnrolledKeys, (v) => {
                    vm.preEnrolledKeys = v;
                  })
                : null
            );
          }
          grid.append(
            makeCheckbox("Add TPM State (tpmstate0)", vm.tpmEnabled, (v) => {
              vm.tpmEnabled = v;
              render();
            }),
            vm.tpmEnabled
              ? makeField(
                  "TPM Storage",
                  makeSelect(storageOpts, vm.tpmStorage, (v) => {
                    vm.tpmStorage = v;
                  })
                )
              : null,
            vm.tpmEnabled
              ? makeField(
                  "TPM Version",
                  makeSelect(
                    [
                      { value: "v2.0", label: "v2.0 (Windows 11 required)" },
                      { value: "v1.2", label: "v1.2" },
                    ],
                    vm.tpmVersion,
                    (v) => {
                      vm.tpmVersion = v;
                    }
                  )
                )
              : null
          );
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 3) {
          const storageOpts = nodeCache.imgStorages.map((s) => ({
            value: s.storage,
            label: `${s.storage} (${s.type}, ${formatBytes(s.avail || 0)} free)`,
          }));
          grid.append(
            makeField(
              "Bus / Device",
              makeSelect(
                [
                  { value: "scsi0", label: "SCSI (scsi0 — VirtIO SCSI single)" },
                  { value: "virtio0", label: "VirtIO Block (virtio0)" },
                  { value: "sata0", label: "SATA (sata0)" },
                  { value: "none", label: "No disk (Diskless VM)" },
                ],
                vm.diskBus,
                (v) => {
                  vm.diskBus = v;
                  render();
                }
              )
            )
          );
          if (vm.diskBus !== "none") {
            grid.append(
              makeField(
                "Target Storage",
                makeSelect(storageOpts, vm.diskStorage, (v) => {
                  vm.diskStorage = v;
                  whatIf?.update();
                }),
                { required: true }
              ),
              makeField(
                "Disk Size (GiB)",
                el("input", {
                  type: "number",
                  min: 1,
                  max: 65536,
                  value: vm.diskSizeGib,
                  onInput: (ev) => {
                    vm.diskSizeGib = Number(ev.target.value);
                    whatIf?.update();
                  },
                }),
                { required: true }
              ),
              makeField(
                "Cache Mode",
                makeSelect(
                  [
                    { value: "", label: "Default (No cache)" },
                    { value: "writeback", label: "Write back" },
                    { value: "writethrough", label: "Write through" },
                    { value: "none", label: "Direct sync / none" },
                  ],
                  vm.diskCache,
                  (v) => {
                    vm.diskCache = v;
                  }
                )
              ),
              makeCheckbox("Discard (TRIM / thin-provisioning)", vm.diskDiscard, (v) => {
                vm.diskDiscard = v;
              }),
              makeCheckbox("IO Thread (dedicated I/O worker)", vm.diskIothread, (v) => {
                vm.diskIothread = v;
              }),
              makeCheckbox("SSD Emulation", vm.diskSsd, (v) => {
                vm.diskSsd = v;
              }),
              makeCheckbox("Include in Backups", vm.diskBackup, (v) => {
                vm.diskBackup = v;
              })
            );
          }
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 4) {
          grid.append(
            makeField(
              "Sockets",
              el("input", {
                type: "number",
                min: 1,
                max: 8,
                value: vm.sockets,
                onInput: (ev) => {
                  vm.sockets = Number(ev.target.value);
                  whatIf?.update();
                },
              })
            ),
            makeField(
              "Cores",
              el("input", {
                type: "number",
                min: 1,
                max: 128,
                value: vm.cores,
                onInput: (ev) => {
                  vm.cores = Number(ev.target.value);
                  whatIf?.update();
                },
              }),
              { required: true }
            ),
            makeField(
              "CPU Type",
              makeSelect(
                [
                  { value: "x86-64-v2-AES", label: "x86-64-v2-AES (PVE 8+ Default)" },
                  { value: "x86-64-v3", label: "x86-64-v3 (AVX2)" },
                  { value: "host", label: "host (Best performance)" },
                  { value: "kvm64", label: "kvm64 (PVE <= 7 Default)" },
                  { value: "qemu64", label: "qemu64" },
                ],
                vm.cpu,
                (v) => {
                  vm.cpu = v;
                }
              ),
              { help: `Detected cluster default: ${getDefaultCpuType()}` }
            ),
            makeField(
              "Memory (MiB)",
              el("input", {
                type: "number",
                min: 128,
                max: 1048576,
                step: 256,
                value: vm.memory,
                onInput: (ev) => {
                  vm.memory = Number(ev.target.value);
                  whatIf?.update();
                },
              }),
              { required: true }
            ),
            makeCheckbox("Enable NUMA", vm.numa, (v) => {
              vm.numa = v;
            }),
            makeCheckbox("Ballooning Device", vm.balloon, (v) => {
              vm.balloon = v;
            })
          );
          contentHost.appendChild(grid);
          return;
        }

        // Step 6: Network & Summary Confirm
        const bridgeOpts = nodeCache.bridges.map((b) => ({
          value: b.iface,
          label: `${b.iface}${b.cidr ? ` (${b.cidr})` : ""}`,
        }));
        grid.append(
          makeCheckbox(
            "No network device",
            vm.noNetwork,
            (v) => {
              vm.noNetwork = v;
              render();
            },
            { full: true }
          )
        );
        if (!vm.noNetwork) {
          grid.append(
            makeField(
              "Bridge",
              makeSelect(bridgeOpts, vm.netBridge, (v) => {
                vm.netBridge = v;
                render();
              }),
              { required: true }
            ),
            makeField(
              "VLAN Tag",
              el("input", {
                type: "number",
                min: 1,
                max: 4094,
                placeholder: "no VLAN",
                value: vm.netTag,
                onInput: (ev) => {
                  vm.netTag = ev.target.value;
                },
              })
            ),
            makeField(
              "Model",
              makeSelect(
                [
                  { value: "virtio", label: "VirtIO (paravirtualized)" },
                  { value: "e1000", label: "Intel E1000" },
                  { value: "vmxnet3", label: "VMware vmxnet3" },
                  { value: "rtl8139", label: "Realtek RTL8139" },
                ],
                vm.netModel,
                (v) => {
                  vm.netModel = v;
                }
              )
            ),
            makeField(
              "MAC Address",
              el("input", {
                type: "text",
                placeholder: getAutoMacHint(),
                value: vm.netMac,
                onInput: (ev) => {
                  vm.netMac = ev.target.value;
                },
              })
            ),
            makeCheckbox("Firewall", vm.netFirewall, (v) => {
              vm.netFirewall = v;
            })
          );
        }
        grid.append(
          makeCheckbox("Start VM after created", vm.startAfterCreate, (v) => {
            vm.startAfterCreate = v;
          })
        );
        contentHost.appendChild(grid);

        const summaryPayload = buildVmPayload();
        const tbl = el("table", { className: "kv-table wiz-summary" });
        for (const [k, v] of Object.entries(summaryPayload)) {
          if (k === "win11_preset") continue;
          tbl.appendChild(
            el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: String(v) }))
          );
        }
        contentHost.appendChild(
          el(
            "div",
            { className: "card", style: { marginTop: "12px" } },
            el(
              "div",
              { className: "card-header" },
              el("h3", { className: "card-title", text: `Review Configuration (${vm.node})` }),
              vm.ostype === "win11" ? badge("Windows 11 UEFI + TPM 2.0", "ok") : badge("QEMU VM")
            ),
            tbl
          )
        );
      }

      function renderFooter() {
        clear(footerBar);
        const left = el("div", { className: "actions-row" });
        const right = el("div", { className: "actions-row" });

        left.appendChild(
          el("span", {
            className: "muted",
            text: `Step ${stepIdx + 1} of ${steps.length} — ${steps[stepIdx].label}`,
          })
        );

        right.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-secondary",
            text: "Cancel",
            onClick: () => modal.close(),
          })
        );
        if (stepIdx > 0) {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-secondary",
              text: "← Back",
              onClick: () => {
                errorBanner.hidden = true;
                stepIdx -= 1;
                render();
              },
            })
          );
        }
        if (stepIdx < steps.length - 1) {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-primary",
              text: "Next →",
              onClick: () => {
                const err = validateCurrentStep();
                if (err) {
                  errorBanner.textContent = err;
                  errorBanner.hidden = false;
                  return;
                }
                errorBanner.hidden = true;
                stepIdx += 1;
                render();
              },
            })
          );
        } else {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-primary",
              text: "Create VM",
              onClick: async (ev) => {
                const err = validateCurrentStep();
                if (err) {
                  errorBanner.textContent = err;
                  errorBanner.hidden = false;
                  return;
                }
                errorBanner.hidden = true;
                const btn = ev.currentTarget;
                btn.disabled = true;
                try {
                  const payload = buildVmPayload();
                  const res = await apiPost(
                    `/api/nodes/${encodeURIComponent(vm.node)}/qemu`,
                    payload
                  );
                  const upid = res?.data?.upid;
                  showToast(`Created QEMU VM ${vm.vmid} (${payload.name}) on ${vm.node}`, "ok");
                  if (typeof upid === "string" && upid.startsWith("UPID:")) {
                    openTaskInDrawer(upid);
                  }
                  modal.close();
                  selectResource(`qemu/${vm.vmid}`, "summary");
                } catch (e) {
                  errorBanner.textContent = e.message || "Failed to create VM";
                  errorBanner.hidden = false;
                } finally {
                  btn.disabled = false;
                }
              },
            })
          );
        }
        footerBar.append(left, right);
      }

      function render() {
        clear(stepperHost);
        stepperHost.appendChild(
          renderStepper(steps, stepIdx, (idx) => {
            errorBanner.hidden = true;
            stepIdx = idx;
            render();
          })
        );
        renderStepContent();
        whatIf?.update();
        renderFooter();
      }

      render();
    },
  });
}

/**
 * 5-Step Create LXC Container Wizard
 */
export function openCreateLxcWizard({ defaultNode = null } = {}) {
  const steps = [
    { id: "general", label: "General" },
    { id: "template", label: "Template" },
    { id: "rootfs", label: "Rootfs & Mounts" },
    { id: "compute", label: "CPU & RAM" },
    { id: "network", label: "Network & Confirm" },
  ];

  const ct = {
    node: defaultNodeName(defaultNode),
    vmid: 205,
    hostname: "",
    pool: "",
    tags: "",
    unprivileged: true,
    nesting: true,
    password: "",
    confirmPassword: "",
    sshPublicKeys: "",

    ostemplate: "",
    sourceMode: "template", // "template" | "oci"
    ociStorage: "local",
    ociReference: "docker.io/library/alpine:3.20",
    ociPulledVolid: "",

    rootStorage: "local-nvme",
    rootSizeGib: 8,
    mountpoints: [], // [{ storage, sizeGib, mp, backup, ro }]

    cores: 2,
    cpulimit: "",
    memory: 1024,
    swap: 512,

    netName: "eth0",
    netBridge: "vmbr0",
    netTag: "",
    netFirewall: true,
    ipv4Mode: "dhcp", // dhcp | static | none
    ipv4Cidr: "192.168.10.60/24",
    ipv4Gw: "192.168.10.1",
    ipv6Mode: "auto", // auto | dhcp | static | none
    ipv6Cidr: "",
    ipv6Gw: "",
    searchdomain: "",
    nameserver: "",
    startAfterCreate: false,
  };

  let stepIdx = 0;
  let nodeCache = { rootStorages: [], bridges: [], templates: [] };
  let loadingNode = true;
  let whatIf = null;

  function buildLxcPayload(includePassword = true) {
    const payload = {
      vmid: Number(ct.vmid),
      hostname: ct.hostname.trim() || `ct-${ct.vmid}`,
      ostemplate: ct.ostemplate,
      unprivileged: ct.unprivileged ? 1 : 0,
      rootfs: `${ct.rootStorage}:${Number(ct.rootSizeGib)}`,
      cores: Number(ct.cores),
      memory: Number(ct.memory),
      swap: Number(ct.swap),
    };
    if (ct.nesting) payload.features = "nesting=1";
    if (ct.pool) payload.pool = ct.pool;
    if (ct.tags.trim()) payload.tags = ct.tags.trim();
    if (includePassword && ct.password) payload.password = ct.password;
    if (ct.sshPublicKeys.trim()) payload["ssh-public-keys"] = ct.sshPublicKeys.trim();
    if (String(ct.cpulimit).trim()) payload.cpulimit = Number(ct.cpulimit);

    ct.mountpoints.forEach((m, idx) => {
      if (m.storage && m.mp) {
        const ps = new PropString();
        ps.setLeading(`${m.storage}:${Number(m.sizeGib) || 8}`);
        ps.set("mp", m.mp.trim());
        if (m.backup) ps.set("backup", "1");
        if (m.ro) ps.set("ro", "1");
        payload[`mp${idx}`] = ps.toString();
      }
    });

    if (ct.netBridge) {
      const ps = new PropString();
      ps.set("name", ct.netName.trim() || "eth0");
      ps.set("bridge", ct.netBridge);
      if (String(ct.netTag).trim()) ps.set("tag", String(ct.netTag).trim());
      if (ct.netFirewall) ps.set("firewall", "1");
      if (ct.ipv4Mode === "dhcp") {
        ps.set("ip", "dhcp");
      } else if (ct.ipv4Mode === "static" && ct.ipv4Cidr.trim()) {
        ps.set("ip", ct.ipv4Cidr.trim());
        if (ct.ipv4Gw.trim()) ps.set("gw", ct.ipv4Gw.trim());
      }
      if (ct.ipv6Mode === "auto" || ct.ipv6Mode === "dhcp") {
        ps.set("ip6", ct.ipv6Mode);
      } else if (ct.ipv6Mode === "static" && ct.ipv6Cidr.trim()) {
        ps.set("ip6", ct.ipv6Cidr.trim());
        if (ct.ipv6Gw.trim()) ps.set("gw6", ct.ipv6Gw.trim());
      }
      payload.net0 = ps.toString();
    }

    if (ct.searchdomain.trim()) payload.searchdomain = ct.searchdomain.trim();
    if (ct.nameserver.trim()) payload.nameserver = ct.nameserver.trim();
    if (ct.startAfterCreate) payload.start = 1;
    return payload;
  }

  function validateStep() {
    if (stepIdx === 0) {
      const id = Number(ct.vmid);
      if (!Number.isInteger(id) || id < 100 || id > 999999999) {
        return "CT ID must be an integer between 100 and 999999999.";
      }
      if (ct.hostname.trim() && !DNS_NAME_RE.test(ct.hostname.trim())) {
        return "Hostname must be a valid DNS name.";
      }
      if (ct.password !== ct.confirmPassword) {
        return "Passwords do not match.";
      }
      if (ct.password && ct.password.length < 5) {
        return "Root password must be at least 5 characters.";
      }
    }
    if (stepIdx === 1) {
      if (ct.sourceMode === "oci" && !ct.ostemplate) {
        const chk = validateOciReferenceInput(ct.ociReference);
        if (!chk.valid) return chk.error;
        return "Click 'Pull OCI Image' to fetch the OCI container image before continuing.";
      }
      if (!ct.ostemplate) {
        return "Select a CT Template (vztmpl).";
      }
    }
    if (stepIdx === 2) {
      if (!ct.rootStorage) return "Select a Root Disk storage.";
      if (!(Number(ct.rootSizeGib) >= 1)) return "Root disk size must be at least 1 GiB.";
      for (const m of ct.mountpoints) {
        if (!m.mp || !m.mp.trim().startsWith("/")) {
          return "Every mountpoint path must start with '/'.";
        }
      }
    }
    if (stepIdx === 3) {
      if (!(Number(ct.cores) >= 1)) return "Cores must be >= 1.";
      if (!(Number(ct.memory) >= 64)) return "Memory must be >= 64 MiB.";
    }
    if (stepIdx === 4) {
      if (ct.ipv4Mode === "static" && !isValidCidr(ct.ipv4Cidr, false)) {
        return "IPv4 address must be a valid CIDR (e.g. 192.168.10.60/24).";
      }
      if (ct.ipv6Mode === "static" && ct.ipv6Cidr.trim() && !isValidCidr(ct.ipv6Cidr, false)) {
        return "IPv6 address must be a valid CIDR.";
      }
    }
    return "";
  }

  openModal({
    title: "Create LXC Container",
    subtitle: "5-Step Guided Container Wizard (Unprivileged + Nesting defaults)",
    width: 760,
    closeOnBackdrop: false,
    onClose: () => {
      ct.password = "";
      ct.confirmPassword = "";
      if (whatIf) {
        whatIf.destroy();
        whatIf = null;
      }
    },
    renderBody: (bodyEl, modal) => {
      const stepperHost = el("div");
      const errorBanner = el("div", { className: "notice error", hidden: true });
      const contentHost = el("div", { className: "wiz-body" });
      const whatIfHost = el("div", { className: "wiz-whatif-host" });
      const footerBar = el("div", { className: "wiz-footer" });

      bodyEl.append(stepperHost, errorBanner, contentHost, whatIfHost, footerBar);

      whatIf = createWhatIfSimulator({
        mode: "create",
        getParams: () => {
          let diskGib = Math.max(0, Number(ct.rootSizeGib) || 0);
          for (const m of ct.mountpoints) {
            if (!m.storage || m.storage === ct.rootStorage) {
              diskGib += Math.max(0, Number(m.sizeGib) || 0);
            }
          }
          return {
            targetNode: ct.node,
            deltaMemBytes: (Number(ct.memory) || 0) * MIB_BYTES,
            deltaCores: Math.max(1, Number(ct.cores) || 1),
            deltaDiskBytes: diskGib * GIB_BYTES,
            targetStorage: ct.rootStorage,
          };
        },
        onSelectNode: (nextNode) => {
          ct.node = nextNode;
          reloadNodeData();
        },
      });
      whatIfHost.appendChild(whatIf.element);

      async function reloadNodeData() {
        loadingNode = true;
        render();
        nodeCache = await fetchNodeResources(ct.node);
        if (
          nodeCache.rootStorages.length > 0 &&
          !nodeCache.rootStorages.some((s) => s.storage === ct.rootStorage)
        ) {
          ct.rootStorage = nodeCache.rootStorages[0].storage;
        }
        if (
          nodeCache.bridges.length > 0 &&
          !nodeCache.bridges.some((b) => b.iface === ct.netBridge)
        ) {
          ct.netBridge = nodeCache.bridges[0].iface;
        }
        if (!ct.ostemplate && nodeCache.templates.length > 0) {
          ct.ostemplate = nodeCache.templates[0].volid;
        }
        loadingNode = false;
        render();
      }

      apiGet("/api/cluster/nextid")
        .then((res) => {
          if (res?.data?.vmid) {
            ct.vmid = Number(res.data.vmid);
            render();
          }
        })
        .catch(() => {});
      reloadNodeData();

      function renderStepContent() {
        clear(contentHost);
        const grid = el("div", { className: "sf-grid" });

        if (stepIdx === 0) {
          const nodes = getNodes();
          const pools = getPools();
          const sshFileInput = el("input", {
            type: "file",
            accept: ".pub,text/plain",
            style: { display: "none" },
            onChange: async (ev) => {
              const f = ev.target.files?.[0];
              if (!f) return;
              const text = await f.text();
              ct.sshPublicKeys = text.trim();
              render();
            },
          });

          grid.append(
            makeField(
              "Target Node",
              makeSelect(
                nodes.map((n) => ({
                  value: n.node,
                  label: `${n.node} (${n.status || "online"})`,
                })),
                ct.node,
                (v) => {
                  ct.node = v;
                  reloadNodeData();
                }
              ),
              { required: true }
            ),
            makeField(
              "CT ID",
              el("input", {
                type: "number",
                min: 100,
                max: 999999999,
                value: ct.vmid,
                onInput: (ev) => {
                  ct.vmid = Number(ev.target.value);
                },
              }),
              { required: true }
            ),
            makeField(
              "Hostname",
              el("input", {
                type: "text",
                placeholder: `ct-${ct.vmid}`,
                value: ct.hostname,
                onInput: (ev) => {
                  ct.hostname = ev.target.value;
                },
              })
            ),
            makeField(
              "Resource Pool",
              makeSelect(
                pools.map((p) => ({ value: p.pool, label: p.pool })),
                ct.pool,
                (v) => {
                  ct.pool = v;
                },
                "None"
              )
            ),
            makeCheckbox("Unprivileged container (Recommended)", ct.unprivileged, (v) => {
              ct.unprivileged = v;
            }),
            makeCheckbox("Enable Nesting (systemd / Docker)", ct.nesting, (v) => {
              ct.nesting = v;
            }),
            makeField(
              "Root Password",
              el("input", {
                type: "password",
                autocomplete: "new-password",
                value: ct.password,
                onInput: (ev) => {
                  ct.password = ev.target.value;
                },
              }),
              { help: "Optional if SSH public key is configured." }
            ),
            makeField(
              "Confirm Password",
              el("input", {
                type: "password",
                autocomplete: "new-password",
                value: ct.confirmPassword,
                onInput: (ev) => {
                  ct.confirmPassword = ev.target.value;
                },
              })
            ),
            el(
              "div",
              { className: "sf-field full" },
              el(
                "div",
                { className: "sf-label-row" },
                el("label", { className: "sf-label", text: "SSH Public Key(s)" }),
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: "Load .pub File",
                  onClick: () => sshFileInput.click(),
                })
              ),
              sshFileInput,
              el("textarea", {
                rows: 3,
                placeholder: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... admin@workstation",
                value: ct.sshPublicKeys,
                onInput: (ev) => {
                  ct.sshPublicKeys = ev.target.value;
                },
              })
            )
          );
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 1) {
          const caps = getState().meta?.capabilities;
          const ociSupported = caps ? Boolean(caps.supports_oci_registry_pull) : true;
          const tmplStorages = getStorages().filter(
            (s) => s.node === ct.node && String(s.content || "").includes("vztmpl")
          );
          if (
            tmplStorages.length > 0 &&
            !tmplStorages.some((s) => s.storage === ct.ociStorage)
          ) {
            ct.ociStorage = tmplStorages[0].storage;
          }

          const modeBar = el(
            "div",
            { className: "dc-subtabs", dataset: { lxcSourceSwitcher: "1" }, style: { marginBottom: "10px" } },
            el("button", {
              type: "button",
              className: `btn btn-sm ${ct.sourceMode === "template" ? "btn-primary" : "btn-secondary"}`,
              dataset: { lxcSourceMode: "template" },
              text: t("oci.sourceTemplate"),
              onClick: () => {
                ct.sourceMode = "template";
                render();
              },
            }),
            el("button", {
              type: "button",
              className: `btn btn-sm ${ct.sourceMode === "oci" ? "btn-primary" : "btn-secondary"}`,
              dataset: { lxcSourceMode: "oci" },
              disabled: !ociSupported,
              title: ociSupported ? "Pull an OCI / Docker image (PVE 8.4+)" : t("oci.requires84"),
              text: ociSupported ? t("oci.sourceOci") : `${t("oci.sourceOci")} (8.4+)`,
              onClick: () => {
                ct.sourceMode = "oci";
                render();
              },
            })
          );
          contentHost.appendChild(modeBar);

          if (ct.sourceMode === "oci") {
            const pullStatus = el("div", {
              className: ct.ociPulledVolid ? "notice" : "sf-help",
              text: ct.ociPulledVolid
                ? `Pulled OCI image ready: ${ct.ociPulledVolid}`
                : "Enter a valid OCI reference (e.g. docker.io/library/alpine:3.20) and click Pull OCI Image.",
            });
            const pullBtn = el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              dataset: { lxcOciPullBtn: "1" },
              disabled: !ociSupported,
              text: t("oci.pullAction"),
              onClick: async () => {
                errorBanner.hidden = true;
                const chk = validateOciReferenceInput(ct.ociReference);
                if (!chk.valid) {
                  errorBanner.textContent = chk.error;
                  errorBanner.hidden = false;
                  return;
                }
                pullBtn.disabled = true;
                pullBtn.textContent = "Pulling...";
                try {
                  const res = await apiPost(
                    `/api/nodes/${encodeURIComponent(ct.node)}/storage/${encodeURIComponent(ct.ociStorage)}/oci-pull`,
                    { reference: chk.reference }
                  );
                  const volid = res?.data?.volid || "";
                  if (volid) {
                    ct.ociPulledVolid = volid;
                    ct.ostemplate = volid;
                  }
                  const upid = res?.upid || res?.data?.upid;
                  showToast(`Pulled OCI image ${chk.reference}`, "ok");
                  if (typeof upid === "string" && upid.startsWith("UPID:")) {
                    openTaskInDrawer(upid);
                  }
                  await reloadNodeData();
                } catch (err) {
                  errorBanner.textContent = err.message || "OCI pull failed";
                  errorBanner.hidden = false;
                } finally {
                  pullBtn.disabled = !ociSupported;
                  pullBtn.textContent = t("oci.pullAction");
                }
              },
            });

            grid.append(
              makeField(
                "Target Template Storage (vztmpl)",
                makeSelect(
                  (tmplStorages.length ? tmplStorages : [{ storage: ct.ociStorage, plugintype: "dir" }]).map(
                    (s) => ({ value: s.storage, label: `${s.storage} (${s.plugintype || "dir"})` })
                  ),
                  ct.ociStorage,
                  (v) => {
                    ct.ociStorage = v;
                  }
                ),
                { required: true }
              ),
              makeField(
                t("oci.refLabel"),
                el("input", {
                  type: "text",
                  className: "mono",
                  dataset: { lxcOciRefInput: "1" },
                  value: ct.ociReference,
                  placeholder: "docker.io/library/alpine:3.20",
                  onInput: (ev) => {
                    ct.ociReference = ev.target.value;
                  },
                }),
                { required: true }
              ),
              el(
                "div",
                { className: "sf-field full" },
                el("div", { className: "actions-row" }, pullBtn, ct.ociPulledVolid ? badge("OCI Ready", "ok") : null),
                pullStatus
              )
            );
            contentHost.appendChild(grid);
            return;
          }

          grid.append(
            makeField(
              "CT Template (vztmpl)",
              makeSelect(
                nodeCache.templates.map((tItem) => ({
                  value: tItem.volid,
                  label: `${tItem.volid} (${formatBytes(tItem.size || 0)})`,
                })),
                ct.ostemplate,
                (v) => {
                  ct.ostemplate = v;
                },
                loadingNode ? "Loading CT templates..." : "Select CT template..."
              ),
              {
                full: true,
                required: true,
                help: "Templates discovered across all vztmpl-enabled storages on this node.",
              }
            )
          );
          contentHost.appendChild(grid);
          return;
        }

        if (stepIdx === 2) {
          const storageOpts = nodeCache.rootStorages.map((s) => ({
            value: s.storage,
            label: `${s.storage} (${s.type}, ${formatBytes(s.avail || 0)} free)`,
          }));
          grid.append(
            makeField(
              "Root Disk Storage (rootfs)",
              makeSelect(storageOpts, ct.rootStorage, (v) => {
                ct.rootStorage = v;
                whatIf?.update();
              }),
              { required: true }
            ),
            makeField(
              "Root Disk Size (GiB)",
              el("input", {
                type: "number",
                min: 1,
                max: 65536,
                value: ct.rootSizeGib,
                onInput: (ev) => {
                  ct.rootSizeGib = Number(ev.target.value);
                  whatIf?.update();
                },
              }),
              { required: true }
            )
          );
          contentHost.appendChild(grid);

          const mpCard = el(
            "div",
            { className: "card", style: { marginTop: "12px" } },
            el(
              "div",
              { className: "card-header" },
              el("h3", { className: "card-title", text: "Additional Mountpoints (mp0..mp7)" }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "+ Add Mountpoint",
                disabled: ct.mountpoints.length >= 8,
                onClick: () => {
                  ct.mountpoints.push({
                    storage: ct.rootStorage,
                    sizeGib: 16,
                    mp: `/mnt/data${ct.mountpoints.length}`,
                    backup: true,
                    ro: false,
                  });
                  render();
                },
              })
            )
          );

          if (ct.mountpoints.length === 0) {
            mpCard.appendChild(
              el("div", {
                className: "muted",
                text: "No additional mountpoints configured. Click '+ Add Mountpoint' to attach extra volumes.",
              })
            );
          } else {
            ct.mountpoints.forEach((m, idx) => {
              const row = el(
                "div",
                { className: "sf-grid", style: { marginBottom: "8px", paddingBottom: "8px", borderBottom: "1px solid var(--border)" } },
                makeField(
                  `mp${idx} Storage`,
                  makeSelect(storageOpts, m.storage, (v) => {
                    m.storage = v;
                    whatIf?.update();
                  })
                ),
                makeField(
                  `mp${idx} Size (GiB)`,
                  el("input", {
                    type: "number",
                    min: 1,
                    value: m.sizeGib,
                    onInput: (ev) => {
                      m.sizeGib = Number(ev.target.value);
                      whatIf?.update();
                    },
                  })
                ),
                makeField(
                  `mp${idx} Mount Path`,
                  el("input", {
                    type: "text",
                    placeholder: "/mnt/data",
                    value: m.mp,
                    onInput: (ev) => {
                      m.mp = ev.target.value;
                    },
                  })
                ),
                el(
                  "div",
                  { className: "actions-row", style: { alignSelf: "end" } },
                  makeCheckbox("Backup", m.backup, (v) => {
                    m.backup = v;
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm btn-danger",
                    text: "Remove",
                    onClick: () => {
                      ct.mountpoints.splice(idx, 1);
                      render();
                    },
                  })
                )
              );
              mpCard.appendChild(row);
            });
          }
          contentHost.appendChild(mpCard);
          return;
        }

        if (stepIdx === 3) {
          grid.append(
            makeField(
              "CPU Cores",
              el("input", {
                type: "number",
                min: 1,
                max: 128,
                value: ct.cores,
                onInput: (ev) => {
                  ct.cores = Number(ev.target.value);
                  whatIf?.update();
                },
              }),
              { required: true }
            ),
            makeField(
              "CPU Limit (optional)",
              el("input", {
                type: "number",
                min: 0,
                step: 0.5,
                placeholder: "unlimited",
                value: ct.cpulimit,
                onInput: (ev) => {
                  ct.cpulimit = ev.target.value;
                },
              })
            ),
            makeField(
              "Memory (MiB)",
              el("input", {
                type: "number",
                min: 64,
                max: 1048576,
                step: 128,
                value: ct.memory,
                onInput: (ev) => {
                  ct.memory = Number(ev.target.value);
                  whatIf?.update();
                },
              }),
              { required: true }
            ),
            makeField(
              "Swap (MiB)",
              el("input", {
                type: "number",
                min: 0,
                max: 1048576,
                step: 128,
                value: ct.swap,
                onInput: (ev) => {
                  ct.swap = Number(ev.target.value);
                },
              })
            )
          );
          contentHost.appendChild(grid);
          return;
        }

        // Step 5: Network, DNS & Summary Confirm
        const bridgeOpts = nodeCache.bridges.map((b) => ({
          value: b.iface,
          label: `${b.iface}${b.cidr ? ` (${b.cidr})` : ""}`,
        }));
        grid.append(
          makeField(
            "Interface Name",
            el("input", {
              type: "text",
              value: ct.netName,
              onInput: (ev) => {
                ct.netName = ev.target.value;
              },
            })
          ),
          makeField(
            "Bridge",
            makeSelect(bridgeOpts, ct.netBridge, (v) => {
              ct.netBridge = v;
            })
          ),
          makeField(
            "IPv4 Mode",
            makeSelect(
              [
                { value: "dhcp", label: "DHCP" },
                { value: "static", label: "Static CIDR" },
                { value: "none", label: "None" },
              ],
              ct.ipv4Mode,
              (v) => {
                ct.ipv4Mode = v;
                render();
              }
            )
          ),
          makeField(
            "VLAN Tag",
            el("input", {
              type: "number",
              min: 1,
              max: 4094,
              placeholder: "no VLAN",
              value: ct.netTag,
              onInput: (ev) => {
                ct.netTag = ev.target.value;
              },
            })
          )
        );
        if (ct.ipv4Mode === "static") {
          grid.append(
            makeField(
              "IPv4/CIDR",
              el("input", {
                type: "text",
                placeholder: "192.168.10.60/24",
                value: ct.ipv4Cidr,
                onInput: (ev) => {
                  ct.ipv4Cidr = ev.target.value;
                },
              }),
              { required: true }
            ),
            makeField(
              "Gateway (IPv4)",
              el("input", {
                type: "text",
                placeholder: "192.168.10.1",
                value: ct.ipv4Gw,
                onInput: (ev) => {
                  ct.ipv4Gw = ev.target.value;
                },
              })
            )
          );
        }
        grid.append(
          makeField(
            "IPv6 Mode",
            makeSelect(
              [
                { value: "auto", label: "SLAAC (auto)" },
                { value: "dhcp", label: "DHCPv6" },
                { value: "static", label: "Static CIDR" },
                { value: "none", label: "None" },
              ],
              ct.ipv6Mode,
              (v) => {
                ct.ipv6Mode = v;
                render();
              }
            )
          ),
          makeCheckbox("Firewall", ct.netFirewall, (v) => {
            ct.netFirewall = v;
          }),
          makeField(
            "DNS Domain (searchdomain)",
            el("input", {
              type: "text",
              placeholder: "use host settings",
              value: ct.searchdomain,
              onInput: (ev) => {
                ct.searchdomain = ev.target.value;
              },
            })
          ),
          makeField(
            "DNS Servers (nameserver)",
            el("input", {
              type: "text",
              placeholder: "1.1.1.1 8.8.8.8",
              value: ct.nameserver,
              onInput: (ev) => {
                ct.nameserver = ev.target.value;
              },
            })
          ),
          makeCheckbox("Start container after created", ct.startAfterCreate, (v) => {
            ct.startAfterCreate = v;
          })
        );
        contentHost.appendChild(grid);

        const preview = buildLxcPayload(false);
        const tbl = el("table", { className: "kv-table wiz-summary" });
        for (const [k, v] of Object.entries(preview)) {
          tbl.appendChild(
            el("tr", {}, el("th", { text: k }), el("td", { className: "mono", text: String(v) }))
          );
        }
        contentHost.appendChild(
          el(
            "div",
            { className: "card", style: { marginTop: "12px" } },
            el(
              "div",
              { className: "card-header" },
              el("h3", { className: "card-title", text: `Review Container (${ct.node})` }),
              badge(ct.unprivileged ? "Unprivileged LXC" : "Privileged LXC", "ok")
            ),
            tbl
          )
        );
      }

      function renderFooter() {
        clear(footerBar);
        const left = el("div", { className: "actions-row" });
        const right = el("div", { className: "actions-row" });
        left.appendChild(
          el("span", {
            className: "muted",
            text: `Step ${stepIdx + 1} of ${steps.length} — ${steps[stepIdx].label}`,
          })
        );
        right.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-secondary",
            text: "Cancel",
            onClick: () => modal.close(),
          })
        );
        if (stepIdx > 0) {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-secondary",
              text: "← Back",
              onClick: () => {
                errorBanner.hidden = true;
                stepIdx -= 1;
                render();
              },
            })
          );
        }
        if (stepIdx < steps.length - 1) {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-primary",
              text: "Next →",
              onClick: () => {
                const err = validateStep();
                if (err) {
                  errorBanner.textContent = err;
                  errorBanner.hidden = false;
                  return;
                }
                errorBanner.hidden = true;
                stepIdx += 1;
                render();
              },
            })
          );
        } else {
          right.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-primary",
              text: "Create CT",
              onClick: async (ev) => {
                const err = validateStep();
                if (err) {
                  errorBanner.textContent = err;
                  errorBanner.hidden = false;
                  return;
                }
                errorBanner.hidden = true;
                const btn = ev.currentTarget;
                btn.disabled = true;
                try {
                  const payload = buildLxcPayload(true);
                  ct.password = "";
                  ct.confirmPassword = "";
                  const res = await apiPost(
                    `/api/nodes/${encodeURIComponent(ct.node)}/lxc`,
                    payload
                  );
                  const upid = res?.data?.upid;
                  showToast(`Created LXC ${ct.vmid} (${payload.hostname}) on ${ct.node}`, "ok");
                  if (typeof upid === "string" && upid.startsWith("UPID:")) {
                    openTaskInDrawer(upid);
                  }
                  modal.close();
                  selectResource(`lxc/${ct.vmid}`, "summary");
                } catch (e) {
                  errorBanner.textContent = e.message || "Failed to create LXC container";
                  errorBanner.hidden = false;
                } finally {
                  btn.disabled = false;
                }
              },
            })
          );
        }
        footerBar.append(left, right);
      }

      function render() {
        clear(stepperHost);
        stepperHost.appendChild(
          renderStepper(steps, stepIdx, (idx) => {
            errorBanner.hidden = true;
            stepIdx = idx;
            render();
          })
        );
        renderStepContent();
        whatIf?.update();
        renderFooter();
      }

      render();
    },
  });
}

/**
 * Single Clone Modal
 */
export function openCloneGuestModal(guest) {
  const nodes = getNodes();
  const pools = getPools();
  const form = {
    newid: 110,
    name: `${guest.name || guest.vmid}-clone`,
    target: guest.node,
    full: !guest.template,
    storage: "",
    pool: guest.pool || "",
    description: "",
  };

  let cloneModalRef = null;
  cloneModalRef = openModal({
    title: `Clone ${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`,
    subtitle: guest.template
      ? "Template source supports both fast Linked Clones and Full Clones"
      : "Full Clone copies all virtual disks to a new guest ID",
    width: 640,
    onClose: () => cloneModalRef?._destroyWhatIf?.(),
    renderBody: (bodyEl, modal) => {
      let whatIf = null;
      let sourceStorage = "local-nvme";

      const errorBanner = el("div", { className: "notice error", hidden: true });
      const grid = el("div", { className: "sf-grid" });
      const storageSel = el("select", {
        onChange: (ev) => {
          form.storage = ev.target.value;
          whatIf?.update();
        },
      });
      const newidInput = el("input", {
        type: "number",
        min: 100,
        max: 999999999,
        value: form.newid,
        onInput: (ev) => {
          form.newid = Number(ev.target.value);
        },
      });

      const loadTargetStorages = async (targetNode) => {
        const content = guest.type === "qemu" ? "images" : "rootdir";
        const res = await apiGet(
          `/api/nodes/${encodeURIComponent(targetNode)}/storage?content=${content}`
        ).catch(() => null);
        const list = res?.data || [];
        clear(storageSel);
        storageSel.appendChild(el("option", { value: "", text: "Same as source" }));
        for (const s of list) {
          storageSel.appendChild(
            el("option", {
              value: s.storage,
              text: `${s.storage} (${s.type}, ${formatBytes(s.avail || 0)} free)`,
            })
          );
        }
      };

      apiGet("/api/cluster/nextid")
        .then((res) => {
          if (res?.data?.vmid) {
            form.newid = Number(res.data.vmid);
            newidInput.value = String(form.newid);
          }
        })
        .catch(() => {});
      loadTargetStorages(form.target);

      const targetNodeSel = makeSelect(
        nodes.map((n) => ({ value: n.node, label: n.node })),
        form.target,
        (v) => {
          form.target = v;
          loadTargetStorages(v);
          whatIf?.update();
        }
      );

      grid.append(
        makeField("Target Node", targetNodeSel, { required: true }),
        makeField("New ID", newidInput, { required: true }),
        makeField(
          guest.type === "qemu" ? "New VM Name" : "New Hostname",
          el("input", {
            type: "text",
            value: form.name,
            onInput: (ev) => {
              form.name = ev.target.value;
            },
          })
        ),
        makeField(
          "Clone Mode",
          makeSelect(
            guest.template
              ? [
                  { value: "0", label: "Linked Clone (Instant, requires template)" },
                  { value: "1", label: "Full Clone (Independent copy)" },
                ]
              : [{ value: "1", label: "Full Clone" }],
            form.full ? "1" : "0",
            (v) => {
              form.full = v === "1";
              whatIf?.update();
            }
          )
        ),
        makeField("Target Storage", storageSel),
        makeField(
          "Resource Pool",
          makeSelect(
            pools.map((p) => ({ value: p.pool, label: p.pool })),
            form.pool,
            (v) => {
              form.pool = v;
            },
            "None"
          )
        )
      );

      whatIf = createWhatIfSimulator({
        mode: "clone",
        getParams: () => ({
          targetNode: form.target,
          deltaMemBytes: Number(guest.maxmem) || 0,
          deltaCores: Number(guest.maxcpu) || 0,
          deltaDiskBytes: form.full ? Number(guest.maxdisk) || 0 : 0,
          targetStorage: form.storage || sourceStorage,
        }),
        onSelectNode: (nextNode) => {
          form.target = nextNode;
          targetNodeSel.value = nextNode;
          loadTargetStorages(nextNode);
          whatIf?.update();
        },
      });
      modal._destroyWhatIf = () => {
        if (whatIf) {
          whatIf.destroy();
          whatIf = null;
        }
      };

      apiGetSwr(
        `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/config`,
        { freshMs: 10000 }
      )
        .then((res) => {
          const detected = detectPrimaryStorageFromConfig(res?.data?.config || res?.data);
          if (detected) {
            sourceStorage = detected;
            whatIf?.update();
          }
        })
        .catch(() => {});

      bodyEl.append(errorBanner, grid, whatIf.element);
      modal._submit = async () => {
        errorBanner.hidden = true;
        const res = await apiPost(
          `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/clone`,
          {
            newid: Number(form.newid),
            name: form.name.trim(),
            target: form.target,
            full: form.full,
            storage: form.storage || undefined,
            pool: form.pool || undefined,
          }
        );
        const upid = res?.data?.upid;
        showToast(`Cloned ${guest.vmid} → ${form.newid} (${form.name})`, "ok");
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        selectResource(`${guest.type}/${form.newid}`, "summary");
      };
      modal._setError = (msg) => {
        errorBanner.textContent = msg;
        errorBanner.hidden = false;
      };
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: "Clone",
        variant: "primary",
        onClick: async (modal, btn) => {
          btn.disabled = true;
          try {
            await modal._submit();
            modal.close();
          } catch (err) {
            modal._setError(err.message || "Clone failed");
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

/**
 * Mass-Clone Modal (N instances with auto VMID allocation)
 */
export function openMassCloneModal(guest) {
  const nodes = getNodes();
  const pools = getPools();
  const form = {
    count: 3,
    start_vmid: "",
    name_prefix: `${guest.name || guest.vmid}-node`,
    target: guest.node,
    full: !guest.template,
    storage: "",
    pool: guest.pool || "",
    start_after_clone: false,
  };

  let massModalRef = null;
  massModalRef = openModal({
    title: `Mass-Clone ${guest.type.toUpperCase()} ${guest.vmid} (N Instances)`,
    subtitle: "Automatically allocates collision-free VMIDs and clones sequentially",
    width: 660,
    onClose: () => massModalRef?._destroyWhatIf?.(),
    renderBody: (bodyEl, modal) => {
      let whatIf = null;
      let sourceStorage = "local-nvme";
      const errorBanner = el("div", { className: "notice error", hidden: true });
      const previewEl = el("div", { className: "notice", text: "Calculating VMID allocation..." });
      const grid = el("div", { className: "sf-grid" });

      async function updatePreview() {
        const cnt = Math.max(1, Math.min(50, Number(form.count) || 1));
        const qs = new URLSearchParams({ count: String(cnt) });
        if (String(form.start_vmid).trim()) {
          qs.set("vmid", String(form.start_vmid).trim());
        }
        try {
          const res = await apiGet(`/api/cluster/nextid?${qs.toString()}`);
          const ids = res?.data?.vmids || [];
          const names = ids.map(
            (id, i) => `${id} (${form.name_prefix.trim() || "clone"}-${String(i + 1).padStart(2, "0")})`
          );
          previewEl.textContent = `Planned instances (${ids.length}): ${names.slice(0, 6).join(", ")}${names.length > 6 ? " ..." : ""}`;
        } catch (err) {
          previewEl.textContent = `VMID preview unavailable: ${err.message}`;
        }
      }

      const targetNodeSel = makeSelect(
        nodes.map((n) => ({ value: n.node, label: n.node })),
        form.target,
        (v) => {
          form.target = v;
          whatIf?.update();
        }
      );

      grid.append(
        makeField(
          "Number of Clones (1–50)",
          el("input", {
            type: "number",
            min: 1,
            max: 50,
            value: form.count,
            onInput: (ev) => {
              form.count = Number(ev.target.value);
              updatePreview();
              whatIf?.update();
            },
          }),
          { required: true }
        ),
        makeField(
          "Starting VMID (optional)",
          el("input", {
            type: "number",
            min: 100,
            max: 999999999,
            placeholder: "Auto (/cluster/nextid)",
            value: form.start_vmid,
            onInput: (ev) => {
              form.start_vmid = ev.target.value;
              updatePreview();
            },
          })
        ),
        makeField(
          "Name Prefix",
          el("input", {
            type: "text",
            value: form.name_prefix,
            onInput: (ev) => {
              form.name_prefix = ev.target.value;
              updatePreview();
            },
          }),
          { required: true, help: "Instances will be named <prefix>-01, <prefix>-02, ..." }
        ),
        makeField("Target Node", targetNodeSel),
        makeField(
          "Clone Mode",
          makeSelect(
            guest.template
              ? [
                  { value: "0", label: "Linked Clone (Fast)" },
                  { value: "1", label: "Full Clone" },
                ]
              : [{ value: "1", label: "Full Clone" }],
            form.full ? "1" : "0",
            (v) => {
              form.full = v === "1";
              whatIf?.update();
            }
          )
        ),
        makeField(
          "Resource Pool",
          makeSelect(
            pools.map((p) => ({ value: p.pool, label: p.pool })),
            form.pool,
            (v) => {
              form.pool = v;
            },
            "None"
          )
        ),
        makeCheckbox(
          "Start clones automatically after creation",
          form.start_after_clone,
          (v) => {
            form.start_after_clone = v;
          },
          { full: true }
        )
      );

      whatIf = createWhatIfSimulator({
        mode: "mass-clone",
        getParams: () => {
          const count = Math.max(1, Math.min(50, Number(form.count) || 1));
          return {
            targetNode: form.target,
            copyCount: count,
            deltaMemBytes: (Number(guest.maxmem) || 0) * count,
            deltaCores: (Number(guest.maxcpu) || 0) * count,
            deltaDiskBytes: form.full ? (Number(guest.maxdisk) || 0) * count : 0,
            targetStorage: form.storage || sourceStorage,
          };
        },
        onSelectNode: (nextNode) => {
          form.target = nextNode;
          targetNodeSel.value = nextNode;
          whatIf?.update();
        },
      });
      modal._destroyWhatIf = () => {
        if (whatIf) {
          whatIf.destroy();
          whatIf = null;
        }
      };

      apiGetSwr(
        `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/config`,
        { freshMs: 10000 }
      )
        .then((res) => {
          const detected = detectPrimaryStorageFromConfig(res?.data?.config || res?.data);
          if (detected) {
            sourceStorage = detected;
            whatIf?.update();
          }
        })
        .catch(() => {});

      bodyEl.append(errorBanner, previewEl, grid, whatIf.element);
      updatePreview();

      modal._submit = async () => {
        errorBanner.hidden = true;
        const payload = {
          count: Number(form.count),
          name_prefix: form.name_prefix.trim(),
          target: form.target,
          full: form.full,
          pool: form.pool || undefined,
          start_after_clone: form.start_after_clone,
        };
        if (String(form.start_vmid).trim()) {
          payload.start_vmid = Number(form.start_vmid);
        }
        const res = await apiPost(
          `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/mass-clone`,
          payload
        );
        const created = res?.data?.clones || [];
        showToast(`Mass-cloned ${created.length} instances from ${guest.vmid}`, "ok");
        const firstUpid = created[0]?.upid;
        if (typeof firstUpid === "string" && firstUpid.startsWith("UPID:")) {
          openTaskInDrawer(firstUpid);
        }
      };
      modal._setError = (msg) => {
        errorBanner.textContent = msg;
        errorBanner.hidden = false;
      };
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: "Run Mass-Clone",
        variant: "primary",
        onClick: async (modal, btn) => {
          btn.disabled = true;
          try {
            await modal._submit();
            modal.close();
          } catch (err) {
            modal._setError(err.message || "Mass-clone failed");
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

/**
 * Migrate Modal (Same-Cluster Live/Offline Migration + Cross-Cluster Fleet Remote Migrate)
 */
export function openMigrateGuestModal(guest, { defaultTargetNode = null } = {}) {
  const otherNodes = getNodes().filter((n) => n.node !== guest.node);
  const fleetClusters = getState().fleet?.clusters || [];
  const activeClusterId = getState().fleet?.activeClusterId || "";
  const hasRemotePeers = fleetClusters.filter((c) => c.id !== activeClusterId).length > 0;

  if (otherNodes.length === 0 && !hasRemotePeers) {
    showToast("No other cluster nodes or fleet clusters available for migration", "warn");
    return;
  }

  const preferredTarget =
    defaultTargetNode && otherNodes.some((n) => n.node === defaultTargetNode)
      ? defaultTargetNode
      : otherNodes[0]?.node || "";

  const running = guest.status === "running";
  const form = {
    mode: otherNodes.length > 0 ? "local" : "remote", // "local" | "remote"
    target: preferredTarget,
    online: running,
    with_local_disks: true,
    target_cluster_id: "",
    target_node: "",
    target_storage: "",
    target_bridge: "",
    target_vmid: "",
    delete_source: false,
  };

  let migrateModalRef = null;
  migrateModalRef = openModal({
    title: `Migrate ${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`,
    subtitle: `Source node: ${guest.node} · Status: ${guest.status}`,
    width: 640,
    onClose: () => migrateModalRef?._destroyWhatIf?.(),
    renderBody: (bodyEl, modal) => {
      let whatIf = null;
      let sourceStorage = "";
      let sourceProtected = false;
      let peerClusters = [];
      let remoteNodes = [];
      let remoteStorages = [];
      let remoteBridges = [];
      let loadingRemote = false;

      const errorBanner = el("div", { className: "notice error", hidden: true });
      const modeBar = el("div", { className: "dc-subtabs", dataset: { migrateModeBar: "1" }, style: { marginBottom: "10px" } });
      const formHost = el("div");
      const whatIfHost = el("div");

      function renderModeBar() {
        clear(modeBar);
        modeBar.append(
          el("button", {
            type: "button",
            className: `btn btn-sm ${form.mode === "local" ? "btn-primary" : "btn-secondary"}`,
            dataset: { migrateMode: "local" },
            disabled: otherNodes.length === 0,
            text: t("remoteMigrate.sameCluster"),
            onClick: () => {
              form.mode = "local";
              renderForm();
            },
          }),
          el("button", {
            type: "button",
            className: `btn btn-sm ${form.mode === "remote" ? "btn-primary" : "btn-secondary"}`,
            dataset: { migrateMode: "remote" },
            text: t("remoteMigrate.crossCluster"),
            onClick: () => {
              form.mode = "remote";
              renderForm();
              if (peerClusters.length === 0) {
                loadRemoteClusters();
              }
            },
          })
        );
      }

      async function loadRemoteNodeInventory(clusterId, nodeName) {
        if (!clusterId || !nodeName) return;
        loadingRemote = true;
        renderForm();
        const enc = encodeURIComponent(nodeName);
        const contentKind = guest.type === "qemu" ? "images" : "rootdir";
        const [stRes, netRes] = await Promise.all([
          apiGet(`/api/nodes/${enc}/storage?content=${contentKind}`, { clusterId }).catch(() => ({ data: [] })),
          apiGet(`/api/nodes/${enc}/network`, { clusterId }).catch(() => ({ data: [] })),
        ]);
        remoteStorages = stRes?.data || [];
        remoteBridges = (netRes?.data || []).filter((b) => String(b.type || "").includes("bridge"));
        if (!remoteStorages.some((s) => s.storage === form.target_storage)) {
          form.target_storage = remoteStorages[0]?.storage || "";
        }
        if (!remoteBridges.some((b) => b.iface === form.target_bridge)) {
          form.target_bridge = remoteBridges[0]?.iface || "";
        }
        loadingRemote = false;
        renderForm();
      }

      async function loadRemoteClusterNodes(clusterId) {
        if (!clusterId) return;
        loadingRemote = true;
        renderForm();
        try {
          const snapRes = await apiGet("/api/cluster/snapshot", { clusterId });
          const resources = snapRes?.resources || snapRes?.data?.resources || [];
          remoteNodes = resources.filter((r) => r.type === "node");
          if (remoteNodes.length === 0) {
            const ov = await apiGet("/api/cluster/overview", { clusterId }).catch(() => null);
            remoteNodes = ov?.data?.nodes || [];
          }
          if (!remoteNodes.some((n) => n.node === form.target_node)) {
            form.target_node = remoteNodes[0]?.node || "";
          }
          if (form.target_node) {
            await loadRemoteNodeInventory(clusterId, form.target_node);
            return;
          }
        } catch (err) {
          errorBanner.textContent = `Failed to inspect target cluster '${clusterId}': ${err.message}`;
          errorBanner.hidden = false;
        }
        loadingRemote = false;
        renderForm();
      }

      async function loadRemoteClusters() {
        loadingRemote = true;
        renderForm();
        try {
          const res = await apiGet("/api/clusters");
          const curId = res?.active_cluster_id || activeClusterId;
          peerClusters = (res?.clusters || []).filter((c) => c.id !== curId);
          if (!peerClusters.some((c) => c.id === form.target_cluster_id)) {
            form.target_cluster_id = peerClusters[0]?.id || "";
          }
          if (form.target_cluster_id) {
            await loadRemoteClusterNodes(form.target_cluster_id);
            return;
          }
        } catch (err) {
          errorBanner.textContent = `Failed to load fleet clusters: ${err.message}`;
          errorBanner.hidden = false;
        }
        loadingRemote = false;
        renderForm();
      }

      function renderForm() {
        renderModeBar();
        clear(formHost);
        const grid = el("div", { className: "sf-grid" });

        if (form.mode === "local") {
          whatIfHost.hidden = false;
          const targetNodeSel = makeSelect(
            otherNodes.map((n) => ({
              value: n.node,
              label: `${n.node} (${n.status}, ${formatBytes(n.maxmem || 0)} RAM)`,
            })),
            form.target,
            (v) => {
              form.target = v;
              whatIf?.update();
            }
          );
          grid.append(
            makeField(t("remoteMigrate.targetNode"), targetNodeSel, { full: true, required: true }),
            makeCheckbox(
              guest.type === "qemu"
                ? "Online Live Migration (zero downtime)"
                : "Restart Mode (required for running LXC)",
              form.online,
              (v) => {
                form.online = v;
              },
              { full: true }
            ),
            guest.type === "qemu"
              ? makeCheckbox(
                  "Migrate Local Disks (--with-local-disks)",
                  form.with_local_disks,
                  (v) => {
                    form.with_local_disks = v;
                    whatIf?.update();
                  },
                  { full: true }
                )
              : null
          );
          formHost.appendChild(grid);
          whatIf?.update();
          return;
        }

        // Cross-Cluster Fleet mode
        whatIfHost.hidden = true;
        if (peerClusters.length === 0 && !loadingRemote) {
          formHost.appendChild(
            el("div", {
              className: "notice warn",
              text: "No peer clusters registered in Fleet Registry. Add a cluster in Fleet Galaxy first.",
            })
          );
          return;
        }

        const selectedCluster = peerClusters.find((c) => c.id === form.target_cluster_id);
        const clusterSel = makeSelect(
          peerClusters.map((c) => ({
            value: c.id,
            label: `${c.name} (${c.id}${c.health?.pve_version ? ` · PVE ${c.health.pve_version}` : ""})`,
          })),
          form.target_cluster_id,
          (v) => {
            form.target_cluster_id = v;
            form.target_node = "";
            form.target_storage = "";
            form.target_bridge = "";
            loadRemoteClusterNodes(v);
          },
          loadingRemote && peerClusters.length === 0 ? "Loading fleet clusters..." : null
        );
        clusterSel.dataset.remoteTargetCluster = "1";

        const nodeSel = makeSelect(
          remoteNodes.map((n) => ({
            value: n.node,
            label: `${n.node} (${n.status || "online"}, ${formatBytes(n.maxmem || 0)} RAM)`,
          })),
          form.target_node,
          (v) => {
            form.target_node = v;
            loadRemoteNodeInventory(form.target_cluster_id, v);
          },
          loadingRemote ? "Loading nodes..." : "Select target node..."
        );
        nodeSel.dataset.remoteTargetNode = "1";

        const storageSel = makeSelect(
          remoteStorages.map((s) => ({
            value: s.storage,
            label: `${s.storage} (${s.type || s.plugintype || "storage"}, ${formatBytes(s.avail || 0)} free)`,
          })),
          form.target_storage,
          (v) => {
            form.target_storage = v;
          },
          loadingRemote ? "Loading storages..." : "Select target storage..."
        );
        storageSel.dataset.remoteTargetStorage = "1";

        const bridgeSel = makeSelect(
          remoteBridges.map((b) => ({
            value: b.iface,
            label: `${b.iface}${b.cidr ? ` (${b.cidr})` : ""}`,
          })),
          form.target_bridge,
          (v) => {
            form.target_bridge = v;
          },
          loadingRemote ? "Loading bridges..." : "Select target bridge..."
        );
        bridgeSel.dataset.remoteTargetBridge = "1";

        const deleteCb = el("input", {
          type: "checkbox",
          checked: !sourceProtected && form.delete_source,
          disabled: sourceProtected,
          onChange: (ev) => {
            form.delete_source = ev.target.checked;
          },
        });

        grid.append(
          makeField(t("remoteMigrate.targetCluster"), clusterSel, { required: true }),
          makeField(t("remoteMigrate.targetNode"), nodeSel, { required: true }),
          makeField(t("remoteMigrate.targetStorage"), storageSel, { required: true }),
          makeField(t("remoteMigrate.targetBridge"), bridgeSel, { required: true }),
          makeField(
            t("remoteMigrate.targetVmid"),
            el("input", {
              type: "number",
              min: 100,
              max: 999999999,
              placeholder: `Default: ${guest.vmid}`,
              value: form.target_vmid,
              onInput: (ev) => {
                form.target_vmid = ev.target.value.trim();
              },
            })
          ),
          makeCheckbox("Online migration (live transfer)", form.online, (v) => {
            form.online = v;
          }),
          el(
            "div",
            { className: "sf-field full" },
            el("label", { className: "sf-checkbox-row" }, deleteCb, el("span", { text: t("remoteMigrate.deleteSource") })),
            sourceProtected
              ? el("div", { className: "sf-help", text: t("remoteMigrate.protectionBlocked") })
              : null
          )
        );
        formHost.appendChild(grid);

        if (selectedCluster?.health) {
          const h = selectedCluster.health;
          const projectedMem = (Number(h.mem_used) || 0) + (Number(guest.maxmem) || 0);
          const projectedPct = h.mem_total > 0 ? Math.min(100, Math.round((projectedMem / h.mem_total) * 100)) : 0;
          formHost.appendChild(
            el(
              "div",
              { className: "card", dataset: { remoteWhatIf: "1" }, style: { marginTop: "10px" } },
              el(
                "div",
                { className: "card-header" },
                el("h3", { className: "card-title", text: `Cross-Cluster What-If Preview (${selectedCluster.name})` }),
                badge(`Projected RAM: ${projectedPct}%`, projectedPct >= 85 ? "err" : projectedPct >= 70 ? "warn" : "ok")
              ),
              el("div", {
                className: "muted mono",
                text: `Target credentials resolved strictly server-side via FleetRegistry · +${formatBytes(guest.maxmem || 0)} RAM, +${guest.maxcpu || 1} vCPU`,
              })
            )
          );
        }
      }

      whatIf = createWhatIfSimulator({
        mode: "migrate",
        getParams: () => {
          const stInfo = sourceStorage
            ? getStorages().find((s) => s.storage === sourceStorage && s.node === form.target)
            : null;
          const isLocalMove = Boolean(
            form.with_local_disks && sourceStorage && !(stInfo?.shared === 1 || stInfo?.shared === true)
          );
          return {
            sourceNode: guest.node,
            targetNode: form.target,
            deltaMemBytes: Number(guest.maxmem) || 0,
            deltaCores: Number(guest.maxcpu) || 0,
            deltaDiskBytes: isLocalMove ? Number(guest.maxdisk) || 0 : 0,
            targetStorage: isLocalMove ? sourceStorage : "",
          };
        },
        onSelectNode: (nextNode) => {
          form.target = nextNode;
          renderForm();
        },
      });
      whatIfHost.appendChild(whatIf.element);
      modal._destroyWhatIf = () => {
        if (whatIf) {
          whatIf.destroy();
          whatIf = null;
        }
      };

      apiGetSwr(
        `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/config`,
        { freshMs: 10000 }
      )
        .then((res) => {
          const cfg = res?.data?.config || res?.data || {};
          const detected = detectPrimaryStorageFromConfig(cfg);
          sourceProtected = cfg.protection === 1 || cfg.protection === "1" || cfg.protection === true;
          if (sourceProtected) form.delete_source = false;
          if (detected) {
            sourceStorage = detected;
          }
          renderForm();
        })
        .catch(() => {});

      bodyEl.append(errorBanner, modeBar, formHost, whatIfHost);
      renderForm();
      if (form.mode === "remote") {
        loadRemoteClusters();
      }

      modal._submit = async () => {
        errorBanner.hidden = true;
        if (form.mode === "local") {
          const res = await apiPost(
            `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/migrate`,
            {
              target: form.target,
              online: form.online,
              with_local_disks: form.with_local_disks,
            }
          );
          const upid = res?.data?.upid;
          showToast(
            `Migrated ${guest.type}/${guest.vmid} from ${guest.node} → ${form.target}`,
            "ok"
          );
          if (typeof upid === "string" && upid.startsWith("UPID:")) {
            openTaskInDrawer(upid);
          }
          return true;
        }

        if (!form.target_cluster_id || !form.target_node || !form.target_storage || !form.target_bridge) {
          throw new Error("Target cluster, node, storage, and network bridge are required.");
        }
        if (form.delete_source) {
          const ok = await confirmModal({
            title: `Confirm Destructive Cross-Cluster Migration`,
            message: `Migrate ${guest.type.toUpperCase()} ${guest.vmid} to ${form.target_cluster_id}:${form.target_node} AND permanently remove the source guest from ${guest.node}?`,
            confirmLabel: "Migrate & Delete Source",
            danger: true,
          });
          if (!ok) return false;
        }
        const payload = {
          target_cluster_id: form.target_cluster_id,
          target_node: form.target_node,
          target_storage: form.target_storage,
          target_bridge: form.target_bridge,
          online: Boolean(form.online),
          delete_source: Boolean(form.delete_source),
        };
        if (form.target_vmid) {
          payload.target_vmid = Number(form.target_vmid);
        }
        const res = await apiPost(
          `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/remote-migrate`,
          payload
        );
        const upid = res?.upid || res?.data?.upid;
        showToast(
          `Remote-migrated ${guest.type}/${guest.vmid} → ${form.target_cluster_id}:${form.target_node}`,
          "ok"
        );
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        return true;
      };
      modal._setError = (msg) => {
        errorBanner.textContent = msg;
        errorBanner.hidden = false;
      };
    },
    actions: [
      { label: t("common.cancel"), variant: "secondary" },
      {
        label: "Migrate",
        variant: "primary",
        onClick: async (modal, btn) => {
          btn.disabled = true;
          try {
            const done = await modal._submit();
            if (done) modal.close();
          } catch (err) {
            modal._setError(err.message || "Migration failed");
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

/**
 * Convert to Template Confirmation
 */
export async function openConvertToTemplateModal(guest) {
  if (guest.status !== "stopped") {
    showToast("Stop the guest before converting it to a template", "warn");
    return;
  }
  const ok = await confirmModal({
    title: `Convert ${guest.type.toUpperCase()} ${guest.vmid} to Template`,
    message: `Converting "${guest.name || guest.vmid}" to a template is permanent — the guest can no longer be started directly and will be used as a clone source. Continue?`,
    confirmLabel: "Convert to Template",
    danger: true,
  });
  if (!ok) return;

  try {
    const res = await apiPost(
      `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}/template`,
      {}
    );
    showToast(`Converted ${guest.type}/${guest.vmid} to template`, "ok");
    const upid = res?.data;
    if (typeof upid === "string" && upid.startsWith("UPID:")) {
      openTaskInDrawer(upid);
    }
  } catch (err) {
    showToast(`Template conversion failed: ${err.message}`, "err");
  }
}

/**
 * Destroy Guest Modal with Protection Guard & VMID Confirmation
 */
export function openDestroyGuestModal(guest, config = {}) {
  const protectedFlag =
    config?.protection === 1 || config?.protection === "1" || config?.protection === true;
  const isRunning = guest.status !== "stopped";

  const form = {
    confirmId: "",
    purge: true,
    destroyUnref: true,
  };

  openModal({
    title: `Destroy ${guest.type.toUpperCase()} ${guest.vmid} (${guest.name || guest.vmid})`,
    subtitle: `Node ${guest.node} · Irreversible removal`,
    width: 500,
    renderBody: (bodyEl, modal) => {
      const errorBanner = el("div", { className: "notice error", hidden: true });
      bodyEl.appendChild(errorBanner);

      if (protectedFlag) {
        bodyEl.appendChild(
          el("div", {
            className: "notice warn",
            text: "Protection Guard Active: This guest has 'Protection' enabled in Options and cannot be destroyed. Disable Protection in the Options tab first.",
          })
        );
      } else if (isRunning) {
        bodyEl.appendChild(
          el("div", {
            className: "notice warn",
            text: `Guest ${guest.vmid} is currently ${guest.status}. Stop it before destroying.`,
          })
        );
      }

      const grid = el(
        "div",
        { className: "form-stack" },
        makeField(
          `Type ${guest.vmid} to confirm destruction`,
          el("input", {
            type: "text",
            placeholder: String(guest.vmid),
            disabled: protectedFlag || isRunning,
            onInput: (ev) => {
              form.confirmId = ev.target.value.trim();
            },
          }),
          { full: true }
        ),
        makeCheckbox("Purge from backup, HA, and replication jobs", form.purge, (v) => {
          form.purge = v;
        }),
        makeCheckbox("Destroy unreferenced disks owned by this guest", form.destroyUnref, (v) => {
          form.destroyUnref = v;
        })
      );
      bodyEl.appendChild(grid);

      modal._canDestroy = () => !protectedFlag && !isRunning;
      modal._submit = async () => {
        if (form.confirmId !== String(guest.vmid)) {
          throw new Error(`Please type '${guest.vmid}' to confirm.`);
        }
        const qs = `purge=${form.purge}&destroy_unreferenced_disks=${form.destroyUnref}`;
        const res = await apiDelete(
          `/api/nodes/${encodeURIComponent(guest.node)}/guests/${guest.type}/${guest.vmid}?${qs}`
        );
        showToast(`Destroyed ${guest.type}/${guest.vmid}`, "warn");
        const upid = res?.data;
        if (typeof upid === "string" && upid.startsWith("UPID:")) {
          openTaskInDrawer(upid);
        }
        selectResource(`node/${guest.node}`, "guests");
      };
      modal._setError = (msg) => {
        errorBanner.textContent = msg;
        errorBanner.hidden = false;
      };
    },
    actions: [
      { label: "Cancel", variant: "secondary" },
      {
        label: "Destroy Guest",
        variant: "danger",
        disabled: protectedFlag || isRunning,
        onClick: async (modal, btn) => {
          if (!modal._canDestroy()) return;
          btn.disabled = true;
          try {
            await modal._submit();
            modal.close();
          } catch (err) {
            modal._setError(err.message || "Destroy failed");
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

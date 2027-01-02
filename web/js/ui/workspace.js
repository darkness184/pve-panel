/**
 * Zone 3: Context-Tabbed Main Workspace.
 * Stage 10: Memoized header/tabs (zero SSE tab churn), tablist keyboard navigation,
 * in-place mounted table updates for guests/storage/tasks/pool/tag/PCI,
 * SWR caching + AbortController + skeleton/retry for PCI, and density/theme in-place ticks.
 */

import { apiGetSwr, isAbortError } from "../lib/api.js";
import { getLocale, t } from "../lib/i18n.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatDuration,
  formatPct,
  formatTimestamp,
  skeletonTable,
  statusBadge,
} from "../lib/dom.js";
import { formatUpdateStatusSummary } from "../lib/prefs.js";
import {
  getClusterSummary,
  getGuests,
  getResourceById,
  getStorages,
  getTasks,
  openTaskInDrawer,
  selectResource,
  setActiveTab,
  setCheckedResources,
} from "../lib/store.js";
import { createDataTable } from "./data-table.js";
import { mountMultiConsoleWorkspace } from "./console-dock.js";
import { confirmModal } from "./modal.js";
import { openSnippetsDrawer } from "./snippets-drawer.js";
import { mountResourceConsole } from "../views/console.js";
import {
  mountDatacenterView,
  mountScopedFirewallView,
} from "../views/datacenter.js";
import {
  mountGuestView,
  renderGuestHeaderActions,
  runGuestPower,
} from "../views/guest.js";
import {
  mountNodeView,
  renderNodeHeaderActions,
} from "../views/node.js";
import {
  mountStorageView,
  openBackupNowModal,
  openTemplateCatalogModal,
  openUploadVolumeModal,
  renderStorageHeaderActions,
} from "../views/storage.js";
import {
  openCloneGuestModal,
  openCreateLxcWizard,
  openCreateVmWizard,
  openMigrateGuestModal,
} from "../views/wizards.js";

function resolveContext(state) {
  const id = state.selectedId || "datacenter";
  if (id === "multiconsole") {
    return { kind: "multiconsole", id: "multiconsole", title: "Multi-Console Power Workspace", item: null };
  }
  if (id === "datacenter" || id === "blueprints") {
    return { kind: "datacenter", id: "datacenter", title: `Datacenter (${getClusterSummary().name})`, item: null };
  }
  if (id.startsWith("tag/")) {
    const tag = id.slice(4);
    return { kind: "tag", id, tag, title: `Tag: #${tag}`, item: null };
  }
  if (id.startsWith("pool/")) {
    const pool = id.slice(5);
    return { kind: "pool", id, pool, title: `Pool: ${pool}`, item: getResourceById(id) };
  }
  const item = getResourceById(id);
  if (!item) {
    return { kind: "datacenter", id: "datacenter", title: `Datacenter (${getClusterSummary().name})`, item: null };
  }
  if (item.type === "node") {
    return { kind: "node", id, title: `Node ${item.node}`, item };
  }
  if (item.type === "qemu" || item.type === "lxc") {
    const prefix = item.type === "qemu" ? "VM" : "CT";
    return { kind: "guest", id, title: `${prefix} ${item.vmid} (${item.name || item.id})`, item };
  }
  if (item.type === "storage") {
    return { kind: "storage", id, title: `Storage ${item.storage} (${item.node})`, item };
  }
  return { kind: "datacenter", id: "datacenter", title: `Datacenter (${getClusterSummary().name})`, item: null };
}

const TAB_ALIASES = Object.freeze({
  "3d": "matrix",
  resources: "bulk",
});

export function tabGroupsForContext(ctx) {
  switch (ctx?.kind) {
    case "datacenter":
      return [
        {
          id: "summary",
          label: t("tabs.summary"),
          children: [{ id: "summary", label: t("tabs.summary") }],
        },
        {
          id: "fleet",
          label: t("tabs.fleet"),
          children: [
            { id: "galaxy", label: t("tabs.galaxy") },
            { id: "matrix", label: t("tabs.matrix") },
            { id: "topology", label: t("tabs.topology") },
          ],
        },
        {
          id: "ops",
          label: t("tabs.ops"),
          children: [
            { id: "blueprints", label: t("tabs.blueprints") },
            { id: "bulk", label: t("tabs.bulk") },
            { id: "backup", label: t("tabs.backup") },
          ],
        },
        {
          id: "storage",
          label: t("tabs.storage"),
          children: [{ id: "storage", label: t("tabs.storage") }],
        },
        {
          id: "network-ha",
          label: t("tabs.networkHa"),
          children: [
            { id: "sdn", label: t("tabs.sdn") },
            { id: "ha", label: t("tabs.ha") },
          ],
        },
        {
          id: "security",
          label: t("tabs.security"),
          children: [
            { id: "firewall", label: t("tabs.firewall") },
            { id: "access", label: t("tabs.access") },
          ],
        },
        {
          id: "advisor",
          label: t("tabs.advisor"),
          children: [{ id: "advisor", label: t("tabs.advisorFull") }],
        },
        {
          id: "system",
          label: t("tabs.system"),
          children: [
            { id: "mappings", label: t("tabs.mappings") },
            { id: "notifications", label: t("tabs.notifications") },
            { id: "compat", label: t("tabs.compat") },
          ],
        },
      ];
    case "node":
      return [
        {
          id: "summary",
          label: "Summary",
          children: [{ id: "summary", label: "Summary" }],
        },
        {
          id: "shell",
          label: ">_ Shell",
          children: [{ id: "shell", label: ">_ Shell" }],
        },
        {
          id: "system",
          label: "System",
          children: [
            { id: "system", label: "System" },
            { id: "apt", label: "APT / Updates" },
            { id: "certificates", label: "Certificates" },
          ],
        },
        {
          id: "network",
          label: "Network",
          children: [
            { id: "network", label: "Network" },
            { id: "firewall", label: "Firewall" },
          ],
        },
        {
          id: "disks-storage",
          label: "Storage",
          children: [
            { id: "disks", label: "Disks" },
            { id: "storage", label: "Storage" },
            { id: "ceph", label: "Ceph" },
          ],
        },
        {
          id: "guests",
          label: "Guests",
          children: [{ id: "guests", label: "Guests" }],
        },
        {
          id: "pci",
          label: "PCI / IOMMU",
          children: [{ id: "pci", label: "PCI / IOMMU" }],
        },
        {
          id: "tasks",
          label: "Tasks",
          children: [{ id: "tasks", label: "Tasks" }],
        },
      ];
    case "guest": {
      const isQemu = ctx.item?.type === "qemu";
      const hwLabel = isQemu ? "Hardware" : "Resources";
      return [
        {
          id: "summary",
          label: "Summary",
          children: [{ id: "summary", label: "Summary" }],
        },
        ...(ctx.item?.template
          ? []
          : [
              {
                id: "console",
                label: "Console",
                children: [{ id: "console", label: "Console" }],
              },
            ]),
        {
          id: "config",
          label: "Config",
          children: [
            { id: "hardware", label: hwLabel },
            { id: "cloudinit", label: "Cloud-Init" },
            { id: "options", label: "Options" },
            { id: "raw", label: "Raw Config" },
          ],
        },
        {
          id: "snapshots",
          label: "Snapshots",
          children: [{ id: "snapshots", label: "Snapshots" }],
        },
        {
          id: "backup",
          label: "Backup",
          children: [
            { id: "backup", label: "Backup" },
            { id: "replication", label: "Replication" },
            { id: "timemachine", label: "Time-Machine" },
          ],
        },
        {
          id: "firewall",
          label: "Firewall",
          children: [{ id: "firewall", label: "Firewall" }],
        },
        {
          id: "tasks",
          label: "Tasks",
          children: [{ id: "tasks", label: "Tasks" }],
        },
      ];
    }
    case "storage": {
      const types = String(ctx.item?.content || "")
        .split(",")
        .map((s) => s.trim().toLowerCase());
      const groups = [
        { id: "summary", label: "Summary", children: [{ id: "summary", label: "Summary" }] },
        { id: "content", label: "Content", children: [{ id: "content", label: "Content" }] },
      ];
      if (types.includes("vztmpl")) {
        groups.push({
          id: "templates",
          label: "CT Templates",
          children: [{ id: "templates", label: "CT Templates" }],
        });
      }
      if (types.includes("backup")) {
        groups.push({
          id: "backups",
          label: "Backups",
          children: [{ id: "backups", label: "Backups" }],
        });
      }
      return groups;
    }
    case "multiconsole":
      return [
        {
          id: "grid",
          label: "Split Grid & Broadcast",
          children: [{ id: "grid", label: "Split Grid & Broadcast" }],
        },
      ];
    default:
      return [
        {
          id: "summary",
          label: "Members",
          children: [{ id: "summary", label: "Members" }],
        },
      ];
  }
}

export function tabsForContext(ctx) {
  return tabGroupsForContext(ctx).flatMap((g) => g.children);
}

export function resolveWorkspaceTab(groups, requestedTab) {
  const list = Array.isArray(groups) && groups.length > 0 ? groups : [];
  if (list.length === 0) {
    return { activeTab: "summary", activeGroup: null };
  }
  const raw = String(requestedTab || "").trim();
  const norm = TAB_ALIASES[raw] || raw;
  for (const grp of list) {
    const child = grp.children.find((c) => c.id === norm);
    if (child) {
      return { activeTab: child.id, activeGroup: grp };
    }
  }
  for (const grp of list) {
    if (grp.id === norm && grp.children.length > 0) {
      return { activeTab: grp.children[0].id, activeGroup: grp };
    }
  }
  return { activeTab: list[0].children[0].id, activeGroup: list[0] };
}

async function runGuestPowerAction(guest, action, opts = {}) {
  await runGuestPower(guest, action, {}, opts);
}

export function initWorkspace(container, opts = {}) {
  let lastRenderKey = "";
  let lastHeaderKey = "";
  let lastTitleText = "";
  let lastBadgeSig = "";
  let lastTabsSig = "";
  let lastSubTabsSig = "";
  let lastAdvisorySig = "";
  let lastConsoleKey = "";
  let lastDatacenterViewKey = "";
  let lastGuestViewKey = "";
  let lastStorageViewKey = "";
  let lastNodeViewKey = "";
  let lastSimpleViewKey = "";
  let lastMultiConsoleKey = "";

  let activeViewCleanup = null;
  let activeDatacenterView = null;
  let activeGuestView = null;
  let activeStorageView = null;
  let activeNodeView = null;
  let activeSimpleView = null;
  let activeMultiConsoleView = null;

  const tabButtonMap = new Map();
  const subTabButtonMap = new Map();
  let currentGroupList = [];
  let currentSubTabIds = [];
  let currentActiveLeafTab = "summary";

  function cleanupActiveView() {
    for (const handle of [
      activeViewCleanup,
      activeDatacenterView,
      activeGuestView,
      activeStorageView,
      activeNodeView,
      activeSimpleView,
      activeMultiConsoleView,
    ]) {
      if (handle && typeof handle.destroy === "function") {
        try {
          handle.destroy();
        } catch {
          // ignore cleanup error
        }
      }
    }
    activeViewCleanup = null;
    activeDatacenterView = null;
    activeGuestView = null;
    activeStorageView = null;
    activeNodeView = null;
    activeSimpleView = null;
    activeMultiConsoleView = null;
    lastConsoleKey = "";
    lastDatacenterViewKey = "";
    lastGuestViewKey = "";
    lastStorageViewKey = "";
    lastNodeViewKey = "";
    lastSimpleViewKey = "";
    lastMultiConsoleKey = "";
  }

  const securityBannerEl = el("div", {
    id: "security-advisory-banner",
    className: "security-advisory-banner",
    role: "alert",
    dataset: { securityAdvisoryBanner: "1" },
    hidden: true,
  });

  function syncSecurityAdvisoryBanner(meta) {
    const upd = formatUpdateStatusSummary(meta);
    const sig = upd.securityAdvisoryRequired
      ? `1|${getLocale()}|${upd.currentVersion}|${upd.securityMinVersion || ""}|${upd.cveIds.join(",")}|${upd.advisoryUrl || ""}|${upd.advisoryNotesSummary || ""}`
      : "0";
    if (sig === lastAdvisorySig) return;
    lastAdvisorySig = sig;
    clear(securityBannerEl);
    if (!upd.securityAdvisoryRequired) {
      securityBannerEl.hidden = true;
      return;
    }

    const cvePills = upd.cveIds.map((cve) =>
      el("span", {
        className: "badge badge-err mono",
        dataset: { advisoryCve: cve },
        text: cve,
      })
    );
    const textWrap = el(
      "div",
      { className: "security-advisory-main" },
      el(
        "div",
        { className: "security-advisory-headline" },
        el("strong", {
          className: "security-advisory-title",
          text: t("advisory.title"),
        }),
        upd.securityMinVersion
          ? el("span", {
              className: "badge badge-err mono",
              text: t("advisory.minVersion", { version: upd.securityMinVersion }),
            })
          : null,
        el("span", {
          className: "badge mono",
          text: t("advisory.currentVersion", { version: upd.currentVersion }),
        }),
        ...cvePills
      ),
      upd.advisoryNotesSummary
        ? el("div", {
            className: "security-advisory-notes",
            text: upd.advisoryNotesSummary,
          })
        : null
    );

    const actionsWrap = el(
      "div",
      { className: "actions-row security-advisory-actions" },
      upd.advisoryUrl
        ? el("a", {
            className: "btn btn-sm btn-secondary",
            href: upd.advisoryUrl,
            target: "_blank",
            rel: "noopener noreferrer",
            dataset: { advisoryLink: "1" },
            text: t("advisory.openDetails"),
          })
        : null,
      typeof opts.onOpenSettings === "function"
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-danger",
            dataset: { advisoryOpenSettings: "1" },
            text: t("advisory.openMaintenance"),
            onClick: () => opts.onOpenSettings(),
          })
        : null
    );

    securityBannerEl.append(textWrap, actionsWrap);
    securityBannerEl.hidden = false;
  }

  const headerTitle = el("h1", { className: "ws-title", text: "Datacenter" });
  const headerBadgeEl = el("span", { className: "badge", hidden: true });
  const headerBadgeSlot = el("div", { className: "actions-row" }, headerBadgeEl);
  const headerActions = el("div", { className: "actions-row" });
  const wsHeader = el(
    "div",
    { className: "ws-header" },
    el("div", { className: "ws-title-group" }, headerTitle, headerBadgeSlot),
    headerActions
  );
  const wsTabs = el("div", { className: "ws-tabs", role: "tablist", "aria-label": "Context views" });
  const wsSubTabs = el("div", {
    className: "ws-subtabs",
    role: "tablist",
    "aria-label": "Section sub-views",
    hidden: true,
  });
  const wsBody = el("div", { className: "ws-body" });

  // WAI-ARIA primary tablist keyboard navigation (ArrowLeft/Right, Home/End)
  wsTabs.addEventListener("keydown", (ev) => {
    if (currentGroupList.length === 0) return;
    const btn = ev.target?.closest ? ev.target.closest("button.ws-tab[data-group-id]") : null;
    if (!btn) return;
    const idx = currentGroupList.findIndex((g) => g.id === btn.dataset.groupId);
    if (idx < 0) return;

    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (idx + 1) % currentGroupList.length;
    else if (ev.key === "ArrowLeft")
      nextIdx = (idx - 1 + currentGroupList.length) % currentGroupList.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = currentGroupList.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      const nextGroup = currentGroupList[nextIdx];
      const nextLeaf = nextGroup.children.some((c) => c.id === currentActiveLeafTab)
        ? currentActiveLeafTab
        : nextGroup.children[0].id;
      setActiveTab(nextLeaf);
      tabButtonMap.get(nextGroup.id)?.focus();
    }
  });

  // WAI-ARIA secondary sub-pill tablist keyboard navigation (ArrowLeft/Right, Home/End)
  wsSubTabs.addEventListener("keydown", (ev) => {
    if (currentSubTabIds.length === 0) return;
    const btn = ev.target?.closest ? ev.target.closest("button.ws-subtab[data-subtab-id]") : null;
    if (!btn) return;
    const idx = currentSubTabIds.indexOf(btn.dataset.subtabId);
    if (idx < 0) return;

    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (idx + 1) % currentSubTabIds.length;
    else if (ev.key === "ArrowLeft")
      nextIdx = (idx - 1 + currentSubTabIds.length) % currentSubTabIds.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = currentSubTabIds.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      const nextId = currentSubTabIds[nextIdx];
      setActiveTab(nextId);
      subTabButtonMap.get(nextId)?.focus();
    }
  });

  const workspaceMain = el(
    "div",
    { id: "workspace-main", className: "workspace-main" },
    securityBannerEl,
    wsHeader,
    wsTabs,
    wsSubTabs,
    wsBody
  );

  clear(container);
  container.append(workspaceMain);

  function renderGuestTable(guests, state, syncTreeSelection = false) {
    return createDataTable({
      rows: guests,
      rowKey: (r) => r.id,
      selectable: true,
      selectedKeys: syncTreeSelection ? state.checkedIds : new Set(),
      onSelectionChange: syncTreeSelection ? (keys) => setCheckedResources(keys) : null,
      searchPlaceholder: "Search guests by ID, name, node, tag...",
      defaultSort: { key: "vmid", dir: "asc" },
      filterPills: [
        { id: "all", label: "All", predicate: () => true },
        { id: "running", label: "Running", predicate: (r) => r.status === "running" },
        { id: "qemu", label: "QEMU VMs", predicate: (r) => r.type === "qemu" },
        { id: "lxc", label: "LXC", predicate: (r) => r.type === "lxc" },
      ],
      toolbarActions: [
        {
          label: "Console",
          variant: "secondary",
          requiresSelection: true,
          onClick: (sel) => {
            const first = sel.find((g) => (g.type === "qemu" || g.type === "lxc") && !g.template);
            if (first) {
              selectResource(first.id, "console");
            }
          },
        },
        {
          label: "Clone",
          variant: "secondary",
          requiresSelection: true,
          onClick: (sel) => {
            if (sel[0]) openCloneGuestModal(sel[0]);
          },
        },
        {
          label: "Migrate",
          variant: "secondary",
          requiresSelection: true,
          onClick: (sel) => {
            if (sel[0]) openMigrateGuestModal(sel[0]);
          },
        },
        {
          label: "Start",
          variant: "primary",
          requiresSelection: true,
          onClick: async (sel) => {
            for (const g of sel) {
              if (g.type === "qemu" || g.type === "lxc") {
                await runGuestPowerAction(g, "start");
              }
            }
          },
        },
        {
          label: "Shutdown",
          variant: "secondary",
          requiresSelection: true,
          onClick: async (sel) => {
            const targets = sel.filter((g) => g.type === "qemu" || g.type === "lxc");
            if (targets.length === 0) return;
            const ok = await confirmModal({
              title: `Shutdown ${targets.length} Guest(s)`,
              message: `Send graceful shutdown signal to ${targets.length} selected guest(s)?`,
              confirmLabel: "Shutdown",
            });
            if (!ok) return;
            for (const g of targets) {
              await runGuestPowerAction(g, "shutdown", { skipConfirm: true });
            }
          },
        },
        {
          label: "Stop",
          variant: "danger",
          requiresSelection: true,
          onClick: async (sel) => {
            const targets = sel.filter((g) => g.type === "qemu" || g.type === "lxc");
            if (targets.length === 0) return;
            const ok = await confirmModal({
              title: `Force Stop ${targets.length} Guest(s)`,
              message: `Force-stop ${targets.length} selected guest(s) immediately? Unsaved in-memory data may be lost.`,
              confirmLabel: "Force Stop",
              danger: true,
            });
            if (!ok) return;
            for (const g of targets) {
              await runGuestPowerAction(g, "stop", { skipConfirm: true });
            }
          },
        },
      ],
      onRowClick: (row) => selectResource(row.id),
      columns: [
        { key: "vmid", label: "VMID", mono: true },
        { key: "type", label: "Type", render: (r) => badge(r.type.toUpperCase()) },
        { key: "name", label: "Name" },
        { key: "node", label: "Node", mono: true },
        {
          key: "status",
          label: "Status",
          render: (r) => statusBadge(r.status, { template: Boolean(r.template) }),
        },
        {
          key: "cpu",
          label: "CPU",
          mono: true,
          sortValue: (r) => Number(r.cpu) || 0,
          render: (r) => (r.status === "running" ? formatPct(r.cpu) : "—"),
        },
        {
          key: "mem",
          label: "Memory",
          mono: true,
          sortValue: (r) => Number(r.mem) || 0,
          render: (r) => `${formatBytes(r.mem)} / ${formatBytes(r.maxmem)}`,
        },
        { key: "tags", label: "Tags", render: (r) => r.tags || "—" },
        { key: "pool", label: "Pool", render: (r) => r.pool || "—" },
      ],
    });
  }

  function renderStorageTable(storages) {
    return createDataTable({
      rows: storages,
      rowKey: (s) => s.id,
      selectable: true,
      searchPlaceholder: "Search storage pools...",
      defaultSort: { key: "storage", dir: "asc" },
      onRowClick: (row) => selectResource(row.id, "content"),
      toolbarActions: [
        {
          label: "Browse Content",
          variant: "primary",
          requiresSelection: true,
          isDisabled: (sel) => sel.length !== 1,
          onClick: (sel) => {
            if (sel[0]) selectResource(sel[0].id, "content");
          },
        },
        {
          label: "Upload...",
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) =>
            sel.length !== 1 ||
            !String(sel[0].content || "")
              .split(",")
              .some((c) => ["iso", "vztmpl", "backup", "snippets"].includes(c.trim())),
          onClick: (sel) => {
            if (sel[0]) {
              openUploadVolumeModal({ node: sel[0].node, storage: sel[0].storage });
            }
          },
        },
        {
          label: "Template Catalog...",
          variant: "secondary",
          requiresSelection: true,
          isDisabled: (sel) =>
            sel.length !== 1 || !String(sel[0].content || "").includes("vztmpl"),
          onClick: (sel) => {
            if (sel[0]) {
              openTemplateCatalogModal({ node: sel[0].node, storage: sel[0].storage });
            }
          },
        },
        {
          label: "Backup Now...",
          variant: "secondary",
          onClick: (sel) => {
            const st = sel[0];
            openBackupNowModal({
              defaultNode: st?.node || storages[0]?.node,
              defaultStorage:
                st && String(st.content || "").includes("backup") ? st.storage : undefined,
            });
          },
        },
      ],
      columns: [
        { key: "storage", label: "Storage", mono: true },
        { key: "node", label: "Node", mono: true },
        { key: "plugintype", label: "Type", render: (s) => badge(s.plugintype || "dir") },
        { key: "content", label: "Content", mono: true },
        {
          key: "shared",
          label: "Shared",
          render: (s) => (s.shared ? badge("Shared", "info") : badge("Local")),
        },
        {
          key: "disk",
          label: "Usage",
          mono: true,
          sortValue: (s) => (s.maxdisk ? s.disk / s.maxdisk : 0),
          render: (s) =>
            `${formatBytes(s.disk)} / ${formatBytes(s.maxdisk)} (${formatPct(s.maxdisk ? s.disk / s.maxdisk : 0)})`,
        },
        {
          key: "status",
          label: "Status",
          render: (s) => statusBadge(s.status || "available"),
        },
      ],
    });
  }

  function renderTasksTable(tasks) {
    return createDataTable({
      rows: tasks,
      rowKey: (t) => t.upid,
      searchPlaceholder: "Filter tasks...",
      defaultSort: { key: "starttime", dir: "desc" },
      onRowClick: (t) => openTaskInDrawer(t.upid),
      columns: [
        { key: "node", label: "Node", mono: true },
        { key: "type", label: "Type", mono: true },
        { key: "id", label: "Target", mono: true },
        { key: "user", label: "User" },
        {
          key: "starttime",
          label: "Started",
          mono: true,
          render: (t) => formatTimestamp(t.starttime),
        },
        {
          key: "duration",
          label: "Duration",
          mono: true,
          sortValue: (t) => (t.endtime || Date.now() / 1000) - (t.starttime || 0),
          render: (t) => formatDuration(t.starttime, t.endtime),
        },
        {
          key: "status",
          label: "Status",
          render: (t) => {
            if (!t.endtime) return badge("RUNNING", "info");
            if (t.status === "OK") return badge("OK", "ok");
            return badge(t.status || "WARN", "warn");
          },
        },
      ],
    });
  }

  function mountNodePciView(nodeName) {
    let destroyed = false;
    let abortCtrl = null;
    let dtApi = null;
    const host = el("div", { className: "form-stack" });
    wsBody.appendChild(host);

    const applyDevices = (devices) => {
      if (destroyed) return;
      const groupCounts = new Map();
      for (const d of devices) {
        groupCounts.set(d.iommugroup, (groupCounts.get(d.iommugroup) || 0) + 1);
      }
      if (!dtApi) {
        clear(host);
        dtApi = createDataTable({
          rows: devices,
          rowKey: (d) => d.id,
          searchPlaceholder: "Filter PCI devices...",
          toolbarActions: [
            { label: "Refresh", variant: "secondary", onClick: () => loadPci(true) },
          ],
          columns: [
            { key: "id", label: "PCI BDF", mono: true },
            {
              key: "iommugroup",
              label: "IOMMU Group",
              render: (d) => {
                const shared = (groupCounts.get(d.iommugroup) || 0) > 1;
                return badge(
                  shared ? `Group ${d.iommugroup} (Shared)` : `Group ${d.iommugroup}`,
                  shared ? "warn" : "ok"
                );
              },
            },
            { key: "vendor_name", label: "Vendor" },
            { key: "device_name", label: "Device" },
            { key: "class", label: "Class", mono: true },
          ],
        });
        host.appendChild(dtApi.element);
      } else {
        dtApi.setRows(devices);
      }
    };

    const loadPci = async (force = false) => {
      if (abortCtrl) abortCtrl.abort();
      abortCtrl = new AbortController();
      const url = `/api/nodes/${encodeURIComponent(nodeName)}/hardware/pci`;
      if (!dtApi) {
        clear(host);
        host.appendChild(skeletonTable({ rows: 5, cols: 5 }));
      }
      try {
        const res = await apiGetSwr(url, {
          freshMs: 10000,
          force,
          signal: abortCtrl.signal,
          onRevalidate: (fresh) => applyDevices(fresh?.data || []),
        });
        applyDevices(res?.data || []);
      } catch (err) {
        if (isAbortError(err) || destroyed) return;
        dtApi = null;
        clear(host);
        host.appendChild(
          errorBanner(`Failed to load PCI devices: ${err.message}`, () => loadPci(true))
        );
      }
    };

    loadPci(false);
    return {
      update() {},
      destroy() {
        destroyed = true;
        if (abortCtrl) abortCtrl.abort();
      },
    };
  }

  function renderBody(ctx, tab, state) {
    cleanupActiveView();
    clear(wsBody);

    if (ctx.kind === "multiconsole") {
      activeMultiConsoleView = mountMultiConsoleWorkspace(wsBody);
      lastMultiConsoleKey = `${ctx.kind}:${ctx.id}:${tab}`;
      return;
    }

    if (ctx.kind === "datacenter") {
      activeDatacenterView = mountDatacenterView(wsBody, tab, state);
      lastDatacenterViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
      return;
    }

    if (ctx.kind === "node") {
      const node = ctx.item;
      if (tab === "shell") {
        activeViewCleanup = mountResourceConsole(wsBody, {
          kind: "node",
          node: node.node,
        });
        lastConsoleKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "firewall") {
        activeNodeView = mountScopedFirewallView(wsBody, {
          scope: "node",
          node: node.node,
        });
        lastNodeViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (["summary", "system", "network", "disks", "ceph", "apt", "certificates"].includes(tab)) {
        activeNodeView = mountNodeView(wsBody, node, tab);
        lastNodeViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "guests") {
        const dt = renderGuestTable(
          getGuests().filter((g) => g.node === node.node),
          state,
          false
        );
        wsBody.appendChild(dt.element);
        activeSimpleView = {
          update() {
            dt.setRows(getGuests().filter((g) => g.node === node.node));
          },
          destroy() {},
        };
        lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "storage") {
        const dt = renderStorageTable(getStorages().filter((s) => s.node === node.node));
        wsBody.appendChild(dt.element);
        activeSimpleView = {
          update() {
            dt.setRows(getStorages().filter((s) => s.node === node.node));
          },
          destroy() {},
        };
        lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "pci") {
        activeSimpleView = mountNodePciView(node.node);
        lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "tasks") {
        const dt = renderTasksTable(getTasks().filter((t) => t.node === node.node));
        wsBody.appendChild(dt.element);
        activeSimpleView = {
          update() {
            dt.setRows(getTasks().filter((t) => t.node === node.node));
          },
          destroy() {},
        };
        lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }
    }

    if (ctx.kind === "guest") {
      const guest = ctx.item;
      if (tab === "console") {
        activeViewCleanup = mountResourceConsole(wsBody, {
          kind: "guest",
          guest,
        });
        lastConsoleKey = `${ctx.kind}:${ctx.id}:${tab}`;
        return;
      }

      if (tab === "firewall") {
        activeGuestView = mountScopedFirewallView(wsBody, {
          scope: "guest",
          node: guest.node,
          guestType: guest.type,
          vmid: guest.vmid,
        });
        lastGuestViewKey = `${ctx.kind}:${ctx.id}:${guest.node}:${tab}`;
        return;
      }

      if (
        [
          "summary",
          "hardware",
          "cloudinit",
          "options",
          "snapshots",
          "backup",
          "replication",
          "timemachine",
          "raw",
        ].includes(tab)
      ) {
        activeGuestView = mountGuestView(wsBody, guest, tab);
        lastGuestViewKey = `${ctx.kind}:${ctx.id}:${guest.node}:${tab}`;
        return;
      }

      if (tab === "tasks") {
        const getRows = () =>
          getTasks().filter((t) => String(t.id) === String(guest.vmid) && t.node === guest.node);
        const dt = renderTasksTable(getRows());
        wsBody.appendChild(dt.element);
        activeSimpleView = {
          update() {
            dt.setRows(getRows());
          },
          destroy() {},
        };
        lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${guest.node}:${tab}`;
        return;
      }
    }

    if (ctx.kind === "storage") {
      const st = ctx.item;
      activeStorageView = mountStorageView(wsBody, st, tab);
      lastStorageViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
      return;
    }

    if (ctx.kind === "pool" || ctx.kind === "tag") {
      const getMembers = () =>
        getGuests().filter((g) => {
          if (ctx.kind === "pool") {
            return ctx.pool === "unassigned" ? !g.pool : g.pool === ctx.pool;
          }
          const tags = String(g.tags || "")
            .split(/[;,]/)
            .map((t) => t.trim())
            .filter(Boolean);
          return ctx.tag === "untagged" ? tags.length === 0 : tags.includes(ctx.tag);
        });
      const dt = renderGuestTable(getMembers(), state, false);
      wsBody.appendChild(dt.element);
      activeSimpleView = {
        update() {
          dt.setRows(getMembers());
        },
        destroy() {},
      };
      lastSimpleViewKey = `${ctx.kind}:${ctx.id}:${tab}`;
    }
  }

  function syncTabs(groups, activeGroup, activeTab) {
    currentActiveLeafTab = activeTab;
    const sig = groups
      .map((g) => `${g.id}:${g.label}:${g.children.map((c) => c.id).join(",")}`)
      .join("|");
    if (sig !== lastTabsSig) {
      lastTabsSig = sig;
      currentGroupList = groups;
      tabButtonMap.clear();
      clear(wsTabs);
      for (const grp of groups) {
        const isAct = activeGroup && grp.id === activeGroup.id;
        const btn = el("button", {
          type: "button",
          role: "tab",
          dataset: {
            groupId: grp.id,
            tabId: grp.id,
            childTabs: grp.children.map((c) => c.id).join(","),
          },
          className: `ws-tab ${isAct ? "active" : ""}`,
          "aria-selected": String(Boolean(isAct)),
          tabIndex: isAct ? 0 : -1,
          text: grp.label,
          onClick: () => {
            if (grp.children.some((c) => c.id === currentActiveLeafTab)) {
              return;
            }
            setActiveTab(grp.children[0].id);
          },
        });
        tabButtonMap.set(grp.id, btn);
        wsTabs.appendChild(btn);
      }
    } else {
      for (const [grpId, btn] of tabButtonMap.entries()) {
        const isAct = Boolean(activeGroup && grpId === activeGroup.id);
        if (btn.classList.contains("active") !== isAct) {
          btn.classList.toggle("active", isAct);
        }
        const nextAria = String(isAct);
        if (btn.getAttribute("aria-selected") !== nextAria) {
          btn.setAttribute("aria-selected", nextAria);
        }
        const nextTabIdx = isAct ? 0 : -1;
        if (btn.tabIndex !== nextTabIdx) {
          btn.tabIndex = nextTabIdx;
        }
      }
    }

    const subChildren = activeGroup && activeGroup.children.length > 1 ? activeGroup.children : [];
    if (subChildren.length <= 1) {
      if (!wsSubTabs.hidden) {
        wsSubTabs.hidden = true;
      }
      if (lastSubTabsSig !== "") {
        lastSubTabsSig = "";
        currentSubTabIds = [];
        subTabButtonMap.clear();
        clear(wsSubTabs);
      }
      return;
    }

    if (wsSubTabs.hidden) {
      wsSubTabs.hidden = false;
    }
    const subSig = `${activeGroup.id}|${subChildren.map((c) => `${c.id}:${c.label}`).join("|")}`;
    if (subSig !== lastSubTabsSig) {
      lastSubTabsSig = subSig;
      currentSubTabIds = subChildren.map((c) => c.id);
      subTabButtonMap.clear();
      clear(wsSubTabs);
      const track = el("div", { className: "ws-subtabs-group" });
      for (const child of subChildren) {
        const isAct = child.id === activeTab;
        const btn = el("button", {
          type: "button",
          role: "tab",
          dataset: { subtabId: child.id, tabId: child.id },
          className: `ws-subtab ${isAct ? "active" : ""}`,
          "aria-selected": String(isAct),
          tabIndex: isAct ? 0 : -1,
          text: child.label,
          onClick: () => setActiveTab(child.id),
        });
        subTabButtonMap.set(child.id, btn);
        track.appendChild(btn);
      }
      wsSubTabs.appendChild(track);
    } else {
      for (const [id, btn] of subTabButtonMap.entries()) {
        const isAct = id === activeTab;
        if (btn.classList.contains("active") !== isAct) {
          btn.classList.toggle("active", isAct);
        }
        const nextAria = String(isAct);
        if (btn.getAttribute("aria-selected") !== nextAria) {
          btn.setAttribute("aria-selected", nextAria);
        }
        const nextTabIdx = isAct ? 0 : -1;
        if (btn.tabIndex !== nextTabIdx) {
          btn.tabIndex = nextTabIdx;
        }
      }
    }
  }

  function render(state, reason = "update") {
    syncSecurityAdvisoryBanner(state.meta || null);
    const summary = getClusterSummary();

    const ctx = resolveContext(state);
    const groups = tabGroupsForContext(ctx);
    const { activeTab, activeGroup } = resolveWorkspaceTab(groups, state.activeTab);

    const isImmersiveStage =
      ctx.kind === "datacenter" &&
      (activeTab === "galaxy" || activeTab === "matrix" || activeTab === "topology");
    if (wsHeader.hidden !== isImmersiveStage) {
      wsHeader.hidden = isImmersiveStage;
    }
    workspaceMain.classList.toggle("is-immersive-stage", isImmersiveStage);
    if (isImmersiveStage) {
      workspaceMain.dataset.wsImmersiveTab = activeTab;
    } else {
      delete workspaceMain.dataset.wsImmersiveTab;
    }

    if (lastTitleText !== ctx.title) {
      headerTitle.textContent = ctx.title;
      lastTitleText = ctx.title;
    }

    let badgeText = "";
    let badgeCls = "badge";
    if (ctx.kind === "datacenter") {
      badgeText = summary.quorate ? "Quorate" : "No Quorum";
      badgeCls = summary.quorate ? "badge badge-ok" : "badge badge-err";
    } else if (ctx.item?.status) {
      const isTmpl = Boolean(ctx.item.template);
      badgeText = isTmpl ? "template" : ctx.item.status;
      badgeCls =
        !isTmpl &&
        (ctx.item.status === "online" ||
          ctx.item.status === "running" ||
          ctx.item.status === "available")
          ? "badge badge-ok"
          : ctx.item.status === "offline" || ctx.item.status === "error"
            ? "badge badge-err"
            : ctx.item.status === "paused"
              ? "badge badge-warn"
              : "badge badge-muted";
    }
    const badgeSig = `${badgeText}|${badgeCls}`;
    if (badgeSig !== lastBadgeSig) {
      lastBadgeSig = badgeSig;
      if (!badgeText) {
        headerBadgeEl.hidden = true;
      } else {
        headerBadgeEl.hidden = false;
        headerBadgeEl.textContent = badgeText;
        headerBadgeEl.className = badgeCls;
      }
    }

    const headerKey = `${ctx.kind}:${ctx.id}:${activeTab}:${ctx.item?.status || ""}:${ctx.item?.template ? 1 : 0}`;
    if (headerKey !== lastHeaderKey) {
      lastHeaderKey = headerKey;
      clear(headerActions);
      if (ctx.kind === "datacenter") {
        headerActions.append(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            dataset: { wsCreateVm: "1" },
            text: "+ Create VM",
            onClick: () => openCreateVmWizard(),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { wsCreateCt: "1" },
            text: "+ Create CT",
            onClick: () => openCreateLxcWizard(),
          })
        );
      } else if (ctx.kind === "node") {
        renderNodeHeaderActions(headerActions, ctx.item, activeTab, {
          onOpenShell: () => setActiveTab("shell"),
        });
      } else if (ctx.kind === "guest") {
        renderGuestHeaderActions(headerActions, ctx.item, activeTab, {
          onOpenConsole: () => setActiveTab("console"),
        });
      } else if (ctx.kind === "storage") {
        renderStorageHeaderActions(headerActions, ctx.item, {
          onRefresh: () => activeStorageView?.refresh?.(),
        });
      } else if (ctx.kind === "multiconsole") {
        headerActions.append(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: ">_ Command Snippets",
            onClick: () => openSnippetsDrawer(),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "← Datacenter",
            onClick: () => selectResource("datacenter", "summary"),
          })
        );
      }
    }

    syncTabs(groups, activeGroup, activeTab);

    // On active cluster switch, always tear down and cleanly remount the active view
    // so per-cluster API fetches abort and stale data from the previous cluster is purged.
    if (reason === "cluster-switch") {
      lastRenderKey = `${ctx.kind}:${ctx.id}:${activeTab}`;
      renderBody(ctx, activeTab, state);
      return;
    }

    // Never tear down live Multi-Console WebSocket panes on background store ticks, theme, or density changes
    const mcKey = `${ctx.kind}:${ctx.id}:${activeTab}`;
    if (ctx.kind === "multiconsole" && activeMultiConsoleView && mcKey === lastMultiConsoleKey) {
      activeMultiConsoleView.update?.(state);
      return;
    }

    // Never tear down a live WebSocket console session on background store ticks, theme, or density changes
    const consoleKey = `${ctx.kind}:${ctx.id}:${activeTab}`;
    const isConsoleTab =
      (ctx.kind === "node" && activeTab === "shell") ||
      (ctx.kind === "guest" && activeTab === "console");
    if (isConsoleTab && activeViewCleanup && consoleKey === lastConsoleKey) {
      if (typeof activeViewCleanup.update === "function") {
        activeViewCleanup.update(
          ctx.kind === "node"
            ? { kind: "node", node: ctx.item.node }
            : { kind: "guest", guest: ctx.item }
        );
      }
      return;
    }

    const isInPlaceTick =
      reason === "diff" ||
      reason === "sse" ||
      reason === "snapshot" ||
      reason === "auth" ||
      reason === "drawer" ||
      reason === "sidebar" ||
      reason === "tree" ||
      reason === "health" ||
      reason === "failover" ||
      reason === "fleet" ||
      reason === "meta" ||
      reason === "density" ||
      reason === "theme";

    // Update mounted Datacenter views in-place on non-navigation ticks
    const dcViewKey = ctx.kind === "datacenter" ? `${ctx.kind}:${ctx.id}:${activeTab}` : "";
    if (
      ctx.kind === "datacenter" &&
      activeDatacenterView &&
      dcViewKey === lastDatacenterViewKey &&
      (isInPlaceTick || reason === "checked")
    ) {
      activeDatacenterView.update(state);
      return;
    }

    // Update mounted Guest views in-place
    const isGuestMountedTab =
      ctx.kind === "guest" &&
      [
        "summary",
        "hardware",
        "cloudinit",
        "options",
        "snapshots",
        "backup",
        "replication",
        "firewall",
        "timemachine",
        "raw",
      ].includes(activeTab);
    const guestViewKey = isGuestMountedTab
      ? `${ctx.kind}:${ctx.id}:${ctx.item.node}:${activeTab}`
      : "";
    if (
      isGuestMountedTab &&
      activeGuestView &&
      guestViewKey === lastGuestViewKey &&
      isInPlaceTick
    ) {
      activeGuestView.update(ctx.item);
      return;
    }

    // Update mounted Storage views in-place
    const storageViewKey = ctx.kind === "storage" ? `${ctx.kind}:${ctx.id}:${activeTab}` : "";
    if (
      ctx.kind === "storage" &&
      activeStorageView &&
      storageViewKey === lastStorageViewKey &&
      isInPlaceTick
    ) {
      activeStorageView.update(ctx.item);
      return;
    }

    // Update mounted Node views in-place
    const isNodeMountedTab =
      ctx.kind === "node" &&
      [
        "summary",
        "system",
        "network",
        "disks",
        "ceph",
        "apt",
        "certificates",
        "firewall",
      ].includes(activeTab);
    const nodeViewKey = isNodeMountedTab ? `${ctx.kind}:${ctx.id}:${activeTab}` : "";
    if (
      isNodeMountedTab &&
      activeNodeView &&
      nodeViewKey === lastNodeViewKey &&
      isInPlaceTick
    ) {
      activeNodeView.update(ctx.item);
      return;
    }

    // Update mounted simple table views (node guests/storage/tasks/pci, guest tasks, pool/tag members) in-place
    const simpleViewKey =
      ctx.kind === "guest"
        ? `${ctx.kind}:${ctx.id}:${ctx.item.node}:${activeTab}`
        : `${ctx.kind}:${ctx.id}:${activeTab}`;
    if (activeSimpleView && simpleViewKey === lastSimpleViewKey && isInPlaceTick) {
      activeSimpleView.update(state);
      return;
    }

    const renderKey = `${ctx.kind}:${ctx.id}:${activeTab}`;
    if (renderKey === lastRenderKey && isInPlaceTick) {
      return;
    }
    lastRenderKey = renderKey;
    renderBody(ctx, activeTab, state);
  }

  return {
    render,
    destroy() {
      cleanupActiveView();
      clear(wsBody);
      clear(wsTabs);
      clear(wsSubTabs);
      wsSubTabs.hidden = true;
      clear(securityBannerEl);
      securityBannerEl.hidden = true;
      clear(headerActions);
      tabButtonMap.clear();
      subTabButtonMap.clear();
      currentGroupList = [];
      currentSubTabIds = [];
      currentActiveLeafTab = "summary";
      lastHeaderKey = "";
      lastTitleText = "";
      lastBadgeSig = "";
      lastTabsSig = "";
      lastSubTabsSig = "";
      lastAdvisorySig = "";
      lastRenderKey = "";
    },
  };
}

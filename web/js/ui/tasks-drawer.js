/**
 * Zone 4: Collapsible & Resizable Bottom UPID Task Drawer with live log streaming & Stop Task.
 * Stage 10: Persistent drawer bar (zero DOM churn on SSE ticks), keyed task row reconciliation,
 * keyboard navigation on task rows, and rAF-batched resize & log scroll updates.
 */

import { fetchTaskLog, fetchTaskStatus, isAbortError, stopTask } from "../lib/api.js";
import { clear, el, formatDuration, formatTimestamp } from "../lib/dom.js";
import {
  getState,
  getTasks,
  setDrawerOpen,
  setSelectedTaskUpid,
} from "../lib/store.js";
import { confirmModal, showToast } from "./modal.js";

const DRAWER_HEIGHT_KEY = "pve_panel_drawer_height";

function isTaskRunning(task) {
  return task && (task.endtime === undefined || task.endtime === null);
}

function taskStatusSpec(task) {
  if (isTaskRunning(task)) {
    return { text: "RUNNING", cls: "badge badge-info" };
  }
  const st = String(task.status || "OK");
  if (st === "OK") {
    return { text: "OK", cls: "badge badge-ok" };
  }
  if (st.startsWith("WARN")) {
    return { text: "WARN", cls: "badge badge-warn" };
  }
  return { text: "ERR", cls: "badge badge-err" };
}

export function initTasksDrawer(container, resizerEl) {
  let filterMode = "all"; // all | running | errors
  let activeLogUpid = null;
  let activeLogNode = null;
  let nextLogStart = 0;
  let logLines = [];
  let pollTimer = null;
  let logAbortCtrl = null;
  let logRaf = null;
  let autoScroll = true;

  try {
    const savedH = Number(localStorage.getItem(DRAWER_HEIGHT_KEY));
    if (savedH >= 160 && savedH <= 540) {
      container.style.height = `${savedH}px`;
    }
  } catch {
    // ignore
  }

  if (resizerEl) {
    resizerEl.addEventListener("pointerdown", (ev) => {
      ev.preventDefault();
      document.body.classList.add("is-resizing-h");
      const startY = ev.clientY;
      const startHeight = Math.round(container.getBoundingClientRect().height);
      let latestH = startHeight;
      let moveRaf = null;

      const onMove = (moveEv) => {
        latestH = Math.max(160, Math.min(540, Math.round(startHeight + (startY - moveEv.clientY))));
        if (moveRaf === null) {
          moveRaf = requestAnimationFrame(() => {
            moveRaf = null;
            container.style.height = `${latestH}px`;
          });
        }
      };
      const onUp = () => {
        if (moveRaf !== null) {
          cancelAnimationFrame(moveRaf);
          moveRaf = null;
        }
        container.style.height = `${latestH}px`;
        document.body.classList.remove("is-resizing-h");
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
        try {
          localStorage.setItem(DRAWER_HEIGHT_KEY, String(latestH));
        } catch {
          // ignore
        }
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    });
  }

  // Persistent Drawer Bar elements (built once, patched in-place)
  const countBadge = el("span", { className: "badge", text: "0 recent" });
  const latestSpan = el("span", { className: "muted", hidden: true });
  const barLeft = el(
    "div",
    { className: "actions-row" },
    el("strong", { text: "Tasks" }),
    countBadge,
    latestSpan
  );

  const filterBtnDefs = [
    ["all", "All"],
    ["running", "Running"],
    ["errors", "Warnings/Errors"],
  ];
  const filterBtns = new Map();
  for (const [id, label] of filterBtnDefs) {
    const btn = el("button", {
      type: "button",
      className: `btn btn-sm ${filterMode === id ? "btn-primary" : "btn-secondary"}`,
      text: label,
      hidden: true,
      onClick: () => {
        if (filterMode === id) return;
        filterMode = id;
        render(getState());
      },
    });
    filterBtns.set(id, btn);
  }

  const expandToggleBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Expand ▴",
    "aria-expanded": "false",
    onClick: () => setDrawerOpen(!getState().drawerOpen),
  });

  const barRight = el(
    "div",
    { className: "actions-row" },
    ...filterBtns.values(),
    expandToggleBtn
  );

  const drawerBar = el(
    "div",
    {
      className: "tasks-drawer-bar",
      onClick: (ev) => {
        if (ev.target && typeof ev.target.closest === "function" && ev.target.closest("button")) {
          return;
        }
        setDrawerOpen(!getState().drawerOpen);
      },
    },
    barLeft,
    barRight
  );

  const taskTableBody = el("tbody");
  const taskListPane = el(
    "div",
    { className: "tasks-list-pane" },
    el(
      "table",
      { className: "tasks-list-table" },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", { text: "Node" }),
          el("th", { text: "Type" }),
          el("th", { text: "Target" }),
          el("th", { text: "User" }),
          el("th", { text: "Started" }),
          el("th", { text: "Duration" }),
          el("th", { text: "Status" })
        )
      ),
      taskTableBody
    )
  );

  const emptyRow = el(
    "tr",
    {},
    el("td", { colSpan: 7, className: "dt-empty", text: "No tasks match filter." })
  );

  // Keyed task row cache
  const taskRowCache = new Map(); // upid -> { tr, cells: [td..], badgeEl, snap }
  let visibleUpids = [];
  let lastBarSnap = {
    drawerOpen: null,
    countText: "",
    countCls: "",
    latestText: "",
    filterMode: null,
  };

  // Keyboard navigation for task rows
  taskTableBody.addEventListener("keydown", (ev) => {
    const tr = ev.target?.closest ? ev.target.closest("tr[data-upid]") : null;
    if (!tr || visibleUpids.length === 0) return;
    const upid = tr.dataset.upid;
    const idx = visibleUpids.indexOf(upid);
    if (idx < 0) return;

    const moveTo = (nextIdx) => {
      const clamped = Math.max(0, Math.min(visibleUpids.length - 1, nextIdx));
      const nextUpid = visibleUpids[clamped];
      const rec = taskRowCache.get(nextUpid);
      if (rec) {
        rec.tr.focus({ preventScroll: true });
        rec.tr.scrollIntoView?.({ block: "nearest" });
      }
    };

    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      moveTo(idx + 1);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      moveTo(idx - 1);
    } else if (ev.key === "Home") {
      ev.preventDefault();
      moveTo(0);
    } else if (ev.key === "End") {
      ev.preventDefault();
      moveTo(visibleUpids.length - 1);
    } else if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      setSelectedTaskUpid(upid);
    }
  });

  const logTitleEl = el("span", { className: "mono", text: "Select a task to view logs" });
  const stopBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-danger",
    text: "Stop Task",
    disabled: true,
    onClick: async () => {
      if (!activeLogNode || !activeLogUpid) {
        return;
      }
      const ok = await confirmModal({
        title: "Stop Running Task",
        message: `Send stop signal to task ${activeLogUpid} on ${activeLogNode}?`,
        confirmLabel: "Stop Task",
        danger: true,
      });
      if (!ok) {
        return;
      }
      stopBtn.disabled = true;
      try {
        await stopTask(activeLogNode, activeLogUpid);
        showToast("Stop signal sent to task", "warn");
        await pollActiveTaskLog(true);
      } catch (err) {
        showToast(`Failed to stop task: ${err.message}`, "err");
      }
    },
  });

  const autoScrollBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-secondary",
    text: "Auto-scroll: ON",
    onClick: () => {
      autoScroll = !autoScroll;
      autoScrollBtn.textContent = autoScroll ? "Auto-scroll: ON" : "Auto-scroll: OFF";
    },
  });

  const logOutput = el("pre", { className: "task-log-output", text: "" });
  const logPane = el(
    "div",
    { className: "task-log-pane" },
    el(
      "div",
      { className: "task-log-header" },
      logTitleEl,
      el("div", { className: "actions-row" }, autoScrollBtn, stopBtn)
    ),
    logOutput
  );

  const drawerBody = el("div", { className: "tasks-drawer-body" }, taskListPane, logPane);

  clear(container);
  container.append(drawerBar, drawerBody);

  function stopPolling() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (logAbortCtrl) {
      logAbortCtrl.abort();
      logAbortCtrl = null;
    }
    if (logRaf !== null) {
      cancelAnimationFrame(logRaf);
      logRaf = null;
    }
  }

  function renderLogText() {
    if (logRaf !== null) return;
    logRaf = requestAnimationFrame(() => {
      logRaf = null;
      if (logLines.length === 0) {
        logOutput.textContent = activeLogUpid ? "Loading task log..." : "No task selected.";
        return;
      }
      logOutput.textContent = logLines
        .map((l) => `${String(l.n).padStart(4, " ")} | ${l.t}`)
        .join("\n");
      if (autoScroll) {
        logOutput.scrollTop = logOutput.scrollHeight;
      }
    });
  }

  async function pollActiveTaskLog(forceOnce = false) {
    stopPolling();
    const state = getState();
    if (!state.drawerOpen || !activeLogUpid || !activeLogNode) {
      return;
    }
    const targetUpid = activeLogUpid;
    const targetNode = activeLogNode;
    const ctrl = new AbortController();
    logAbortCtrl = ctrl;

    try {
      const [chunk, statusObj] = await Promise.all([
        fetchTaskLog(targetNode, targetUpid, nextLogStart, 500, { signal: ctrl.signal }),
        fetchTaskStatus(targetNode, targetUpid, { signal: ctrl.signal }),
      ]);
      if (targetUpid !== activeLogUpid || ctrl.signal.aborted) {
        return;
      }
      if (Array.isArray(chunk) && chunk.length > 0) {
        for (const item of chunk) {
          logLines.push({ n: item.n ?? logLines.length + 1, t: String(item.t ?? "") });
        }
        nextLogStart += chunk.length;
        renderLogText();
      } else if (logLines.length === 0) {
        logOutput.textContent = "(no log output yet)";
      }

      const running = statusObj?.status === "running";
      stopBtn.disabled = !running;
      if (running && !forceOnce) {
        pollTimer = setTimeout(() => pollActiveTaskLog(false), 1200);
      } else if (running && forceOnce) {
        pollTimer = setTimeout(() => pollActiveTaskLog(false), 1200);
      }
    } catch (err) {
      if (isAbortError(err)) return;
      if (targetUpid === activeLogUpid) {
        logOutput.textContent = `Failed to load task log: ${err.message}`;
      }
    }
  }

  function selectTaskForLog(task) {
    if (!task) {
      activeLogUpid = null;
      activeLogNode = null;
      stopPolling();
      stopBtn.disabled = true;
      logTitleEl.textContent = "Select a task to view logs";
      logLines = [];
      renderLogText();
      return;
    }
    if (activeLogUpid !== task.upid) {
      activeLogUpid = task.upid;
      activeLogNode = task.node;
      nextLogStart = 0;
      logLines = [];
      logTitleEl.textContent = `${task.node} · ${task.type} (${task.id || "—"}) · ${task.upid}`;
      stopBtn.disabled = !isTaskRunning(task);
      renderLogText();
      pollActiveTaskLog(false);
    } else if (getState().drawerOpen && !pollTimer && isTaskRunning(task)) {
      pollActiveTaskLog(false);
    }
  }

  function createTaskRowRecord(t) {
    const tdNode = el("td", { className: "mono" });
    const tdType = el("td", { className: "mono" });
    const tdId = el("td", { className: "mono" });
    const tdUser = el("td");
    const tdStart = el("td", { className: "mono" });
    const tdDur = el("td", { className: "mono" });
    const badgeEl = el("span", { className: "badge" });
    const tdStatus = el("td", {}, badgeEl);

    const tr = el(
      "tr",
      {
        tabIndex: 0,
        dataset: { upid: t.upid },
        onClick: () => setSelectedTaskUpid(t.upid),
      },
      tdNode,
      tdType,
      tdId,
      tdUser,
      tdStart,
      tdDur,
      tdStatus
    );

    return {
      tr,
      cells: [tdNode, tdType, tdId, tdUser, tdStart, tdDur],
      badgeEl,
      snap: {
        vals: [null, null, null, null, null, null],
        badgeText: null,
        badgeCls: null,
        selected: null,
      },
    };
  }

  function patchTaskRowRecord(rec, t, isSelected) {
    const vals = [
      t.node || "—",
      t.type || "—",
      t.id || "—",
      t.user || "—",
      formatTimestamp(t.starttime),
      formatDuration(t.starttime, t.endtime),
    ];
    for (let i = 0; i < vals.length; i++) {
      if (rec.snap.vals[i] !== vals[i]) {
        rec.cells[i].textContent = vals[i];
        rec.snap.vals[i] = vals[i];
      }
    }
    const spec = taskStatusSpec(t);
    if (rec.snap.badgeText !== spec.text) {
      rec.badgeEl.textContent = spec.text;
      rec.snap.badgeText = spec.text;
    }
    if (rec.snap.badgeCls !== spec.cls) {
      rec.badgeEl.className = spec.cls;
      rec.snap.badgeCls = spec.cls;
    }
    if (rec.snap.selected !== isSelected) {
      rec.tr.classList.toggle("selected", isSelected);
      rec.tr.setAttribute("aria-selected", String(isSelected));
      rec.snap.selected = isSelected;
    }
  }

  function render(state) {
    const tasks = getTasks();
    const runningCount = tasks.filter(isTaskRunning).length;

    if (lastBarSnap.drawerOpen !== state.drawerOpen) {
      container.classList.toggle("collapsed", !state.drawerOpen);
      if (resizerEl) {
        resizerEl.hidden = !state.drawerOpen;
      }
      drawerBody.hidden = !state.drawerOpen;
      expandToggleBtn.textContent = state.drawerOpen ? "Collapse ▾" : "Expand ▴";
      expandToggleBtn.setAttribute("aria-expanded", String(Boolean(state.drawerOpen)));
      for (const btn of filterBtns.values()) {
        btn.hidden = !state.drawerOpen;
      }
      lastBarSnap.drawerOpen = state.drawerOpen;
    }

    const nextCountText = runningCount > 0 ? `${runningCount} running` : `${tasks.length} recent`;
    const nextCountCls = runningCount > 0 ? "badge badge-info" : "badge";
    if (lastBarSnap.countText !== nextCountText) {
      countBadge.textContent = nextCountText;
      lastBarSnap.countText = nextCountText;
    }
    if (lastBarSnap.countCls !== nextCountCls) {
      countBadge.className = nextCountCls;
      lastBarSnap.countCls = nextCountCls;
    }

    const nextLatestText = tasks[0]
      ? `Latest: ${tasks[0].node} ${tasks[0].type} (${tasks[0].id || "—"})`
      : "";
    if (lastBarSnap.latestText !== nextLatestText) {
      latestSpan.textContent = nextLatestText;
      latestSpan.hidden = !nextLatestText;
      lastBarSnap.latestText = nextLatestText;
    }

    if (state.drawerOpen && lastBarSnap.filterMode !== filterMode) {
      for (const [id, btn] of filterBtns.entries()) {
        btn.className = `btn btn-sm ${filterMode === id ? "btn-primary" : "btn-secondary"}`;
      }
      lastBarSnap.filterMode = filterMode;
    }

    if (!state.drawerOpen) {
      stopPolling();
      return;
    }

    const filtered = tasks.filter((t) => {
      if (filterMode === "running") return isTaskRunning(t);
      if (filterMode === "errors") return !isTaskRunning(t) && t.status && t.status !== "OK";
      return true;
    });

    if (filtered.length === 0) {
      for (const rec of taskRowCache.values()) {
        if (rec.tr.parentNode === taskTableBody) taskTableBody.removeChild(rec.tr);
      }
      taskRowCache.clear();
      visibleUpids = [];
      if (emptyRow.parentNode !== taskTableBody) {
        taskTableBody.appendChild(emptyRow);
      }
    } else {
      if (emptyRow.parentNode === taskTableBody) {
        taskTableBody.removeChild(emptyRow);
      }
      const nextSet = new Set(filtered.map((t) => t.upid));
      for (const [upid, rec] of taskRowCache.entries()) {
        if (!nextSet.has(upid)) {
          if (rec.tr.parentNode === taskTableBody) taskTableBody.removeChild(rec.tr);
          taskRowCache.delete(upid);
        }
      }
      const nextOrder = [];
      for (let i = 0; i < filtered.length; i++) {
        const t = filtered[i];
        nextOrder.push(t.upid);
        let rec = taskRowCache.get(t.upid);
        if (!rec) {
          rec = createTaskRowRecord(t);
          taskRowCache.set(t.upid, rec);
        }
        patchTaskRowRecord(rec, t, state.selectedTaskUpid === t.upid);
        if (taskTableBody.children[i] !== rec.tr) {
          taskTableBody.insertBefore(rec.tr, taskTableBody.children[i] || null);
        }
      }
      visibleUpids = nextOrder;
    }

    const activeTask =
      tasks.find((t) => t.upid === state.selectedTaskUpid) || filtered[0] || tasks[0] || null;
    selectTaskForLog(activeTask);
  }

  return {
    render,
    destroy() {
      stopPolling();
      taskRowCache.clear();
      visibleUpids = [];
      clear(taskTableBody);
      activeLogUpid = null;
      activeLogNode = null;
      logLines = [];
      logOutput.textContent = "";
    },
  };
}

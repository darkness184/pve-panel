/**
 * Accessible modal dialog stack (aria-labelledby, Escape close, Tab focus trap)
 * & toast notification primitive (role=status / role=alert).
 */

import { el } from "../lib/dom.js";

const modalStack = [];
let modalSeq = 0;
let keydownBound = false;

const FOCUSABLE_SEL =
  'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function getFocusableElements(root) {
  if (!root) return [];
  return Array.from(root.querySelectorAll(FOCUSABLE_SEL)).filter(
    (node) => !node.hidden && node.offsetParent !== null
  );
}

function ensureKeydownListener() {
  if (keydownBound) {
    return;
  }
  keydownBound = true;
  document.addEventListener("keydown", (ev) => {
    if (modalStack.length === 0) return;
    const top = modalStack[modalStack.length - 1];
    if (ev.key === "Escape") {
      if (top.closeOnEscape !== false) {
        ev.preventDefault();
        top.close();
      }
      return;
    }
    if (ev.key === "Tab" && top.dialog) {
      const focusables = getFocusableElements(top.dialog);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (ev.shiftKey) {
        if (document.activeElement === first || !top.dialog.contains(document.activeElement)) {
          ev.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !top.dialog.contains(document.activeElement)) {
        ev.preventDefault();
        first.focus();
      }
    }
  });
}

export function openModal({
  title = "Dialog",
  subtitle = "",
  width = 640,
  className = "",
  backdropClassName = "",
  renderBody,
  actions = [],
  closeOnBackdrop = true,
  closeOnEscape = true,
  onClose = null,
} = {}) {
  ensureKeydownListener();
  const root = document.getElementById("modal-root") || document.body;
  const previousFocus = document.activeElement;
  const titleId = `modal-title-${++modalSeq}`;

  let closed = false;
  let backdrop;

  const entry = {
    closeOnEscape,
    dialog: null,
    close() {
      if (closed) {
        return;
      }
      closed = true;
      const idx = modalStack.indexOf(entry);
      if (idx >= 0) {
        modalStack.splice(idx, 1);
      }
      if (backdrop && backdrop.parentNode) {
        backdrop.parentNode.removeChild(backdrop);
      }
      if (typeof onClose === "function") {
        onClose();
      }
      if (previousFocus && typeof previousFocus.focus === "function") {
        previousFocus.focus();
      }
    },
  };

  const closeBtn = el("button", {
    type: "button",
    className: "icon-btn",
    "aria-label": "Close dialog",
    text: "✕",
    onClick: () => entry.close(),
  });

  const headerTitle = el(
    "div",
    {},
    el("h2", { id: titleId, text: title }),
    subtitle ? el("div", { className: "muted", text: subtitle }) : null
  );

  const bodyEl = el("div", { className: "modal-body" });
  if (typeof renderBody === "function") {
    const content = renderBody(bodyEl, entry);
    if (content instanceof Node && content !== bodyEl) {
      bodyEl.appendChild(content);
    }
  }

  const footerEl = el("div", { className: "modal-footer" });
  for (const act of actions) {
    const btn = el("button", {
      type: act.type || "button",
      className: `btn ${act.variant ? `btn-${act.variant}` : "btn-secondary"}`,
      text: act.label || "OK",
      disabled: Boolean(act.disabled),
      onClick: async () => {
        if (typeof act.onClick === "function") {
          await act.onClick(entry, btn);
        } else {
          entry.close();
        }
      },
    });
    footerEl.appendChild(btn);
  }

  const dialog = el(
    "div",
    {
      className: className ? `modal-dialog ${className}` : "modal-dialog",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": titleId,
      style: { maxWidth: `${width}px` },
      onClick: (ev) => ev.stopPropagation(),
    },
    el("div", { className: "modal-header" }, headerTitle, closeBtn),
    bodyEl,
    actions.length > 0 ? footerEl : null
  );
  entry.dialog = dialog;

  backdrop = el(
    "div",
    {
      className: backdropClassName ? `modal-backdrop ${backdropClassName}` : "modal-backdrop",
      onClick: () => {
        if (closeOnBackdrop) {
          entry.close();
        }
      },
    },
    dialog
  );

  modalStack.push(entry);
  root.appendChild(backdrop);

  const focusable = dialog.querySelector("input, select, textarea, button");
  if (focusable && typeof focusable.focus === "function") {
    focusable.focus();
  }

  return entry;
}

export function confirmModal({
  title = "Confirm Action",
  message = "Are you sure?",
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
} = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val, modal) => {
      if (settled) {
        return;
      }
      settled = true;
      if (modal) {
        modal.close();
      }
      resolve(val);
    };

    openModal({
      title,
      width: 440,
      renderBody: () => el("p", { style: { margin: "0" }, text: message }),
      onClose: () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      },
      actions: [
        {
          label: cancelLabel,
          variant: "secondary",
          onClick: (modal) => finish(false, modal),
        },
        {
          label: confirmLabel,
          variant: danger ? "danger" : "primary",
          onClick: (modal) => finish(true, modal),
        },
      ],
    });
  });
}

export function showToast(message, variant = "info", durationMs = 3500) {
  const root = document.getElementById("toast-root");
  if (!root) {
    return;
  }
  const toastEl = el("div", {
    className: `toast ${variant}`,
    role: variant === "err" ? "alert" : "status",
    text: message,
  });
  root.appendChild(toastEl);
  setTimeout(() => {
    if (toastEl.parentNode) {
      toastEl.parentNode.removeChild(toastEl);
    }
  }, durationMs);
}

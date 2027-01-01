/**
 * Stage R3 (§6.2): 1-Click `pveum` API Token Setup Command Generator.
 *
 * Pure Vanilla ES Module (zero innerHTML, Node-import safe for unit testing).
 * Generates single-line, single-quoted Proxmox VE CLI commands with strict
 * input validation rejecting whitespace, quotes, shell metacharacters, and
 * control characters. Never generates, stores, or transmits token secrets.
 */

import { el } from "../lib/dom.js";
import { subscribeLocale, t } from "../lib/i18n.js";

export const PVEUM_USERNAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
export const PVEUM_REALM_RE = /^[a-zA-Z0-9._-]{1,32}$/;
export const PVEUM_TOKENID_RE = /^[a-zA-Z][a-zA-Z0-9._-]{0,63}$/;

export const PVEUM_DEFAULTS = Object.freeze({
  username: "root",
  realm: "pam",
  tokenid: "pvepanel",
  preset: "operator",
});

export const PVEUM_PRESETS = Object.freeze({
  auditor: Object.freeze({
    key: "auditor",
    labelKey: "pveum.presetAuditor",
    hintKey: "pveum.presetAuditorHint",
    roles: "PVEAuditor",
    requiresWarning: false,
  }),
  operator: Object.freeze({
    key: "operator",
    labelKey: "pveum.presetOperator",
    hintKey: "pveum.presetOperatorHint",
    roles: "PVEVMAdmin,PVEDatastoreUser,PVEAuditor",
    requiresWarning: false,
  }),
  admin: Object.freeze({
    key: "admin",
    labelKey: "pveum.presetAdmin",
    hintKey: "pveum.presetAdminHint",
    roles: "Administrator",
    requiresWarning: true,
  }),
});

export const PVEUM_PRESET_ORDER = Object.freeze(["auditor", "operator", "admin"]);

/**
 * Strictly validates `pveum` command parameters WITHOUT trimming whitespace so
 * leading/trailing spaces, tabs, newlines, quotes, shell metacharacters
 * (`; & | $ ` \ /`), and control characters are all rejected.
 */
export function validatePveumInputs(inputs = {}) {
  const username = inputs.username === undefined ? PVEUM_DEFAULTS.username : String(inputs.username ?? "");
  const realm = inputs.realm === undefined ? PVEUM_DEFAULTS.realm : String(inputs.realm ?? "");
  const tokenid = inputs.tokenid === undefined ? PVEUM_DEFAULTS.tokenid : String(inputs.tokenid ?? "");
  const preset = inputs.preset === undefined ? PVEUM_DEFAULTS.preset : String(inputs.preset ?? "");

  const fieldErrors = {};
  const errors = [];

  if (!PVEUM_USERNAME_RE.test(username)) {
    const msg = t("pveum.errUsername");
    fieldErrors.username = msg;
    errors.push(msg);
  }
  if (!PVEUM_REALM_RE.test(realm)) {
    const msg = t("pveum.errRealm");
    fieldErrors.realm = msg;
    errors.push(msg);
  }
  if (!PVEUM_TOKENID_RE.test(tokenid)) {
    const msg = t("pveum.errTokenId");
    fieldErrors.tokenid = msg;
    errors.push(msg);
  }

  const presetDef = Object.prototype.hasOwnProperty.call(PVEUM_PRESETS, preset)
    ? PVEUM_PRESETS[preset]
    : null;
  if (!presetDef) {
    const msg = t("pveum.errPreset");
    fieldErrors.preset = msg;
    errors.push(msg);
  }

  return {
    valid: errors.length === 0,
    username,
    realm,
    tokenid,
    preset,
    presetDef,
    requiresWarning: Boolean(presetDef?.requiresWarning),
    errors,
    fieldErrors,
  };
}

/**
 * Builds the exact single-line `pveum` command when all inputs pass strict validation.
 * Returns `command: ""` when any field is invalid so an unsafe command is never rendered.
 */
export function buildPveumCommand(inputs = {}) {
  const check = validatePveumInputs(inputs);
  const roles = check.presetDef?.roles || "";
  if (!check.valid) {
    return {
      ...check,
      roles,
      command: "",
    };
  }
  const userAtRealm = `${check.username}@${check.realm}`;
  const command = `pveum user token add '${userAtRealm}' '${check.tokenid}' --privsep 1 && pveum acl modify / --tokens '${userAtRealm}!${check.tokenid}' --roles '${roles}'`;
  return {
    ...check,
    roles,
    command,
  };
}

async function copyTextSafe(text) {
  if (!text) return false;
  if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }
  if (typeof document === "undefined" || typeof document.createElement !== "function") {
    return false;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";
  ta.style.left = "-9999px";
  const host = document.body || document.documentElement;
  if (!host || typeof host.appendChild !== "function") {
    return false;
  }
  host.appendChild(ta);
  try {
    if (typeof ta.select === "function") ta.select();
    if (typeof ta.setSelectionRange === "function") ta.setSelectionRange(0, text.length);
    return typeof document.execCommand === "function" ? Boolean(document.execCommand("copy")) : false;
  } catch {
    return false;
  } finally {
    if (ta.parentNode) {
      ta.parentNode.removeChild(ta);
    }
  }
}

/**
 * Mounts an interactive, XSS-safe, collapsible 1-Click `pveum` token command generator.
 * Uses only `div` / `button[type="button"]` (never `<form>`) so it can be embedded safely
 * inside both the pre-login card and the Add Runtime Cluster form.
 */
export function createPveumWizard({
  mountId = "default",
  collapsed = true,
  defaultPreset = PVEUM_DEFAULTS.preset,
  defaultUsername = PVEUM_DEFAULTS.username,
  defaultRealm = PVEUM_DEFAULTS.realm,
  defaultTokenId = PVEUM_DEFAULTS.tokenid,
  toggleLabelKey = "pveum.toggleLabel",
  autoSubscribeLocale = true,
} = {}) {
  let isCollapsed = Boolean(collapsed);
  let state = {
    username: String(defaultUsername ?? PVEUM_DEFAULTS.username),
    realm: String(defaultRealm ?? PVEUM_DEFAULTS.realm),
    tokenid: String(defaultTokenId ?? PVEUM_DEFAULTS.tokenid),
    preset: Object.prototype.hasOwnProperty.call(PVEUM_PRESETS, defaultPreset)
      ? defaultPreset
      : PVEUM_DEFAULTS.preset,
  };
  let copyTimer = null;
  let copyFeedbackState = "idle"; // "idle" | "copied" | "failed"
  let destroyed = false;

  const toggleChevron = el("span", {
    className: "pveum-toggle-chevron",
    "aria-hidden": "true",
    text: isCollapsed ? "▸" : "▾",
  });
  const toggleText = el("span", {
    className: "pveum-toggle-text",
    text: t(toggleLabelKey),
  });
  const toggleBtn = el(
    "button",
    {
      type: "button",
      className: "pveum-toggle-btn",
      dataset: { pveumToggle: "1" },
      "aria-expanded": String(!isCollapsed),
      onClick: () => setCollapsed(!isCollapsed),
    },
    toggleChevron,
    toggleText
  );

  const subtitleEl = el("p", { className: "muted pveum-subtitle", text: t("pveum.subtitle") });
  const presetLabelEl = el("div", { className: "pveum-section-label", text: t("pveum.presetLabel") });
  const presetHintEl = el("div", { className: "muted pveum-preset-hint" });

  const presetButtons = new Map();
  const presetRow = el("div", { className: "pveum-preset-row", role: "group" });
  for (const key of PVEUM_PRESET_ORDER) {
    const def = PVEUM_PRESETS[key];
    const btn = el("button", {
      type: "button",
      className: "btn btn-sm btn-secondary pveum-preset-btn",
      dataset: { pveumPreset: key },
      "aria-pressed": String(state.preset === key),
      text: t(def.labelKey),
      onClick: () => {
        state.preset = key;
        clearCopyFeedback();
        syncView();
      },
    });
    presetButtons.set(key, btn);
    presetRow.appendChild(btn);
  }

  const userLabelEl = el("label", { text: t("pveum.usernameLabel") });
  const userInput = el("input", {
    type: "text",
    value: state.username,
    autocomplete: "off",
    spellcheck: false,
    placeholder: PVEUM_DEFAULTS.username,
    dataset: { pveumInput: "username" },
    onInput: (ev) => {
      state.username = ev.target.value;
      clearCopyFeedback();
      syncView();
    },
  });

  const realmLabelEl = el("label", { text: t("pveum.realmLabel") });
  const realmInput = el("input", {
    type: "text",
    value: state.realm,
    autocomplete: "off",
    spellcheck: false,
    placeholder: PVEUM_DEFAULTS.realm,
    dataset: { pveumInput: "realm" },
    onInput: (ev) => {
      state.realm = ev.target.value;
      clearCopyFeedback();
      syncView();
    },
  });

  const tokenLabelEl = el("label", { text: t("pveum.tokenIdLabel") });
  const tokenInput = el("input", {
    type: "text",
    value: state.tokenid,
    autocomplete: "off",
    spellcheck: false,
    placeholder: PVEUM_DEFAULTS.tokenid,
    dataset: { pveumInput: "tokenid" },
    onInput: (ev) => {
      state.tokenid = ev.target.value;
      clearCopyFeedback();
      syncView();
    },
  });

  const fieldsGrid = el(
    "div",
    { className: "pveum-fields-grid" },
    el("div", { className: "field" }, userLabelEl, userInput),
    el("div", { className: "field" }, realmLabelEl, realmInput),
    el("div", { className: "field" }, tokenLabelEl, tokenInput)
  );

  const adminWarnEl = el("div", {
    className: "notice warn pveum-admin-warn",
    role: "alert",
    dataset: { pveumAdminWarning: "1" },
    hidden: true,
    text: t("pveum.adminWarning"),
  });

  const errorEl = el("div", {
    className: "notice error pveum-error",
    role: "alert",
    dataset: { pveumError: "1" },
    hidden: true,
  });

  const cmdLabelEl = el("div", { className: "pveum-section-label", text: t("pveum.commandLabel") });
  const cmdCodeEl = el("code", {
    className: "mono pveum-cmd-code",
    dataset: { pveumCommand: "1" },
  });
  const copyBtn = el("button", {
    type: "button",
    className: "btn btn-sm btn-primary pveum-copy-btn",
    dataset: { pveumCopy: "1" },
    text: t("pveum.copy"),
    onClick: async () => {
      const built = buildPveumCommand(state);
      if (!built.valid || !built.command) return;
      const ok = await copyTextSafe(built.command);
      if (destroyed) return;
      setCopyFeedback(ok ? "copied" : "failed");
    },
  });
  const copyStatusEl = el("span", {
    className: "muted pveum-copy-status",
    role: "status",
    "aria-live": "polite",
    dataset: { pveumCopyStatus: "1" },
  });

  const cmdBox = el(
    "div",
    { className: "pveum-cmd-box" },
    cmdCodeEl,
    el("div", { className: "pveum-cmd-actions" }, copyBtn, copyStatusEl)
  );

  const secretNoticeEl = el("div", {
    className: "muted pveum-secret-notice",
    text: t("pveum.secretNotice"),
  });

  const bodyEl = el(
    "div",
    {
      className: "pveum-body",
      dataset: { pveumBody: "1" },
      hidden: isCollapsed,
    },
    subtitleEl,
    presetLabelEl,
    presetRow,
    presetHintEl,
    fieldsGrid,
    adminWarnEl,
    errorEl,
    cmdLabelEl,
    cmdBox,
    secretNoticeEl
  );

  const rootEl = el(
    "div",
    {
      className: "pveum-wizard",
      dataset: {
        pveumWizard: mountId,
        pveumCollapsed: String(isCollapsed),
      },
    },
    toggleBtn,
    bodyEl
  );

  function clearCopyFeedback() {
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    copyFeedbackState = "idle";
    delete copyBtn.dataset.pveumCopied;
    copyBtn.textContent = t("pveum.copy");
    copyStatusEl.textContent = "";
  }

  function setCopyFeedback(nextState) {
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    copyFeedbackState = nextState;
    if (nextState === "copied") {
      copyBtn.dataset.pveumCopied = "1";
      copyBtn.textContent = t("pveum.copied");
      copyStatusEl.textContent = t("pveum.copied");
    } else if (nextState === "failed") {
      delete copyBtn.dataset.pveumCopied;
      copyBtn.textContent = t("pveum.copy");
      copyStatusEl.textContent = t("pveum.copyFailed");
    } else {
      delete copyBtn.dataset.pveumCopied;
      copyBtn.textContent = t("pveum.copy");
      copyStatusEl.textContent = "";
      return;
    }
    copyTimer = setTimeout(() => {
      copyTimer = null;
      if (!destroyed) {
        clearCopyFeedback();
      }
    }, 1800);
  }

  function setCollapsed(next) {
    isCollapsed = Boolean(next);
    rootEl.dataset.pveumCollapsed = String(isCollapsed);
    toggleBtn.setAttribute("aria-expanded", String(!isCollapsed));
    toggleChevron.textContent = isCollapsed ? "▸" : "▾";
    bodyEl.hidden = isCollapsed;
  }

  function syncView() {
    const built = buildPveumCommand(state);

    toggleText.textContent = t(toggleLabelKey);
    subtitleEl.textContent = t("pveum.subtitle");
    presetLabelEl.textContent = t("pveum.presetLabel");
    userLabelEl.textContent = t("pveum.usernameLabel");
    realmLabelEl.textContent = t("pveum.realmLabel");
    tokenLabelEl.textContent = t("pveum.tokenIdLabel");
    cmdLabelEl.textContent = t("pveum.commandLabel");
    secretNoticeEl.textContent = t("pveum.secretNotice");
    adminWarnEl.textContent = t("pveum.adminWarning");

    for (const key of PVEUM_PRESET_ORDER) {
      const def = PVEUM_PRESETS[key];
      const btn = presetButtons.get(key);
      if (!btn) continue;
      const active = state.preset === key;
      btn.textContent = t(def.labelKey);
      btn.setAttribute("aria-pressed", String(active));
      btn.className = active
        ? key === "admin"
          ? "btn btn-sm btn-warn pveum-preset-btn active"
          : "btn btn-sm btn-primary pveum-preset-btn active"
        : "btn btn-sm btn-secondary pveum-preset-btn";
    }

    presetHintEl.textContent = built.presetDef ? t(built.presetDef.hintKey) : "";
    adminWarnEl.hidden = !built.requiresWarning;

    userInput.classList.toggle("is-invalid", Boolean(built.fieldErrors.username));
    realmInput.classList.toggle("is-invalid", Boolean(built.fieldErrors.realm));
    tokenInput.classList.toggle("is-invalid", Boolean(built.fieldErrors.tokenid));

    if (built.valid) {
      errorEl.hidden = true;
      errorEl.textContent = "";
      cmdCodeEl.textContent = built.command;
      cmdCodeEl.dataset.valid = "1";
      copyBtn.disabled = false;
    } else {
      errorEl.hidden = false;
      errorEl.textContent = built.errors.join(" ");
      cmdCodeEl.textContent = "";
      cmdCodeEl.dataset.valid = "0";
      copyBtn.disabled = true;
    }

    if (copyFeedbackState === "copied") {
      copyBtn.textContent = t("pveum.copied");
      copyStatusEl.textContent = t("pveum.copied");
    } else if (copyFeedbackState === "failed") {
      copyBtn.textContent = t("pveum.copy");
      copyStatusEl.textContent = t("pveum.copyFailed");
    } else {
      copyBtn.textContent = t("pveum.copy");
    }
  }

  syncView();

  const unsubscribeLocale = autoSubscribeLocale
    ? subscribeLocale(() => {
        if (!destroyed) syncView();
      })
    : null;

  return {
    element: rootEl,
    refreshLocale() {
      if (!destroyed) syncView();
    },
    setCollapsed,
    getState() {
      return {
        ...state,
        collapsed: isCollapsed,
        result: buildPveumCommand(state),
      };
    },
    destroy() {
      destroyed = true;
      clearCopyFeedback();
      if (typeof unsubscribeLocale === "function") {
        unsubscribeLocale();
      }
    },
  };
}

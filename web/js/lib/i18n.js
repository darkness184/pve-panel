/**
 * Stage M2: Zero-Dependency i18n Engine (en + vi, contributor-extensible).
 *
 * Adding a new language requires only:
 *  1. Creating `web/js/locales/<code>.js` exporting `<CODE>_MESSAGES`, and
 *  2. Registering one entry in `LOCALES` below (or calling `registerLocale(...)`).
 *
 * Pure string interpolation only — NEVER injects HTML.
 */

import { EN_MESSAGES } from "../locales/en.js";
import { VI_MESSAGES } from "../locales/vi.js";

export const DEFAULT_LOCALE = "en";
export const LOCALE_STORAGE_KEY = "pve_panel_locale";

export const LOCALES = {
  en: {
    code: "en",
    label: "English",
    nativeLabel: "English",
    messages: EN_MESSAGES,
  },
  vi: {
    code: "vi",
    label: "Vietnamese",
    nativeLabel: "Tiếng Việt",
    messages: VI_MESSAGES,
  },
};

const listeners = new Set();
let activeLocale = readStoredLocale();

function normalizeLocaleCode(raw) {
  if (!raw || typeof raw !== "string") return DEFAULT_LOCALE;
  const cleaned = raw.trim().toLowerCase().replace(/_/g, "-");
  if (Object.prototype.hasOwnProperty.call(LOCALES, cleaned)) {
    return cleaned;
  }
  const base = cleaned.split("-")[0];
  if (Object.prototype.hasOwnProperty.call(LOCALES, base)) {
    return base;
  }
  return DEFAULT_LOCALE;
}

function readStoredLocale() {
  try {
    if (typeof globalThis.localStorage !== "undefined") {
      const saved = globalThis.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (saved) return normalizeLocaleCode(saved);
    }
  } catch {
    // ignore storage errors
  }
  return DEFAULT_LOCALE;
}

export function syncDocumentLang(code = activeLocale) {
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.lang = code;
  }
}

export function getLocale() {
  return activeLocale;
}

export function listAvailableLocales() {
  return Object.values(LOCALES).map((entry) => ({
    code: entry.code,
    label: entry.label,
    nativeLabel: entry.nativeLabel,
  }));
}

/**
 * Allows contributors or tests to register an additional locale dynamically at runtime.
 */
export function registerLocale(code, { label, nativeLabel, messages } = {}) {
  const norm = String(code || "")
    .trim()
    .toLowerCase();
  if (!norm || !/^[a-z]{2,8}(-[a-z0-9]{2,8})?$/.test(norm)) {
    throw new Error(`Invalid locale code: '${code}'`);
  }
  if (!messages || typeof messages !== "object") {
    throw new Error(`Locale '${norm}' requires a messages dictionary`);
  }
  LOCALES[norm] = {
    code: norm,
    label: String(label || norm),
    nativeLabel: String(nativeLabel || label || norm),
    messages: Object.freeze({ ...messages }),
  };
  return LOCALES[norm];
}

export function setLocale(code, { persist = true, silent = false } = {}) {
  const next = normalizeLocaleCode(code);
  const changed = next !== activeLocale;
  activeLocale = next;
  syncDocumentLang(next);

  if (persist) {
    try {
      if (typeof globalThis.localStorage !== "undefined") {
        if (next === DEFAULT_LOCALE) {
          globalThis.localStorage.removeItem(LOCALE_STORAGE_KEY);
        } else {
          globalThis.localStorage.setItem(LOCALE_STORAGE_KEY, next);
        }
      }
    } catch {
      // ignore storage errors
    }
  }

  if (changed && !silent) {
    for (const fn of Array.from(listeners)) {
      try {
        fn(next, LOCALES[next]);
      } catch {
        // isolate subscriber errors
      }
    }
  }
  return next;
}

export function resetLocale({ silent = false } = {}) {
  return setLocale(DEFAULT_LOCALE, { persist: true, silent });
}

export function subscribeLocale(fn) {
  if (typeof fn !== "function") return () => {};
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/**
 * Translates a key in the active locale with automatic fallback to `en`, then to the key itself.
 * Supports safe `{param}` string interpolation.
 */
export function t(key, vars = null) {
  const k = String(key || "");
  const activeDict = LOCALES[activeLocale]?.messages;
  const fallbackDict = LOCALES[DEFAULT_LOCALE]?.messages;
  let template;
  if (activeDict && Object.prototype.hasOwnProperty.call(activeDict, k)) {
    template = activeDict[k];
  } else if (fallbackDict && Object.prototype.hasOwnProperty.call(fallbackDict, k)) {
    template = fallbackDict[k];
  } else {
    template = k;
  }
  if (!vars || typeof vars !== "object") {
    return String(template);
  }
  return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    if (Object.prototype.hasOwnProperty.call(vars, name) && vars[name] !== undefined && vars[name] !== null) {
      return String(vars[name]);
    }
    return match;
  });
}

// Synchronize `<html lang>` on initial module evaluation
syncDocumentLang(activeLocale);

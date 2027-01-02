/**
 * v0.2.1 (Stage U21-2): Login UI Controller — Humane Progressive Cooldown
 * Live Countdown & Proxmox `root` / `pve` -> `pam` Realm Hint.
 *
 * Pure ES module (zero build, 100% XSS-safe DOM builders via el()/clear(),
 * safe for direct Node.js unit-test imports without DOM).
 */

import { clear, el } from "../lib/dom.js";
import { t } from "../lib/i18n.js";

function safeT(key, fallback, vars = null) {
  try {
    const val = vars ? t(key, vars) : t(key);
    return val && val !== key ? val : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Returns `true` when username is `root` (case-insensitive, trimmed) and realm is `pve`,
 * which is the #1 Proxmox login pitfall because `root` normally authenticates via Linux PAM (`pam`).
 */
export function shouldShowRootPamHint(username, realm) {
  return (
    String(username || "").trim().toLowerCase() === "root" &&
    String(realm || "").trim().toLowerCase() === "pve"
  );
}

/**
 * Formats a humane live-countdown message for HTTP 429 (`Retry-After`).
 * Preserves "Too many failed login attempts" and minute wording when >= 60s
 * while showing the live second-by-second "Retry in {secs}s..." countdown.
 */
export function formatLoginCooldownText(remainingSecs) {
  const secs = Math.max(0, Math.ceil(Number(remainingSecs) || 0));
  if (secs <= 0) {
    return safeT(
      "auth.cooldownReady",
      "Cooldown ended — you can try signing in again."
    );
  }
  const base = safeT("auth.tooManyAttempts", "Too many failed login attempts");
  const retryPart = safeT("auth.retryInSecs", `Retry in ${secs}s...`, {
    secs: String(secs),
  });
  if (secs >= 60) {
    const mins = Math.ceil(secs / 60);
    const minsText =
      mins === 1
        ? safeT("auth.minuteUnit", "1 minute")
        : safeT("auth.minutesUnit", `${mins} minutes`, { mins: String(mins) });
    return `${base} (${minsText}). ${retryPart}`;
  }
  return `${base}. ${retryPart}`;
}

/**
 * Attaches live 429 Retry-After countdown + `root`+`pve` PAM realm hint to the Login overlay.
 * Strictly clears its `setInterval` timer on expiry, successful auth, form reset, or `destroy()`.
 */
export function createLoginUiController({
  usernameEl = null,
  realmEl = null,
  hintEl = null,
  submitBtnEl = null,
  tfaSubmitBtnEl = null,
  bannerEl = null,
  setBanner = null,
  setIntervalFn = typeof setInterval === "function" ? setInterval : null,
  clearIntervalFn = typeof clearInterval === "function" ? clearInterval : null,
} = {}) {
  let cooldownTimer = null;
  let remainingSecs = 0;
  let realmHintVisible = false;
  let destroyed = false;

  function applyBanner(text, isError, opts = {}) {
    if (typeof setBanner === "function") {
      setBanner(text, isError, opts);
      return;
    }
    if (!bannerEl) return;
    bannerEl.textContent = text;
    const rl = Boolean(opts.rateLimited);
    bannerEl.className = isError
      ? rl
        ? "notice error auth-rate-limited"
        : "notice error"
      : "notice";
    bannerEl.dataset.rateLimited = rl ? "1" : "0";
    if (opts.retryAfterSecs > 0) {
      bannerEl.dataset.retryAfterSecs = String(Math.ceil(opts.retryAfterSecs));
    } else {
      delete bannerEl.dataset.retryAfterSecs;
    }
  }

  function setSubmitDisabled(disabled) {
    if (submitBtnEl) submitBtnEl.disabled = Boolean(disabled);
    if (tfaSubmitBtnEl) tfaSubmitBtnEl.disabled = Boolean(disabled);
  }

  function stopCooldown({ clearBanner = false } = {}) {
    if (cooldownTimer !== null) {
      clearIntervalFn?.(cooldownTimer);
      cooldownTimer = null;
    }
    remainingSecs = 0;
    setSubmitDisabled(false);
    if (bannerEl) {
      bannerEl.dataset.cooldownActive = "0";
    }
    if (clearBanner) {
      applyBanner(formatLoginCooldownText(0), false, {
        rateLimited: false,
        retryAfterSecs: 0,
      });
    }
  }

  function startCooldown(retryAfterSecs) {
    if (destroyed) return;
    const initial = Math.max(1, Math.ceil(Number(retryAfterSecs) || 1));
    stopCooldown({ clearBanner: false });
    remainingSecs = initial;
    setSubmitDisabled(true);
    if (bannerEl) {
      bannerEl.dataset.cooldownActive = "1";
    }
    applyBanner(formatLoginCooldownText(remainingSecs), true, {
      rateLimited: true,
      retryAfterSecs: remainingSecs,
    });

    if (typeof setIntervalFn === "function") {
      cooldownTimer = setIntervalFn(() => {
        if (destroyed) {
          stopCooldown({ clearBanner: false });
          return;
        }
        remainingSecs = Math.max(0, remainingSecs - 1);
        if (remainingSecs <= 0) {
          stopCooldown({ clearBanner: true });
          return;
        }
        applyBanner(formatLoginCooldownText(remainingSecs), true, {
          rateLimited: true,
          retryAfterSecs: remainingSecs,
        });
      }, 1000);
    }
  }

  function syncRealmHint() {
    if (destroyed || !hintEl) return false;
    const show = shouldShowRootPamHint(usernameEl?.value, realmEl?.value);
    realmHintVisible = show;
    if (!show) {
      hintEl.hidden = true;
      clear(hintEl);
      return false;
    }
    clear(hintEl);
    hintEl.append(
      el("span", {
        className: "auth-realm-hint-text",
        text: safeT(
          "auth.rootPamHint",
          "Tip: Proxmox root normally uses the Linux PAM realm"
        ),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { loginSwitchPam: "1" },
        text: safeT("auth.switchToPam", "Switch to PAM"),
        onClick: () => {
          if (!realmEl) return;
          const hasPam = Array.from(realmEl.options || []).some(
            (opt) => opt.value === "pam"
          );
          if (hasPam) {
            realmEl.value = "pam";
            syncRealmHint();
          }
        },
      })
    );
    hintEl.hidden = false;
    return true;
  }

  function onInputChange() {
    syncRealmHint();
  }

  usernameEl?.addEventListener("input", onInputChange);
  realmEl?.addEventListener("change", onInputChange);

  return {
    startCooldown,
    stopCooldown,
    syncRealmHint,
    refreshLocale() {
      if (realmHintVisible) syncRealmHint();
      if (remainingSecs > 0) {
        applyBanner(formatLoginCooldownText(remainingSecs), true, {
          rateLimited: true,
          retryAfterSecs: remainingSecs,
        });
      }
    },
    getDiagnostics() {
      return {
        cooldownActive: remainingSecs > 0,
        remainingSecs,
        activeIntervalCount: cooldownTimer !== null ? 1 : 0,
        realmHintVisible,
      };
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      stopCooldown({ clearBanner: false });
      usernameEl?.removeEventListener("input", onInputChange);
      realmEl?.removeEventListener("change", onInputChange);
      if (hintEl) {
        hintEl.hidden = true;
        clear(hintEl);
      }
    },
  };
}

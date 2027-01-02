/**
 * Stage S1: Settings & Preferences Modal (XSS-safe Pure DOM).
 *
 * Sections:
 *  1. Server Profile (read-only from `/api/meta`)
 *  2. Proactive Health Advisor Thresholds (persisted live overrides + Reset to Server Defaults)
 *  3. Console Preferences (font size, scrollback, copy-on-select — live CSS var + xterm sync)
 *  4. Appearance & Density (two-way synced with Top Bar & store applyTheme/applyDensity)
 */

import { recomputeAdvisorNow } from "../lib/advisor.js";
import { apiGet, apiPost } from "../lib/api.js";
import { badge, clear, el } from "../lib/dom.js";
import {
  getLocale,
  listAvailableLocales,
  setLocale,
  subscribeLocale,
  t,
} from "../lib/i18n.js";
import {
  ADVISOR_PCT_MAX,
  ADVISOR_PCT_MIN,
  ADVISOR_SNAPSHOT_DAYS_MAX,
  ADVISOR_SNAPSHOT_DAYS_MIN,
  CONSOLE_FONT_SIZE_MAX,
  CONSOLE_FONT_SIZE_MIN,
  CONSOLE_SCROLLBACK_MAX,
  CONSOLE_SCROLLBACK_MIN,
  formatSelfTelemetrySummary,
  formatServerProfileSummary,
  formatUpdateStatusSummary,
  loadStoredPrefs,
  mergeEffectivePrefs,
  resetAdvisorThresholdOverrides,
  resetStoredPrefs,
  saveStoredPrefs,
  subscribePrefs,
  validatePrefsInput,
} from "../lib/prefs.js";
import {
  applyDensity,
  applyTheme,
  getState,
  setMeta,
  subscribe,
} from "../lib/store.js";
import { openModal, showToast } from "./modal.js";
import { createMcpTokensSection } from "./mcp-tokens.js";
import { openUpdateModal } from "./update-center.js";

let activeSettingsModal = null;

export function isSettingsModalOpen() {
  return Boolean(activeSettingsModal);
}

/**
 * Opens the Settings & Preferences modal (singleton: focuses existing modal if already open).
 */
export function openSettingsModal() {
  if (activeSettingsModal) {
    const firstInput = activeSettingsModal.dialog?.querySelector("input, button");
    if (firstInput && typeof firstInput.focus === "function") {
      firstInput.focus();
    }
    return activeSettingsModal;
  }

  let unsubStore = null;
  let unsubPrefs = null;
  let unsubLocale = null;
  let mcpSectionCtrl = null;
  let isDirty = false;

  const modal = openModal({
    title: t("settings.title"),
    subtitle: t("settings.subtitle"),
    width: 720,
    className: "settings-modal",
    onClose: () => {
      if (unsubStore) {
        unsubStore();
        unsubStore = null;
      }
      if (unsubPrefs) {
        unsubPrefs();
        unsubPrefs = null;
      }
      if (unsubLocale) {
        unsubLocale();
        unsubLocale = null;
      }
      if (mcpSectionCtrl) {
        mcpSectionCtrl.destroy();
        mcpSectionCtrl = null;
      }
      activeSettingsModal = null;
    },
    renderBody: (bodyEl, modalRef) => {
      bodyEl.dataset.settingsModal = "1";

      const st = getState();
      const meta = st.meta || null;
      const initialMerged = mergeEffectivePrefs(loadStoredPrefs(), meta);
      const profile = formatServerProfileSummary(meta);

      // Validation error & dirty badges
      const errorBannerEl = el("div", {
        className: "notice error settings-error-banner",
        role: "alert",
        dataset: { settingsError: "1" },
        hidden: true,
      });
      const dirtyBadgeEl = el("span", {
        className: "badge badge-warn",
        dataset: { settingsDirtyBadge: "1" },
        hidden: true,
        text: "Unsaved changes",
      });

      function setError(messages) {
        if (!messages || messages.length === 0) {
          errorBannerEl.hidden = true;
          errorBannerEl.textContent = "";
          return;
        }
        errorBannerEl.textContent = Array.isArray(messages) ? messages.join(" ") : String(messages);
        errorBannerEl.hidden = false;
      }

      function setDirty(nextDirty) {
        isDirty = Boolean(nextDirty);
        dirtyBadgeEl.hidden = !isDirty;
      }

      // -----------------------------------------------------------------------
      // Section 1: Server Profile (Read-Only from /api/meta)
      // -----------------------------------------------------------------------
      const profileGrid = el("div", { className: "settings-profile-grid" });
      const profileHeaderBadges = el("div", { className: "actions-row" });

      function renderServerProfile(currentMeta) {
        const p = formatServerProfileSummary(currentMeta);
        clear(profileHeaderBadges);
        profileHeaderBadges.append(
          badge(p.profileMode, p.publicMode ? "warn" : "ok"),
          el("span", {
            className: "badge mono",
            dataset: { settingsBindAddress: p.bindAddress },
            text: p.bindAddress,
            title: "Active server bind address",
          })
        );

        clear(profileGrid);
        const rows = [
          ["Brand Title", p.brandTitle, { settingsBrandTitle: p.brandTitle }],
          ["Profile Mode", p.profileMode, { settingsProfileMode: p.profileMode }],
          ["Bind Address", p.bindAddress, { settingsProfileBind: p.bindAddress }],
          ["Panel Version", p.versionText, null],
          ["Config Schema", p.configSchemaText, { settingsConfigSchema: p.configSchemaText }],
          ["Auth Mode", p.authMode, null],
          [
            "TLS Status",
            p.tlsStatus,
            { settingsTlsStatus: p.tlsStatus, settingsTlsMode: p.tlsMode },
          ],
          [
            "Security & HSTS",
            p.securityPostureText,
            { settingsSecurityPosture: p.securityPostureText },
          ],
          ["Data Directory", p.dataDir, null],
          ["Active Cluster", p.activeCluster, null],
          ["Active PVE Upstream", p.activeUpstream, null],
          ["Public Origins", p.publicOriginsText, null],
          [
            "Trusted Proxies",
            p.trustedProxiesText,
            {
              settingsTrustedProxies: p.trustedProxiesText,
              settingsTrustedProxiesCount: String(p.trustedProxiesCount),
            },
          ],
          ["Poll / WS Keepalive", `${p.pollIntervalText} · ${p.wsKeepaliveText}`, null],
          ["Session Policy", p.sessionPolicyText, null],
          ["Login Protection", p.loginProtectionText, null],
        ];
        for (const [label, value, ds] of rows) {
          profileGrid.appendChild(
            el(
              "div",
              { className: "settings-kv-item" },
              el("span", { className: "settings-kv-label muted", text: label }),
              el("span", {
                className: "settings-kv-value mono",
                dataset: ds || {},
                text: String(value ?? "—"),
                title: String(value ?? "—"),
              })
            )
          );
        }
      }
      renderServerProfile(meta);

      const serverTitleEl = el("h3", { className: "card-title", text: t("settings.serverProfile") });
      const serverSection = el(
        "section",
        { className: "card settings-section", dataset: { settingsSection: "server-profile" } },
        el(
          "div",
          { className: "card-header" },
          serverTitleEl,
          profileHeaderBadges
        ),
        profileGrid
      );

      // -----------------------------------------------------------------------
      // Section 1b: Panel Self-Resource Footprint (v0.2.0 Self-Telemetry)
      // -----------------------------------------------------------------------
      const selfTelTitleEl = el("h3", {
        className: "card-title",
        text: t("settings.selfTelemetry"),
      });
      const selfTelBadgeSlot = el("div", { className: "actions-row" });
      const selfTelGrid = el("div", { className: "settings-profile-grid" });
      let refreshingSelfTel = false;

      const refreshSelfTelBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { settingsRefreshTelemetry: "1" },
        text: t("settings.refreshTelemetry"),
        onClick: async () => {
          if (refreshingSelfTel) return;
          refreshingSelfTel = true;
          refreshSelfTelBtn.disabled = true;
          try {
            const freshMeta = await apiGet("/api/meta");
            setMeta(freshMeta);
            renderSelfTelemetry(freshMeta);
          } catch (err) {
            showToast(`Telemetry refresh failed: ${err.message}`, "err");
          } finally {
            refreshingSelfTel = false;
            refreshSelfTelBtn.disabled = false;
          }
        },
      });

      function renderSelfTelemetry(currentMeta) {
        const tel = formatSelfTelemetrySummary(currentMeta);
        clear(selfTelBadgeSlot);
        selfTelBadgeSlot.append(
          el("span", {
            className: `badge badge-${tel.runtimeVariant}`,
            dataset: { selfRuntimeMode: tel.runtimeMode },
            text: tel.runtimeMode,
          }),
          refreshSelfTelBtn
        );

        clear(selfTelGrid);
        const rows = [
          [t("settings.runtimeMode"), tel.runtimeMode, { selfRuntimeModeRow: tel.runtimeMode }],
          [t("settings.rssMemory"), tel.rssText, { selfRss: tel.rssText }],
          [t("settings.processPid"), tel.pidText, { selfPid: tel.pidText }],
          [t("settings.panelUptime"), tel.uptimeText, { selfUptime: tel.uptimeText }],
        ];
        for (const [label, value, ds] of rows) {
          selfTelGrid.appendChild(
            el(
              "div",
              { className: "settings-kv-item" },
              el("span", { className: "settings-kv-label muted", text: label }),
              el("span", {
                className: "settings-kv-value mono",
                dataset: ds || {},
                text: String(value ?? "—"),
                title: String(value ?? "—"),
              })
            )
          );
        }
      }
      renderSelfTelemetry(meta);

      const selfTelemetrySection = el(
        "section",
        {
          className: "card settings-section",
          dataset: { settingsSection: "self-telemetry" },
        },
        el("div", { className: "card-header" }, selfTelTitleEl, selfTelBadgeSlot),
        selfTelGrid
      );

      // -----------------------------------------------------------------------
      // Section 2: Proactive Health Advisor Thresholds
      // -----------------------------------------------------------------------
      const memInput = el("input", {
        id: "settings-advisor-mem-pct",
        name: "advisorMemWarnPct",
        type: "number",
        min: String(ADVISOR_PCT_MIN),
        max: String(ADVISOR_PCT_MAX),
        step: "1",
        className: "mono",
        value: String(initialMerged.effective.advisorMemWarnPct),
        onInput: () => setDirty(true),
      });
      const storageInput = el("input", {
        id: "settings-advisor-storage-pct",
        name: "advisorStorageWarnPct",
        type: "number",
        min: String(ADVISOR_PCT_MIN),
        max: String(ADVISOR_PCT_MAX),
        step: "1",
        className: "mono",
        value: String(initialMerged.effective.advisorStorageWarnPct),
        onInput: () => setDirty(true),
      });
      const snapDaysInput = el("input", {
        id: "settings-advisor-snap-days",
        name: "advisorSnapshotAgeDays",
        type: "number",
        min: String(ADVISOR_SNAPSHOT_DAYS_MIN),
        max: String(ADVISOR_SNAPSHOT_DAYS_MAX),
        step: "1",
        className: "mono",
        value: String(initialMerged.effective.advisorSnapshotAgeDays),
        onInput: () => setDirty(true),
      });

      const memHintEl = el("div", { className: "settings-field-hint muted" });
      const storageHintEl = el("div", { className: "settings-field-hint muted" });
      const snapHintEl = el("div", { className: "settings-field-hint muted" });
      const advisorDefaultsBadge = el("span", { className: "badge mono" });

      function syncAdvisorHints(sd) {
        memHintEl.textContent = `Server default: ${sd.advisorMemWarnPct}% (Critical > 100%)`;
        storageHintEl.textContent = `Server default: ${sd.advisorStorageWarnPct}% (Critical >= 95%)`;
        snapHintEl.textContent = `Server default: ${sd.advisorSnapshotAgeDays}d`;
        advisorDefaultsBadge.textContent = `Defaults: ${sd.advisorMemWarnPct}% / ${sd.advisorStorageWarnPct}% / ${sd.advisorSnapshotAgeDays}d`;
      }
      syncAdvisorHints(initialMerged.serverDefaults);

      const resetAdvisorBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { settingsResetAdvisor: "1" },
        text: "Reset to Server Defaults",
        onClick: () => {
          const currentMeta = getState().meta || null;
          const eff = resetAdvisorThresholdOverrides(currentMeta);
          memInput.value = String(eff.advisorMemWarnPct);
          storageInput.value = String(eff.advisorStorageWarnPct);
          snapDaysInput.value = String(eff.advisorSnapshotAgeDays);
          setError([]);
          setDirty(false);
          recomputeAdvisorNow();
          showToast("Advisor thresholds reset to server defaults", "ok");
        },
      });

      const advisorTitleEl = el("h3", { className: "card-title", text: t("settings.advisorThresholds") });
      const advisorSection = el(
        "section",
        { className: "card settings-section", dataset: { settingsSection: "advisor" } },
        el(
          "div",
          { className: "card-header" },
          advisorTitleEl,
          el("div", { className: "actions-row" }, advisorDefaultsBadge, resetAdvisorBtn)
        ),
        el(
          "div",
          { className: "settings-form-grid settings-form-grid-3" },
          el(
            "div",
            { className: "field" },
            el("label", { htmlFor: "settings-advisor-mem-pct", text: "Memory Warn (%)" }),
            memInput,
            memHintEl
          ),
          el(
            "div",
            { className: "field" },
            el("label", { htmlFor: "settings-advisor-storage-pct", text: "Storage Warn (%)" }),
            storageInput,
            storageHintEl
          ),
          el(
            "div",
            { className: "field" },
            el("label", { htmlFor: "settings-advisor-snap-days", text: "Snapshot Age (days)" }),
            snapDaysInput,
            snapHintEl
          )
        )
      );

      // -----------------------------------------------------------------------
      // Section 3: Console Preferences
      // -----------------------------------------------------------------------
      const fontSizeInput = el("input", {
        id: "settings-console-font-size",
        name: "consoleFontSize",
        type: "number",
        min: String(CONSOLE_FONT_SIZE_MIN),
        max: String(CONSOLE_FONT_SIZE_MAX),
        step: "1",
        className: "mono",
        value: String(initialMerged.effective.consoleFontSize),
        onInput: () => setDirty(true),
      });
      const scrollbackInput = el("input", {
        id: "settings-console-scrollback",
        name: "consoleScrollback",
        type: "number",
        min: String(CONSOLE_SCROLLBACK_MIN),
        max: String(CONSOLE_SCROLLBACK_MAX),
        step: "100",
        className: "mono",
        value: String(initialMerged.effective.consoleScrollback),
        onInput: () => setDirty(true),
      });
      const copySelectInput = el("input", {
        id: "settings-console-copy-select",
        name: "consoleCopyOnSelect",
        type: "checkbox",
        checked: Boolean(initialMerged.effective.consoleCopyOnSelect),
        onChange: () => setDirty(true),
      });

      const consoleTitleEl = el("h3", { className: "card-title", text: t("settings.consolePrefs") });
      const consoleSection = el(
        "section",
        { className: "card settings-section", dataset: { settingsSection: "console" } },
        el(
          "div",
          { className: "card-header" },
          consoleTitleEl,
          badge("xterm.js live sync", "info")
        ),
        el(
          "div",
          { className: "settings-form-grid settings-form-grid-2" },
          el(
            "div",
            { className: "field" },
            el("label", {
              htmlFor: "settings-console-font-size",
              text: `Terminal Font Size (${CONSOLE_FONT_SIZE_MIN}–${CONSOLE_FONT_SIZE_MAX} px)`,
            }),
            fontSizeInput
          ),
          el(
            "div",
            { className: "field" },
            el("label", {
              htmlFor: "settings-console-scrollback",
              text: `Scrollback Lines (${CONSOLE_SCROLLBACK_MIN}–${CONSOLE_SCROLLBACK_MAX})`,
            }),
            scrollbackInput
          )
        ),
        el(
          "div",
          { className: "settings-checkbox-row" },
          el(
            "label",
            { htmlFor: "settings-console-copy-select", className: "checkbox-inline" },
            copySelectInput,
            el("span", { text: "Copy selected terminal text to clipboard automatically" })
          )
        )
      );

      // -----------------------------------------------------------------------
      // Section 4: Appearance & Density (Instant Two-Way Sync)
      // -----------------------------------------------------------------------
      const themeDarkBtn = el("button", {
        type: "button",
        className: "btn btn-sm",
        dataset: { settingsTheme: "dark" },
        text: t("settings.themeDark"),
        onClick: () => applyTheme("dark"),
      });
      const themeLightBtn = el("button", {
        type: "button",
        className: "btn btn-sm",
        dataset: { settingsTheme: "light" },
        text: t("settings.themeLight"),
        onClick: () => applyTheme("light"),
      });
      const densityComfyBtn = el("button", {
        type: "button",
        className: "btn btn-sm",
        dataset: { settingsDensity: "comfortable" },
        text: t("settings.densityComfortable"),
        onClick: () => applyDensity("comfortable"),
      });
      const densityCompactBtn = el("button", {
        type: "button",
        className: "btn btn-sm",
        dataset: { settingsDensity: "compact" },
        text: t("settings.densityCompact"),
        onClick: () => applyDensity("compact"),
      });
      const localeSelect = el("select", {
        id: "settings-locale",
        name: "locale",
        dataset: { settingsLocale: "1" },
        "aria-label": t("settings.language"),
        onChange: (ev) => {
          const next = setLocale(ev.target.value);
          const metaEntry = listAvailableLocales().find((l) => l.code === next);
          showToast(t("settings.languageChanged", { label: metaEntry?.nativeLabel || next }), "ok");
        },
      });
      for (const loc of listAvailableLocales()) {
        const opt = el("option", { value: loc.code, text: `${loc.nativeLabel} (${loc.code})` });
        if (loc.code === getLocale()) opt.selected = true;
        localeSelect.appendChild(opt);
      }

      const appearanceTitleEl = el("h3", { className: "card-title", text: t("settings.appearance") });
      const themeLabelEl = el("label", { text: t("settings.colorTheme") });
      const densityLabelEl = el("label", { text: t("settings.uiDensity") });
      const languageLabelEl = el("label", { htmlFor: "settings-locale", text: t("settings.language") });
      const languageHelpEl = el("div", { className: "settings-field-hint muted", text: t("settings.languageHelp") });

      // -----------------------------------------------------------------------
      // Section 5: Maintenance, Updates & Diagnostics (Stage M3)
      // -----------------------------------------------------------------------
      const maintenanceTitleEl = el("h3", {
        className: "card-title",
        text: t("settings.maintenance"),
      });
      const maintenanceBadgeSlot = el("div", { className: "actions-row" });
      const maintenanceGrid = el("div", { className: "settings-profile-grid" });
      const maintenanceAdvisorySlot = el("div", { className: "form-stack", hidden: true });
      const maintenanceHintEl = el("div", { className: "settings-field-hint muted" });
      const diagnosticsStatusBadge = el("span", {
        className: "badge badge-ok",
        dataset: { settingsDiagnosticsStatus: "idle" },
        hidden: true,
      });

      let checkingUpdates = false;
      let copyingDiagnostics = false;

      async function copyTextToClipboard(text) {
        if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
          try {
            await navigator.clipboard.writeText(text);
            return true;
          } catch {
            // fall back to offscreen textarea
          }
        }
        if (typeof document !== "undefined" && document.body) {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.setAttribute("readonly", "");
          ta.style.position = "fixed";
          ta.style.left = "-9999px";
          ta.style.top = "-9999px";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          try {
            document.execCommand("copy");
            return true;
          } catch {
            return false;
          } finally {
            ta.value = "";
            ta.remove();
          }
        }
        return false;
      }

      const checkUpdatesBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { settingsCheckUpdate: "1" },
        text: t("settings.checkUpdates"),
        onClick: async () => {
          if (checkingUpdates) return;
          checkingUpdates = true;
          checkUpdatesBtn.disabled = true;
          checkUpdatesBtn.textContent = t("settings.checkingUpdates");
          try {
            await apiPost("/api/system/update/check", {});
            const freshMeta = await apiGet("/api/meta");
            setMeta(freshMeta);
            renderMaintenanceSection(freshMeta);
            showToast(t("settings.updateCheckedToast"), "ok");
          } catch (err) {
            showToast(
              err?.status === 429 ? t("update.rateLimited") : `${t("update.checkFailed")}: ${err.message}`,
              "err"
            );
          } finally {
            checkingUpdates = false;
            checkUpdatesBtn.disabled = false;
            checkUpdatesBtn.textContent = t("settings.checkUpdates");
          }
        },
      });

      const copyDiagnosticsBtn = el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        dataset: { settingsCopyDiagnostics: "1" },
        text: t("settings.copyDiagnostics"),
        onClick: async () => {
          if (copyingDiagnostics) return;
          copyingDiagnostics = true;
          copyDiagnosticsBtn.disabled = true;
          copyDiagnosticsBtn.textContent = t("settings.copyingDiagnostics");
          try {
            const report = await apiGet("/api/system/diagnostics");
            const payload = JSON.stringify(report?.data ?? report, null, 2);
            await copyTextToClipboard(payload);
            diagnosticsStatusBadge.textContent = t("settings.diagnosticsCopied");
            diagnosticsStatusBadge.dataset.settingsDiagnosticsStatus = "copied";
            diagnosticsStatusBadge.hidden = false;
            showToast(t("settings.diagnosticsCopiedToast"), "ok");
          } catch (err) {
            diagnosticsStatusBadge.hidden = true;
            diagnosticsStatusBadge.dataset.settingsDiagnosticsStatus = "error";
            showToast(`Diagnostics failed: ${err.message}`, "err");
          } finally {
            copyingDiagnostics = false;
            copyDiagnosticsBtn.disabled = false;
            copyDiagnosticsBtn.textContent = t("settings.copyDiagnostics");
          }
        },
      });

      function renderMaintenanceSection(currentMeta) {
        const p = formatServerProfileSummary(currentMeta);
        const upd = formatUpdateStatusSummary(currentMeta);

        clear(maintenanceBadgeSlot);
        maintenanceBadgeSlot.append(
          badge(upd.statusText, upd.statusVariant),
          el("span", {
            className: "badge mono",
            dataset: { settingsMaintenanceSchema: p.configSchemaText },
            text: `Schema ${p.configSchemaText}`,
          })
        );

        clear(maintenanceGrid);
        const selfUpdateMode = upd.inContainer
          ? "Container image (in-container)"
          : upd.selfUpdateSupported
            ? "Enabled (CLI atomic self-update)"
            : "Disabled by config";
        const versionDisplay = upd.updateAvailable
          ? `Version v${upd.currentVersion} → v${upd.latestVersion || upd.securityMinVersion} (${upd.statusText})`
          : `Version v${upd.currentVersion} (${upd.statusText})`;
        const rows = [
          [
            "Current Version",
            versionDisplay,
            { settingsCurrentVersion: upd.currentVersion, settingsVersionLabel: upd.statusKey },
          ],
          ["Config Schema", p.configSchemaText, { settingsSchemaVersion: p.configSchemaText }],
          ["Update Channel", upd.channel, { settingsUpdateChannel: upd.channel }],
          [
            "Latest Release",
            upd.latestVersion ? `v${upd.latestVersion}` : "—",
            { settingsLatestVersion: upd.latestVersion || "" },
          ],
          [
            "Last Checked",
            upd.lastCheckedAt || "Never",
            { settingsLastChecked: upd.lastCheckedAt || "" },
          ],
          ["Self-Update", selfUpdateMode, { settingsSelfUpdateMode: selfUpdateMode }],
        ];
        if (upd.lastError) {
          rows.push(["Last Check Note", upd.lastError, null]);
        }
        for (const [label, value, ds] of rows) {
          maintenanceGrid.appendChild(
            el(
              "div",
              { className: "settings-kv-item" },
              el("span", { className: "settings-kv-label muted", text: label }),
              el("span", {
                className: "settings-kv-value mono",
                dataset: ds || {},
                text: String(value ?? "—"),
                title: String(value ?? "—"),
              })
            )
          );
        }

        clear(maintenanceAdvisorySlot);
        if (upd.securityAdvisoryRequired || upd.cveIds.length > 0) {
          const pills = upd.cveIds.map((c) => badge(c, "err"));
          maintenanceAdvisorySlot.appendChild(
            el(
              "div",
              { className: "notice error settings-advisory-notice", role: "alert" },
              el(
                "div",
                { className: "actions-row" },
                el("strong", { text: t("advisory.title") }),
                upd.securityMinVersion
                  ? badge(t("advisory.minVersion", { version: upd.securityMinVersion }), "err")
                  : null,
                ...pills
              ),
              upd.advisoryNotesSummary ? el("div", { text: upd.advisoryNotesSummary }) : null,
              upd.advisoryUrl
                ? el("a", {
                    className: "btn btn-sm btn-secondary",
                    href: upd.advisoryUrl,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    text: t("advisory.openDetails"),
                  })
                : null
            )
          );
          maintenanceAdvisorySlot.hidden = false;
        } else {
          maintenanceAdvisorySlot.hidden = true;
        }

        maintenanceHintEl.textContent =
          upd.inContainer || !upd.selfUpdateSupported
            ? t("settings.containerUpdateHint")
            : t("settings.cliUpdateHint");
      }
      renderMaintenanceSection(meta);

      const maintenanceSection = el(
        "section",
        { className: "card settings-section", dataset: { settingsSection: "maintenance" } },
        el("div", { className: "card-header" }, maintenanceTitleEl, maintenanceBadgeSlot),
        maintenanceAdvisorySlot,
        maintenanceGrid,
        maintenanceHintEl,
        el(
          "div",
          { className: "actions-row settings-maintenance-actions" },
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            dataset: { settingsOpenUpdate: "1" },
            text: t("update.openSoftwareUpdate"),
            onClick: () => openUpdateModal(),
          }),
          checkUpdatesBtn,
          copyDiagnosticsBtn,
          diagnosticsStatusBadge
        )
      );

      function syncLocaleLabels() {
        const cur = getLocale();
        if (localeSelect.value !== cur) localeSelect.value = cur;
        const headerTitle = modalRef.dialog?.querySelector(".modal-title");
        const headerSub = modalRef.dialog?.querySelector(".modal-subtitle");
        if (headerTitle) headerTitle.textContent = t("settings.title");
        if (headerSub) headerSub.textContent = t("settings.subtitle");
        serverTitleEl.textContent = t("settings.serverProfile");
        selfTelTitleEl.textContent = t("settings.selfTelemetry");
        refreshSelfTelBtn.textContent = t("settings.refreshTelemetry");
        renderSelfTelemetry(getState().meta || null);
        advisorTitleEl.textContent = t("settings.advisorThresholds");
        consoleTitleEl.textContent = t("settings.consolePrefs");
        appearanceTitleEl.textContent = t("settings.appearance");
        maintenanceTitleEl.textContent = t("settings.maintenance");
        if (!checkingUpdates) checkUpdatesBtn.textContent = t("settings.checkUpdates");
        if (!copyingDiagnostics) copyDiagnosticsBtn.textContent = t("settings.copyDiagnostics");
        if (!diagnosticsStatusBadge.hidden) {
          diagnosticsStatusBadge.textContent = t("settings.diagnosticsCopied");
        }
        renderMaintenanceSection(getState().meta || null);
        themeLabelEl.textContent = t("settings.colorTheme");
        densityLabelEl.textContent = t("settings.uiDensity");
        languageLabelEl.textContent = t("settings.language");
        languageHelpEl.textContent = t("settings.languageHelp");
        themeDarkBtn.textContent = t("settings.themeDark");
        themeLightBtn.textContent = t("settings.themeLight");
        densityComfyBtn.textContent = t("settings.densityComfortable");
        densityCompactBtn.textContent = t("settings.densityCompact");
        dirtyBadgeEl.textContent = t("settings.unsaved");
        const fBtns = modalRef.dialog?.querySelectorAll(".modal-footer button") || [];
        if (fBtns[0]) fBtns[0].textContent = t("settings.resetPrefs");
        if (fBtns[1]) fBtns[1].textContent = t("settings.close");
        if (fBtns[2]) fBtns[2].textContent = t("settings.saveApply");
      }
      unsubLocale = subscribeLocale(() => syncLocaleLabels());

      function syncAppearanceControls(curState) {
        const isDark = curState.theme !== "light";
        themeDarkBtn.className = `btn btn-sm ${isDark ? "btn-primary" : "btn-secondary"}`;
        themeDarkBtn.setAttribute("aria-pressed", String(isDark));
        themeLightBtn.className = `btn btn-sm ${!isDark ? "btn-primary" : "btn-secondary"}`;
        themeLightBtn.setAttribute("aria-pressed", String(!isDark));

        const isCompact = curState.density === "compact";
        densityComfyBtn.className = `btn btn-sm ${!isCompact ? "btn-primary" : "btn-secondary"}`;
        densityComfyBtn.setAttribute("aria-pressed", String(!isCompact));
        densityCompactBtn.className = `btn btn-sm ${isCompact ? "btn-primary" : "btn-secondary"}`;
        densityCompactBtn.setAttribute("aria-pressed", String(isCompact));
      }
      syncAppearanceControls(st);

      const appearanceSection = el(
        "section",
        { className: "card settings-section", dataset: { settingsSection: "appearance" } },
        el(
          "div",
          { className: "card-header" },
          appearanceTitleEl,
          badge("Instant sync", "ok")
        ),
        el(
          "div",
          { className: "settings-appearance-grid" },
          el(
            "div",
            { className: "field" },
            themeLabelEl,
            el("div", { className: "actions-row", role: "group", "aria-label": "Color Theme" }, themeDarkBtn, themeLightBtn)
          ),
          el(
            "div",
            { className: "field" },
            densityLabelEl,
            el("div", { className: "actions-row", role: "group", "aria-label": "UI Density" }, densityComfyBtn, densityCompactBtn)
          ),
          el(
            "div",
            { className: "field" },
            languageLabelEl,
            localeSelect,
            languageHelpEl
          )
        )
      );

      // Keep modal synced if Top Bar toggles or meta change while modal is open
      unsubStore = subscribe((nextState, reason) => {
        if (reason === "theme" || reason === "density") {
          syncAppearanceControls(nextState);
        } else if (reason === "meta" || reason === "cluster-switch") {
          renderServerProfile(nextState.meta || null);
          renderSelfTelemetry(nextState.meta || null);
          renderMaintenanceSection(nextState.meta || null);
          const merged = mergeEffectivePrefs(loadStoredPrefs(), nextState.meta || null);
          syncAdvisorHints(merged.serverDefaults);
        }
      });

      unsubPrefs = subscribePrefs((eff) => {
        if (!isDirty) {
          memInput.value = String(eff.advisorMemWarnPct);
          storageInput.value = String(eff.advisorStorageWarnPct);
          snapDaysInput.value = String(eff.advisorSnapshotAgeDays);
          fontSizeInput.value = String(eff.consoleFontSize);
          scrollbackInput.value = String(eff.consoleScrollback);
          copySelectInput.checked = Boolean(eff.consoleCopyOnSelect);
        }
      });

      function readFormValues() {
        return {
          advisorMemWarnPct: memInput.value,
          advisorStorageWarnPct: storageInput.value,
          advisorSnapshotAgeDays: snapDaysInput.value,
          consoleFontSize: fontSizeInput.value,
          consoleScrollback: scrollbackInput.value,
          consoleCopyOnSelect: copySelectInput.checked,
        };
      }

      modalRef._saveAndApply = () => {
        const currentMeta = getState().meta || null;
        const raw = readFormValues();
        const check = validatePrefsInput(raw, currentMeta);
        if (!check.valid) {
          setError(check.errors);
          return false;
        }
        const res = saveStoredPrefs(check.values, currentMeta);
        if (!res.ok) {
          setError(res.errors);
          return false;
        }
        setError([]);
        setDirty(false);
        recomputeAdvisorNow();
        showToast("Settings & preferences saved and applied", "ok");
        return true;
      };

      modalRef._resetAll = () => {
        const currentMeta = getState().meta || null;
        const eff = resetStoredPrefs(currentMeta);
        memInput.value = String(eff.advisorMemWarnPct);
        storageInput.value = String(eff.advisorStorageWarnPct);
        snapDaysInput.value = String(eff.advisorSnapshotAgeDays);
        fontSizeInput.value = String(eff.consoleFontSize);
        scrollbackInput.value = String(eff.consoleScrollback);
        copySelectInput.checked = Boolean(eff.consoleCopyOnSelect);
        setError([]);
        setDirty(false);
        recomputeAdvisorNow();
        showToast("Preferences reset to server defaults", "ok");
      };

      const statusRow = el(
        "div",
        { className: "settings-status-row" },
        el("span", {
          className: "muted",
          text: `Active profile: ${profile.brandTitle} (${profile.bindAddress})`,
        }),
        dirtyBadgeEl
      );

      bodyEl.append(
        statusRow,
        errorBannerEl,
        serverSection,
        selfTelemetrySection,
        maintenanceSection,
        advisorSection,
        consoleSection,
        appearanceSection
      );

      if (st.auth?.authenticated) {
        mcpSectionCtrl = createMcpTokensSection({ compact: true });
        bodyEl.appendChild(mcpSectionCtrl.element);
      }
    },
    actions: [
      {
        label: t("settings.resetPrefs"),
        variant: "secondary",
        onClick: (m) => {
          m._resetAll?.();
        },
      },
      {
        label: t("settings.close"),
        variant: "secondary",
        onClick: (m) => m.close(),
      },
      {
        label: t("settings.saveApply"),
        variant: "primary",
        onClick: (m) => {
          m._saveAndApply?.();
        },
      },
    ],
  });

  // Tag footer buttons with stable data attributes for accessibility & QA
  const footerBtns = modal.dialog?.querySelectorAll(".modal-footer button") || [];
  if (footerBtns[0]) footerBtns[0].dataset.settingsResetAll = "1";
  if (footerBtns[1]) footerBtns[1].dataset.settingsClose = "1";
  if (footerBtns[2]) footerBtns[2].dataset.settingsSave = "1";

  activeSettingsModal = modal;
  return modal;
}

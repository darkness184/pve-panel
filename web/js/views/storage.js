/**
 * Phase 5: Storage Content Browser, Zero-RAM Streaming Upload (progress, MB/s, ETA, cancel),
 * Download from URL (with SHA256/SHA512 checksum), CT Template Catalog (/aplinfo 1-click download),
 * Backups (vzdump Backup Now, Restore Wizard, Notes & Protected toggle, PBS File-Restore Browser).
 *
 * 100% XSS-safe pure DOM builders — ZERO innerHTML usage.
 */

import {
  apiDelete,
  apiGet,
  apiGetSwr,
  apiPost,
  apiPut,
  fetchStorageRrd,
  getCsrfToken,
  isAbortError,
  PAYLOAD_TOO_LARGE_MESSAGE,
  peekApiCache,
} from "../lib/api.js";
import { destroyRrdChart, renderRrdChart } from "../lib/charts.js";
import {
  badge,
  clear,
  el,
  errorBanner,
  formatBytes,
  formatPct,
  formatTimestamp,
  skeletonBlock,
  skeletonTable,
} from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import { PropString } from "../lib/pve-propstring.js";
import {
  getGuests,
  getNodes,
  getState,
  getStorages,
  openTaskInDrawer,
  selectResource,
} from "../lib/store.js";
import { createDataTable } from "../ui/data-table.js";
import { confirmModal, openModal, showToast } from "../ui/modal.js";
import { createStorageTreemap } from "../ui/treemap.js";

function parseContentTypes(contentStr) {
  return String(contentStr || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function supportsAny(storageItem, types) {
  const list = parseContentTypes(storageItem?.content);
  return types.some((t) => list.includes(t));
}

function isProtected(vol) {
  return vol?.protected === 1 || vol?.protected === true || vol?.protected === "1";
}

function formatEta(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const s = Math.ceil(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `${m}m ${rem}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function inferContentFromFilename(name, allowedTypes) {
  const lower = String(name || "").toLowerCase();
  if ((lower.endsWith(".iso") || lower.endsWith(".img")) && allowedTypes.includes("iso")) {
    return "iso";
  }
  if (
    (lower.endsWith(".vma") ||
      lower.endsWith(".vma.zst") ||
      lower.endsWith(".vma.gz") ||
      lower.endsWith(".vma.lzo") ||
      lower.startsWith("vzdump-")) &&
    allowedTypes.includes("backup")
  ) {
    return "backup";
  }
  if (
    (lower.endsWith(".tar.zst") ||
      lower.endsWith(".tar.gz") ||
      lower.endsWith(".tar.xz") ||
      lower.endsWith(".tgz")) &&
    allowedTypes.includes("vztmpl")
  ) {
    return "vztmpl";
  }
  return allowedTypes[0] || "iso";
}

function inferGuestTypeFromVolid(volid) {
  const lower = String(volid || "").toLowerCase();
  if (lower.includes("/ct/") || lower.includes("vzdump-lxc-") || lower.includes(".tar")) {
    return "lxc";
  }
  return "qemu";
}

function extractFilenameFromUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const seg = u.pathname.split("/").filter(Boolean).pop() || "";
    return decodeURIComponent(seg).replace(/[^a-zA-Z0-9._-]/g, "_");
  } catch {
    return "";
  }
}

function progressVariant(ratio) {
  if (ratio >= 0.85) return "err";
  if (ratio >= 0.7) return "warn";
  return "ok";
}

function renderNotesPreview(container, rawText) {
  clear(container);
  const text = String(rawText || "").trim();
  if (!text) {
    container.appendChild(el("span", { className: "muted", text: "(empty notes)" }));
    return;
  }
  for (const line of text.replace(/\r\n/g, "\n").split("\n")) {
    container.appendChild(el("div", { className: "md-para", text: line || " " }));
  }
}

/* ============================================================================
 * Stage M2 Pure Helpers: Strict OCI Reference Validator & PBS 4-State Badges
 * ============================================================================ */

const OCI_HOST_LABEL_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const OCI_REPO_SEG_RE = /^[a-z0-9]+([._-][a-z0-9]+)*$/;
const OCI_TAG_RE = /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$/;
const OCI_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const OCI_FORBIDDEN_RE = /[\s\x00-\x1f\x7f\\?#;|&$`'"()<>*!{}\[\]]/;

export function validateOciReferenceInput(raw) {
  const s = String(raw || "").trim();
  if (s.length < 2 || s.length > 255) {
    return { valid: false, error: "OCI reference must be between 2 and 255 characters." };
  }
  if (s.includes("..") || s.includes("://") || s.startsWith("/") || s.endsWith("/") || OCI_FORBIDDEN_RE.test(s)) {
    return {
      valid: false,
      error: "OCI reference contains forbidden characters, path traversal, or URL scheme.",
    };
  }
  let withoutDigest = s;
  const atIdx = s.indexOf("@");
  if (atIdx !== -1) {
    withoutDigest = s.slice(0, atIdx);
    const digest = s.slice(atIdx + 1);
    if (!OCI_DIGEST_RE.test(digest)) {
      return {
        valid: false,
        error: "Only '@sha256:<64-hex>' digests are allowed after '@' (embedded credentials are forbidden).",
      };
    }
  }
  if (!withoutDigest) {
    return { valid: false, error: "OCI repository path cannot be empty." };
  }
  const lastSlash = withoutDigest.lastIndexOf("/");
  const lastColon = withoutDigest.lastIndexOf(":");
  let repoFull = withoutDigest;
  if (lastColon > lastSlash) {
    const tag = withoutDigest.slice(lastColon + 1);
    if (!OCI_TAG_RE.test(tag)) {
      return { valid: false, error: `Invalid OCI tag '${tag}'.` };
    }
    repoFull = withoutDigest.slice(0, lastColon);
  }
  const segs = repoFull.split("/");
  if (segs.some((seg) => !seg)) {
    return { valid: false, error: "OCI reference contains an empty path segment." };
  }
  const first = segs[0];
  const isRegistry = segs.length >= 2 && (first.includes(".") || first.includes(":") || first === "localhost");
  let repoSegs = segs;
  if (isRegistry) {
    const colon = first.lastIndexOf(":");
    let host = first;
    if (colon !== -1) {
      host = first.slice(0, colon);
      const portStr = first.slice(colon + 1);
      const portNum = Number(portStr);
      if (!/^\d+$/.test(portStr) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return { valid: false, error: `Invalid OCI registry port in '${first}'.` };
      }
    }
    if (!host || host.split(".").some((lbl) => !OCI_HOST_LABEL_RE.test(lbl))) {
      return { valid: false, error: `Invalid OCI registry host '${first}'.` };
    }
    repoSegs = segs.slice(1);
  }
  if (repoSegs.length === 0 || repoSegs.length > 8) {
    return { valid: false, error: "OCI repository path must contain 1..8 segments." };
  }
  for (const seg of repoSegs) {
    if (!OCI_REPO_SEG_RE.test(seg)) {
      return { valid: false, error: `Invalid OCI repository segment '${seg}'.` };
    }
  }
  return { valid: true, reference: s, error: null };
}

/**
 * Classifies a backup archive or guest backup state into the 4 PBS protection states:
 * - "Verified"    (green, <= 7d & verification.state === "ok")
 * - "Unverified"  (amber, <= 7d & missing/failed/pending verification)
 * - "Stale > 7d"  (amber, newest backup > 7d)
 * - "Unprotected" (red,   0 backups & no matching active job)
 */
export function classifyPbsBackupState({
  newestCtime = null,
  verification = null,
  jobCovered = false,
  nowSecs = Math.floor(Date.now() / 1000),
  maxAgeDays = 7,
} = {}) {
  const ctime = Number(newestCtime);
  if (!Number.isFinite(ctime) || ctime <= 0) {
    if (jobCovered) {
      return { state: "Unverified", variant: "warn", icon: "⚠", label: t("pbs.unverified") };
    }
    return { state: "Unprotected", variant: "err", icon: "✕", label: t("pbs.unprotected") };
  }
  const ageSecs = Math.max(0, Number(nowSecs) - ctime);
  if (ageSecs > Number(maxAgeDays) * 86400) {
    return { state: "Stale > 7d", variant: "warn", icon: "⏱", label: t("pbs.stale") };
  }
  const vstate = String(verification?.state || "").trim().toLowerCase();
  if (vstate === "ok") {
    return { state: "Verified", variant: "ok", icon: "✓", label: t("pbs.verified") };
  }
  return { state: "Unverified", variant: "warn", icon: "⚠", label: t("pbs.unverified") };
}

export function renderPbsProtectionBadge(stateOrVol, opts = {}) {
  let info;
  if (typeof stateOrVol === "string") {
    const s = stateOrVol;
    info =
      s === "Verified"
        ? { state: "Verified", variant: "ok", icon: "✓", label: t("pbs.verified") }
        : s.startsWith("Stale")
          ? { state: "Stale > 7d", variant: "warn", icon: "⏱", label: t("pbs.stale") }
          : s === "Unprotected"
            ? { state: "Unprotected", variant: "err", icon: "✕", label: t("pbs.unprotected") }
            : { state: "Unverified", variant: "warn", icon: "⚠", label: t("pbs.unverified") };
  } else {
    info = classifyPbsBackupState({
      newestCtime: stateOrVol?.ctime ?? stateOrVol?.newest_ctime ?? null,
      verification: stateOrVol?.verification ?? null,
      jobCovered: Boolean(opts.jobCovered ?? stateOrVol?.job_covered),
    });
  }
  const lastVerify = stateOrVol?.verification?.last_verify;
  const titleText = lastVerify
    ? `${info.state} (last verified: ${formatTimestamp(lastVerify)})`
    : info.state;
  return el("span", {
    className: `badge badge-${info.variant}`,
    dataset: { pbsState: info.state },
    "aria-label": `Backup protection status: ${info.state}`,
    title: titleText,
    text: `${info.icon} ${info.label}`,
  });
}

export function openPullOciModal({ node, storage, onDone = null } = {}) {
  const caps = getState().meta?.capabilities;
  const supported = caps ? Boolean(caps.supports_oci_registry_pull) : true;
  let refVal = "docker.io/library/alpine:3.20";
  let filenameVal = "";

  openModal({
    title: t("oci.modalTitle"),
    subtitle: t("oci.modalSubtitle", { node, storage }),
    width: 560,
    renderBody: (bodyEl, modalRef) => {
      const errEl = el("div", { className: "notice error", hidden: true });
      if (!supported) {
        bodyEl.appendChild(
          el("div", {
            className: "notice warn",
            text: `${t("oci.requires84")} (detected ${caps?.version?.raw_version || "older"}).`,
          })
        );
      }

      const refInput = el("input", {
        type: "text",
        className: "mono",
        name: "ociReference",
        dataset: { ociRefInput: "1" },
        value: refVal,
        placeholder: "docker.io/library/alpine:3.20 or ghcr.io/org/app:latest",
        onInput: (ev) => {
          refVal = ev.target.value;
        },
      });
      const filenameInput = el("input", {
        type: "text",
        className: "mono",
        name: "ociFilename",
        placeholder: "Optional custom filename (e.g. alpine-3.20.tar.zst)",
        onInput: (ev) => {
          filenameVal = ev.target.value.trim();
        },
      });

      const pullBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        dataset: { ociPullSubmit: "1" },
        disabled: !supported,
        text: t("oci.pullAction"),
        onClick: async () => {
          errEl.hidden = true;
          const check = validateOciReferenceInput(refVal);
          if (!check.valid) {
            errEl.textContent = check.error;
            errEl.hidden = false;
            return;
          }
          pullBtn.disabled = true;
          pullBtn.textContent = "Pulling...";
          try {
            const res = await apiPost(
              `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/oci-pull`,
              {
                reference: check.reference,
                filename: filenameVal || undefined,
              }
            );
            const upid = res?.upid || res?.data?.upid;
            showToast(`Pulled OCI image ${check.reference} into ${storage}`, "ok");
            if (typeof upid === "string" && upid.startsWith("UPID:")) {
              openTaskInDrawer(upid);
            }
            if (typeof onDone === "function") onDone(res?.data || res);
            modalRef.close();
          } catch (err) {
            errEl.textContent = err.message || "OCI pull failed";
            errEl.hidden = false;
            pullBtn.disabled = !supported;
            pullBtn.textContent = t("oci.pullAction");
          }
        },
      });

      bodyEl.append(
        errEl,
        el(
          "div",
          { className: "form-stack" },
          el(
            "div",
            { className: "field" },
            el("label", { text: t("oci.refLabel") }),
            refInput,
            el("div", {
              className: "sf-help",
              text: "Supports registry/repo:tag or @sha256:<digest>. Embedded credentials and schemes are rejected.",
            })
          ),
          el("div", { className: "field" }, el("label", { text: t("oci.filenameLabel") }), filenameInput)
        ),
        el(
          "div",
          { className: "wiz-footer" },
          el("span", { className: "muted", text: "Creates a vztmpl archive ready for LXC container creation." }),
          el(
            "div",
            { className: "actions-row" },
            el("button", { type: "button", className: "btn btn-secondary", text: t("common.cancel"), onClick: () => modalRef.close() }),
            pullBtn
          )
        )
      );
    },
  });
}

/* ============================================================================
 * 1. ZERO-RAM STREAMING UPLOAD MODAL (Progress Bar, MB/s, ETA, Cancel)
 * ============================================================================ */
export function openUploadVolumeModal({ node, storage, allowedContents = null, defaultContent = null, onDone = null } = {}) {
  const storagesOnNode = getStorages().filter(
    (s) => s.node === node && supportsAny(s, ["iso", "vztmpl", "backup", "snippets"])
  );
  const activeStorageObj =
    storagesOnNode.find((s) => s.storage === storage) || storagesOnNode[0] || { storage: storage || "local", content: "iso,vztmpl,backup" };

  let selectedStorage = storage || activeStorageObj.storage;
  const computeAllowed = (stName) => {
    if (Array.isArray(allowedContents) && allowedContents.length > 0) return allowedContents;
    const obj = storagesOnNode.find((s) => s.storage === stName) || activeStorageObj;
    const list = parseContentTypes(obj.content).filter((c) =>
      ["iso", "vztmpl", "backup", "snippets"].includes(c)
    );
    return list.length > 0 ? list : ["iso"];
  };

  let allowed = computeAllowed(selectedStorage);
  let contentType = defaultContent && allowed.includes(defaultContent) ? defaultContent : allowed[0];
  let selectedFile = null;
  let checksumAlgo = "";
  let checksumVal = "";
  let activeXhr = null;
  let activeUploadId = null;
  let uploading = false;

  const modal = openModal({
    title: "Zero-RAM Streaming Upload",
    subtitle: `Stream file directly to ${node} / ${selectedStorage} without server RAM buffering`,
    width: 580,
    closeOnBackdrop: false,
    closeOnEscape: true,
    onClose: () => {
      if (activeXhr) {
        try {
          activeXhr.abort();
        } catch {
          // ignore
        }
        if (activeUploadId) {
          apiDelete(
            `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(selectedStorage)}/upload/${encodeURIComponent(activeUploadId)}`
          ).catch(() => {});
        }
        activeXhr = null;
      }
    },
    renderBody: (bodyEl, modalRef) => {
      const errBanner = el("div", { className: "notice error", hidden: true });
      const infoBanner = el("div", { className: "notice", hidden: true });

      const storageSel = el("select", {
        onChange: (ev) => {
          selectedStorage = ev.target.value;
          allowed = computeAllowed(selectedStorage);
          rebuildContentOptions();
        },
      });
      for (const s of storagesOnNode.length > 0 ? storagesOnNode : [activeStorageObj]) {
        const opt = el("option", {
          value: s.storage,
          text: `${s.storage} (${s.plugintype || "dir"} · ${s.content})`,
        });
        if (s.storage === selectedStorage) opt.selected = true;
        storageSel.appendChild(opt);
      }

      const contentSel = el("select", {
        onChange: (ev) => {
          contentType = ev.target.value;
        },
      });
      const contentLabels = {
        iso: "ISO Image (iso)",
        vztmpl: "Container Template (vztmpl)",
        backup: "VZDump Backup Archive (backup)",
        snippets: "Snippet (snippets)",
      };
      const rebuildContentOptions = () => {
        clear(contentSel);
        if (!allowed.includes(contentType)) {
          contentType = allowed[0] || "iso";
        }
        for (const c of allowed) {
          const opt = el("option", { value: c, text: contentLabels[c] || c });
          if (c === contentType) opt.selected = true;
          contentSel.appendChild(opt);
        }
      };
      rebuildContentOptions();

      const fileMetaEl = el("div", { className: "sf-help", text: "Select an ISO, CT template, or backup archive." });
      const fileInput = el("input", {
        type: "file",
        onChange: (ev) => {
          const f = ev.target.files?.[0] || null;
          selectedFile = f;
          errBanner.hidden = true;
          if (f) {
            fileMetaEl.textContent = `${f.name} — ${formatBytes(f.size)}`;
            const inferred = inferContentFromFilename(f.name, allowed);
            if (allowed.includes(inferred)) {
              contentType = inferred;
              contentSel.value = inferred;
            }
          } else {
            fileMetaEl.textContent = "Select an ISO, CT template, or backup archive.";
          }
          startBtn.disabled = !selectedFile || uploading;
        },
      });

      const algoSel = el(
        "select",
        {
          onChange: (ev) => {
            checksumAlgo = ev.target.value;
            checksumInput.disabled = !checksumAlgo || uploading;
          },
        },
        el("option", { value: "", text: "None (skip checksum)" }),
        el("option", { value: "sha256", text: "SHA-256" }),
        el("option", { value: "sha512", text: "SHA-512" }),
        el("option", { value: "sha1", text: "SHA-1" })
      );
      const checksumInput = el("input", {
        type: "text",
        className: "mono",
        disabled: true,
        placeholder: "Optional hex digest...",
        onInput: (ev) => {
          checksumVal = ev.target.value.trim();
        },
      });

      // Live progress panel
      const progressBox = el("div", { className: "upload-progress-box", hidden: true });
      const progressFill = el("div", { className: "progress-fill ok", style: { width: "0%" } });
      const pctLabel = el("strong", { className: "mono", text: "0.0%" });
      const bytesLabel = el("span", { className: "muted mono", text: "0 B / 0 B" });
      const speedLabel = el("span", { className: "badge badge-info mono", text: "0.00 MB/s" });
      const etaLabel = el("span", { className: "badge mono", text: "ETA —" });

      progressBox.append(
        el("div", { className: "upload-stats-row" }, pctLabel, bytesLabel),
        el("div", { className: "progress-track" }, progressFill),
        el("div", { className: "upload-stats-row" }, speedLabel, etaLabel)
      );

      const setControlsDisabled = (dis) => {
        storageSel.disabled = dis;
        contentSel.disabled = dis;
        fileInput.disabled = dis;
        algoSel.disabled = dis;
        checksumInput.disabled = dis || !checksumAlgo;
        startBtn.disabled = dis || !selectedFile;
        cancelUploadBtn.hidden = !dis;
        closeBtn.disabled = dis;
        modalRef.closeOnEscape = !dis;
      };

      const cancelUploadBtn = el("button", {
        type: "button",
        className: "btn btn-danger",
        text: "Cancel Upload",
        hidden: true,
        onClick: () => {
          if (activeXhr) {
            const uid = activeUploadId;
            const st = selectedStorage;
            try {
              activeXhr.abort();
            } catch {
              // ignore
            }
            activeXhr = null;
            if (uid) {
              apiDelete(
                `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(st)}/upload/${encodeURIComponent(uid)}`
              ).catch(() => {});
            }
          }
        },
      });

      const closeBtn = el("button", {
        type: "button",
        className: "btn btn-secondary",
        text: "Close",
        onClick: () => modalRef.close(),
      });

      const startBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Start Streaming Upload",
        disabled: true,
        onClick: () => {
          if (!selectedFile || uploading) return;
          errBanner.hidden = true;
          infoBanner.hidden = true;
          uploading = true;
          setControlsDisabled(true);
          progressBox.hidden = false;
          progressFill.style.width = "0%";
          pctLabel.textContent = "0.0%";
          bytesLabel.textContent = `0 B / ${formatBytes(selectedFile.size)}`;
          speedLabel.textContent = "0.00 MB/s";
          etaLabel.textContent = "ETA —";

          const uploadId = `upl-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
          activeUploadId = uploadId;
          const formData = new FormData();
          formData.append("content", contentType);
          if (checksumAlgo && checksumVal) {
            formData.append("checksum-algorithm", checksumAlgo);
            formData.append("checksum", checksumVal);
          }
          formData.append("filename", selectedFile, selectedFile.name);

          const xhr = new XMLHttpRequest();
          activeXhr = xhr;
          const startedMs = performance.now();

          xhr.open(
            "POST",
            `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(selectedStorage)}/upload?upload_id=${encodeURIComponent(uploadId)}`,
            true
          );
          xhr.withCredentials = true;
          const csrf = getCsrfToken();
          if (csrf) {
            xhr.setRequestHeader("X-Panel-CSRF", csrf);
          }

          xhr.upload.onprogress = (ev) => {
            if (!ev.lengthComputable || ev.total <= 0) return;
            const ratio = Math.min(1, ev.loaded / ev.total);
            const pct = (ratio * 100).toFixed(1);
            const elapsedSec = Math.max(0.05, (performance.now() - startedMs) / 1000);
            const bytesPerSec = ev.loaded / elapsedSec;
            const mbPerSec = bytesPerSec / (1024 * 1024);
            const remainingBytes = Math.max(0, ev.total - ev.loaded);
            const etaSec = bytesPerSec > 0 ? remainingBytes / bytesPerSec : Infinity;

            progressFill.style.width = `${pct}%`;
            pctLabel.textContent = `${pct}%`;
            bytesLabel.textContent = `${formatBytes(ev.loaded)} / ${formatBytes(ev.total)}`;
            speedLabel.textContent = `${mbPerSec.toFixed(2)} MB/s`;
            etaLabel.textContent = `ETA ${formatEta(etaSec)}`;
          };

          xhr.onload = () => {
            uploading = false;
            activeXhr = null;
            activeUploadId = null;
            let parsed = {};
            try {
              parsed = JSON.parse(xhr.responseText || "{}");
            } catch {
              parsed = {};
            }
            if (xhr.status >= 200 && xhr.status < 300) {
              progressFill.style.width = "100%";
              pctLabel.textContent = "100.0%";
              etaLabel.textContent = "Complete";
              const upid = parsed?.data;
              showToast(`Uploaded ${selectedFile.name} to ${selectedStorage}`, "ok");
              if (typeof upid === "string" && upid.startsWith("UPID:")) {
                openTaskInDrawer(upid);
              }
              if (typeof onDone === "function") onDone();
              modalRef.close();
            } else {
              setControlsDisabled(false);
              errBanner.textContent =
                xhr.status === 413
                  ? PAYLOAD_TOO_LARGE_MESSAGE
                  : parsed?.error?.message || `Upload failed (HTTP ${xhr.status})`;
              errBanner.hidden = false;
            }
          };

          xhr.onerror = () => {
            uploading = false;
            activeXhr = null;
            activeUploadId = null;
            setControlsDisabled(false);
            errBanner.textContent = "Network error interrupted streaming upload.";
            errBanner.hidden = false;
          };

          xhr.onabort = () => {
            uploading = false;
            activeXhr = null;
            activeUploadId = null;
            setControlsDisabled(false);
            infoBanner.textContent = "Upload cancelled.";
            infoBanner.hidden = false;
            etaLabel.textContent = "Cancelled";
          };

          xhr.send(formData);
        },
      });

      const formGrid = el(
        "div",
        { className: "sf-grid" },
        el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Target Storage" }), storageSel),
        el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Content Type" }), contentSel),
        el(
          "div",
          { className: "sf-field full" },
          el("label", { className: "sf-label", text: "File to Upload" }),
          fileInput,
          fileMetaEl
        ),
        el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Checksum Verification" }), algoSel),
        el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Expected Checksum (hex)" }), checksumInput)
      );

      const footerRow = el(
        "div",
        { className: "wiz-footer" },
        el("span", { className: "muted", text: "Zero-RAM stream: Axum -> reqwest pipe" }),
        el("div", { className: "actions-row" }, closeBtn, cancelUploadBtn, startBtn)
      );

      bodyEl.append(errBanner, infoBanner, formGrid, progressBox, footerRow);
    },
  });
  return modal;
}

/* ============================================================================
 * 2. DOWNLOAD FROM URL MODAL (SHA256 / SHA512 Checksum)
 * ============================================================================ */
export function openDownloadUrlModal({ node, storage, defaultContent = "iso", onDone = null } = {}) {
  const caps = getState().meta?.capabilities;
  const supported = caps ? caps.supports_download_url !== false : true;

  let urlVal = "";
  let filenameVal = "";
  let contentVal = defaultContent === "vztmpl" ? "vztmpl" : "iso";
  let algoVal = "";
  let checksumVal = "";
  let verifyCerts = true;

  openModal({
    title: "Download Image from URL",
    subtitle: `Direct upstream PVE download into ${node} / ${storage}`,
    width: 560,
    renderBody: (bodyEl, modalRef) => {
      const errBanner = el("div", { className: "notice error", hidden: true });
      if (!supported) {
        bodyEl.appendChild(
          el("div", {
            className: "notice warn",
            text: `Direct URL download requires Proxmox VE 8.2+ (detected ${caps?.version?.raw_version || "older"}).`,
          })
        );
      }

      const filenameInput = el("input", {
        type: "text",
        placeholder: "debian-12.9.0-amd64-netinst.iso",
        value: filenameVal,
        onInput: (ev) => {
          filenameVal = ev.target.value.trim();
        },
      });

      const urlInput = el("input", {
        type: "url",
        placeholder: "https://cdimage.debian.org/.../debian-12.iso",
        onInput: (ev) => {
          urlVal = ev.target.value.trim();
          const extracted = extractFilenameFromUrl(urlVal);
          if (extracted && (!filenameVal || filenameInput.dataset.auto === "1")) {
            filenameVal = extracted;
            filenameInput.value = extracted;
            filenameInput.dataset.auto = "1";
          }
        },
      });
      filenameInput.addEventListener("input", () => {
        filenameInput.dataset.auto = "0";
      });

      const contentSel = el(
        "select",
        {
          onChange: (ev) => {
            contentVal = ev.target.value;
          },
        },
        el("option", { value: "iso", text: "ISO Image (iso)", selected: contentVal === "iso" }),
        el("option", { value: "vztmpl", text: "CT Template (vztmpl)", selected: contentVal === "vztmpl" })
      );

      const checksumInput = el("input", {
        type: "text",
        className: "mono",
        disabled: true,
        placeholder: "64 hex chars (SHA256) or 128 hex chars (SHA512)",
        onInput: (ev) => {
          checksumVal = ev.target.value.trim();
        },
      });

      const algoSel = el(
        "select",
        {
          onChange: (ev) => {
            algoVal = ev.target.value;
            checksumInput.disabled = !algoVal;
          },
        },
        el("option", { value: "", text: "None" }),
        el("option", { value: "sha256", text: "SHA-256 (sha256)" }),
        el("option", { value: "sha512", text: "SHA-512 (sha512)" })
      );

      const verifyCb = el("input", {
        type: "checkbox",
        checked: true,
        onChange: (ev) => {
          verifyCerts = ev.target.checked;
        },
      });

      const submitBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Start Download",
        disabled: !supported,
        onClick: async () => {
          errBanner.hidden = true;
          if (!urlVal || !filenameVal) {
            errBanner.textContent = "URL and filename are required.";
            errBanner.hidden = false;
            return;
          }
          submitBtn.disabled = true;
          try {
            const payload = {
              url: urlVal,
              filename: filenameVal,
              content: contentVal,
              "verify-certificates": verifyCerts,
            };
            if (algoVal && checksumVal) {
              payload["checksum-algorithm"] = algoVal;
              payload.checksum = checksumVal;
            }
            const res = await apiPost(
              `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/download-url`,
              payload
            );
            showToast(`Queued URL download of ${filenameVal}`, "ok");
            if (typeof res?.data === "string" && res.data.startsWith("UPID:")) {
              openTaskInDrawer(res.data);
            }
            if (typeof onDone === "function") onDone();
            modalRef.close();
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            submitBtn.disabled = !supported;
          }
        },
      });

      bodyEl.append(
        errBanner,
        el(
          "div",
          { className: "sf-grid" },
          el("div", { className: "sf-field full" }, el("label", { className: "sf-label", text: "Source URL (http/https)" }), urlInput),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Filename" }), filenameInput),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Content Type" }), contentSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Checksum Algorithm" }), algoSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Checksum (Optional)" }), checksumInput),
          el(
            "div",
            { className: "sf-field full" },
            el("label", { className: "sf-checkbox-row" }, verifyCb, el("span", { text: "Verify upstream TLS certificates" }))
          )
        ),
        el(
          "div",
          { className: "wiz-footer" },
          el("span", { className: "muted", text: "Proxmox downloads directly on the target node." }),
          el(
            "div",
            { className: "actions-row" },
            el("button", { type: "button", className: "btn btn-secondary", text: "Cancel", onClick: () => modalRef.close() }),
            submitBtn
          )
        )
      );
    },
  });
}

/* ============================================================================
 * 3. CT TEMPLATE CATALOG MODAL (/aplinfo — 1-Click Official & TurnKey Download)
 * ============================================================================ */
export function openTemplateCatalogModal({ node, storage = null, onDone = null } = {}) {
  const effectiveNode = node || getNodes()[0]?.node || "pve-01";
  const tmplStorages = getStorages().filter(
    (s) => s.node === effectiveNode && supportsAny(s, ["vztmpl"])
  );
  let targetStorage = storage || tmplStorages[0]?.storage || "local";

  openModal({
    title: "CT Template Catalog (/aplinfo)",
    subtitle: `1-Click Official Proxmox & TurnKey Linux container templates on ${effectiveNode}`,
    width: 860,
    renderBody: (bodyEl) => {
      const statusBox = el("div", { className: "notice", text: "Loading /aplinfo template catalog..." });
      const tableHost = el("div");
      const storageSel = el("select", {
        onChange: (ev) => {
          targetStorage = ev.target.value;
          loadCatalog();
        },
      });
      for (const s of tmplStorages.length > 0 ? tmplStorages : [{ storage: targetStorage, plugintype: "dir" }]) {
        const opt = el("option", {
          value: s.storage,
          text: `${s.storage} (${s.plugintype || "dir"})`,
        });
        if (s.storage === targetStorage) opt.selected = true;
        storageSel.appendChild(opt);
      }

      const topControls = el(
        "div",
        { className: "actions-row", style: { justifyContent: "space-between", marginBottom: "10px" } },
        el("div", { className: "actions-row" }, el("span", { className: "sf-label", text: "Target Storage:" }), storageSel),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Refresh Catalog",
          onClick: () => loadCatalog(),
        })
      );

      bodyEl.append(topControls, statusBox, tableHost);

      async function loadCatalog() {
        statusBox.hidden = false;
        statusBox.className = "notice";
        statusBox.textContent = "Loading /aplinfo template catalog...";
        clear(tableHost);

        try {
          const [catResp, installedResp] = await Promise.all([
            apiGet(`/api/nodes/${encodeURIComponent(effectiveNode)}/aplinfo`),
            apiGet(
              `/api/nodes/${encodeURIComponent(effectiveNode)}/storage/${encodeURIComponent(targetStorage)}/content?content=vztmpl`
            ).catch(() => ({ data: [] })),
          ]);

          const catalog = catResp?.data || [];
          const installedSet = new Set(
            (installedResp?.data || []).map((v) => String(v.volid || "").split("/").pop())
          );
          statusBox.hidden = true;

          const dt = createDataTable({
            rows: catalog,
            rowKey: (t) => t.template,
            searchPlaceholder: "Search Debian, Ubuntu, Alpine, Rocky, Nextcloud, WordPress...",
            defaultSort: { key: "package", dir: "asc" },
            filterPills: [
              { id: "all", label: `All (${catalog.length})`, predicate: () => true },
              {
                id: "official",
                label: "Official Distros",
                predicate: (t) => t.section !== "turnkeylinux",
              },
              {
                id: "turnkey",
                label: "TurnKey Linux",
                predicate: (t) => t.section === "turnkeylinux",
              },
            ],
            columns: [
              {
                key: "source",
                label: "Source",
                render: (t) =>
                  badge(
                    t.section === "turnkeylinux" ? "TurnKey" : "Official",
                    t.section === "turnkeylinux" ? "info" : "ok"
                  ),
              },
              { key: "package", label: "Template", mono: true },
              { key: "version", label: "Version", mono: true },
              { key: "headline", label: "Description" },
              {
                key: "size",
                label: "Size",
                mono: true,
                render: (t) => (t.size ? formatBytes(t.size) : "—"),
              },
              {
                key: "actions",
                label: "Action",
                sortable: false,
                render: (t) => {
                  const isInstalled = installedSet.has(t.template);
                  const btn = el("button", {
                    type: "button",
                    className: `btn btn-sm ${isInstalled ? "btn-secondary" : "btn-primary"}`,
                    text: isInstalled ? "Downloaded ✓" : "Download",
                    onClick: async () => {
                      btn.disabled = true;
                      btn.textContent = "Downloading...";
                      try {
                        const res = await apiPost(
                          `/api/nodes/${encodeURIComponent(effectiveNode)}/aplinfo`,
                          { storage: targetStorage, template: t.template }
                        );
                        installedSet.add(t.template);
                        btn.className = "btn btn-sm btn-secondary";
                        btn.textContent = "Downloaded ✓";
                        btn.disabled = false;
                        showToast(`Downloaded ${t.template} to ${targetStorage}`, "ok");
                        if (typeof res?.data === "string" && res.data.startsWith("UPID:")) {
                          openTaskInDrawer(res.data);
                        }
                        if (typeof onDone === "function") onDone();
                      } catch (err) {
                        btn.textContent = "Download";
                        btn.disabled = false;
                        showToast(`Template download failed: ${err.message}`, "err");
                      }
                    },
                  });
                  return btn;
                },
              },
            ],
          });

          tableHost.appendChild(dt.element);
        } catch (err) {
          statusBox.className = "notice error";
          statusBox.textContent = `Failed to load /aplinfo catalog: ${err.message}`;
        }
      }

      loadCatalog();
    },
    actions: [{ label: "Done", variant: "secondary" }],
  });
}

/* ============================================================================
 * 4. VZDUMP BACKUP NOW WIZARD MODAL
 * ============================================================================ */
export function openBackupNowModal({ defaultNode = null, defaultVmid = null, defaultStorage = null, onDone = null } = {}) {
  const nodes = getNodes();
  let node = defaultNode || nodes[0]?.node || "pve-01";
  let vmid = defaultVmid ? String(defaultVmid) : "";
  let storage = defaultStorage || "";
  let mode = "snapshot";
  let compress = "zstd";
  let notesTemplate = "";
  let protectedFlag = false;

  openModal({
    title: "Backup Now (vzdump)",
    subtitle: "Create an immediate VM or Container backup archive",
    width: 560,
    renderBody: (bodyEl, modalRef) => {
      const errBanner = el("div", { className: "notice error", hidden: true });

      const nodeSel = el("select", {
        onChange: (ev) => {
          node = ev.target.value;
          populateGuests();
          populateStorages();
        },
      });
      for (const n of nodes) {
        const opt = el("option", { value: n.node, text: `${n.node} (${n.status || "online"})` });
        if (n.node === node) opt.selected = true;
        nodeSel.appendChild(opt);
      }

      const guestSel = el("select", {
        onChange: (ev) => {
          vmid = ev.target.value;
        },
      });
      const populateGuests = () => {
        clear(guestSel);
        const list = getGuests().filter((g) => g.node === node && !g.template);
        if (list.length === 0) {
          guestSel.appendChild(el("option", { value: "", text: "No guests on this node" }));
          vmid = "";
          return;
        }
        if (!vmid || !list.some((g) => String(g.vmid) === String(vmid))) {
          vmid = String(list[0].vmid);
        }
        for (const g of list) {
          const opt = el("option", {
            value: String(g.vmid),
            text: `${g.type.toUpperCase()} ${g.vmid} — ${g.name || g.id} (${g.status})`,
          });
          if (String(g.vmid) === String(vmid)) opt.selected = true;
          guestSel.appendChild(opt);
        }
      };

      const storageSel = el("select", {
        onChange: (ev) => {
          storage = ev.target.value;
        },
      });
      const populateStorages = () => {
        clear(storageSel);
        const list = getStorages().filter(
          (s) => s.node === node && supportsAny(s, ["backup"])
        );
        if (list.length === 0) {
          storageSel.appendChild(el("option", { value: "", text: "No backup storage on node" }));
          storage = "";
          return;
        }
        if (!storage || !list.some((s) => s.storage === storage)) {
          storage = list.find((s) => s.plugintype === "pbs")?.storage || list[0].storage;
        }
        for (const s of list) {
          const opt = el("option", {
            value: s.storage,
            text: `${s.storage} (${s.plugintype || "dir"}, ${formatBytes(Math.max(0, (s.maxdisk || 0) - (s.disk || 0)))} free)`,
          });
          if (s.storage === storage) opt.selected = true;
          storageSel.appendChild(opt);
        }
      };

      populateGuests();
      populateStorages();

      const modeSel = el(
        "select",
        {
          onChange: (ev) => {
            mode = ev.target.value;
          },
        },
        el("option", { value: "snapshot", text: "Snapshot (live, zero downtime)", selected: true }),
        el("option", { value: "suspend", text: "Suspend (brief pause)" }),
        el("option", { value: "stop", text: "Stop (clean shutdown)" })
      );

      const compressSel = el(
        "select",
        {
          onChange: (ev) => {
            compress = ev.target.value;
          },
        },
        el("option", { value: "zstd", text: "ZSTD (fast & high ratio)", selected: true }),
        el("option", { value: "lzo", text: "LZO (fast)" }),
        el("option", { value: "gzip", text: "GZIP (compatible)" }),
        el("option", { value: "0", text: "None (uncompressed)" })
      );

      const notesInput = el("input", {
        type: "text",
        placeholder: "Optional notes (supports {{guestname}}, {{vmid}}, {{node}})",
        onInput: (ev) => {
          notesTemplate = ev.target.value;
        },
      });

      const protCb = el("input", {
        type: "checkbox",
        checked: false,
        onChange: (ev) => {
          protectedFlag = ev.target.checked;
        },
      });

      const submitBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Start Backup",
        onClick: async () => {
          errBanner.hidden = true;
          if (!vmid || !storage) {
            errBanner.textContent = "Select a guest and target backup storage.";
            errBanner.hidden = false;
            return;
          }
          submitBtn.disabled = true;
          try {
            const res = await apiPost(`/api/nodes/${encodeURIComponent(node)}/vzdump`, {
              vmid: Number(vmid),
              storage,
              mode,
              compress,
              "notes-template": notesTemplate.trim() || undefined,
              protected: protectedFlag,
            });
            showToast(`Queued vzdump backup of ${vmid} -> ${storage}`, "ok");
            if (typeof res?.data === "string" && res.data.startsWith("UPID:")) {
              openTaskInDrawer(res.data);
            }
            if (typeof onDone === "function") onDone();
            modalRef.close();
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            submitBtn.disabled = false;
          }
        },
      });

      bodyEl.append(
        errBanner,
        el(
          "div",
          { className: "sf-grid" },
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Node" }), nodeSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Target Backup Storage" }), storageSel),
          el("div", { className: "sf-field full" }, el("label", { className: "sf-label", text: "Guest (VM / CT)" }), guestSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Backup Mode" }), modeSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Compression" }), compressSel),
          el("div", { className: "sf-field full" }, el("label", { className: "sf-label", text: "Notes Template" }), notesInput),
          el(
            "div",
            { className: "sf-field full" },
            el("label", { className: "sf-checkbox-row" }, protCb, el("span", { text: "Mark backup as Protected (prevent accidental deletion/pruning)" }))
          )
        ),
        el(
          "div",
          { className: "wiz-footer" },
          el("span", { className: "muted", text: "Runs vzdump asynchronously and streams logs to the Task Drawer." }),
          el(
            "div",
            { className: "actions-row" },
            el("button", { type: "button", className: "btn btn-secondary", text: "Cancel", onClick: () => modalRef.close() }),
            submitBtn
          )
        )
      );
    },
  });
}

/* ============================================================================
 * 5. RESTORE BACKUP WIZARD MODAL
 * ============================================================================ */
export function openRestoreBackupModal({ node, storage, volume, onDone = null } = {}) {
  const nodes = getNodes();
  const guestType = inferGuestTypeFromVolid(volume?.volid);
  const diskContent = guestType === "lxc" ? "rootdir" : "images";

  let targetNode = node || nodes[0]?.node || "pve-01";
  let targetVmid = "";
  let targetStorage = "";
  let guestName = "";
  let bwlimit = "";
  let uniqueMac = true;
  let startAfter = false;
  let forceOverwrite = false;

  openModal({
    title: `Restore ${guestType.toUpperCase()} Backup`,
    subtitle: `${volume?.volid || ""} (${formatBytes(volume?.size || 0)})`,
    width: 600,
    renderBody: (bodyEl, modalRef) => {
      const errBanner = el("div", { className: "notice error", hidden: true });
      const overwriteWarn = el("div", { className: "notice warn", hidden: true });

      const vmidInput = el("input", {
        type: "number",
        min: 100,
        max: 999999999,
        placeholder: "Loading next free VMID...",
        onInput: (ev) => {
          targetVmid = ev.target.value;
          checkCollision();
        },
      });

      const checkCollision = () => {
        const idNum = Number(targetVmid);
        const existing = getGuests().find((g) => Number(g.vmid) === idNum);
        if (existing) {
          overwriteWarn.textContent = `VMID ${idNum} (${existing.name}) already exists on ${existing.node}. Enable "Overwrite existing guest (force)" to replace it (must be stopped and unprotected).`;
          overwriteWarn.hidden = false;
        } else {
          overwriteWarn.hidden = true;
        }
      };

      apiGet("/api/cluster/nextid")
        .then((res) => {
          if (!targetVmid && res?.data?.vmid) {
            targetVmid = String(res.data.vmid);
            vmidInput.value = targetVmid;
            checkCollision();
          }
        })
        .catch(() => {});

      const nodeSel = el("select", {
        onChange: (ev) => {
          targetNode = ev.target.value;
          populateDiskStorages();
        },
      });
      for (const n of nodes) {
        const opt = el("option", { value: n.node, text: `${n.node} (${n.status || "online"})` });
        if (n.node === targetNode) opt.selected = true;
        nodeSel.appendChild(opt);
      }

      const storageSel = el("select", {
        onChange: (ev) => {
          targetStorage = ev.target.value;
        },
      });
      const populateDiskStorages = () => {
        clear(storageSel);
        storageSel.appendChild(el("option", { value: "", text: "From backup config (original)" }));
        const list = getStorages().filter(
          (s) => s.node === targetNode && supportsAny(s, [diskContent])
        );
        for (const s of list) {
          const opt = el("option", {
            value: s.storage,
            text: `${s.storage} (${s.plugintype || "dir"}, ${formatBytes(Math.max(0, (s.maxdisk || 0) - (s.disk || 0)))} free)`,
          });
          if (s.storage === targetStorage) opt.selected = true;
          storageSel.appendChild(opt);
        }
      };
      populateDiskStorages();

      const useOrigBtn = volume?.vmid
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: `Use Original (${volume.vmid})`,
            onClick: () => {
              targetVmid = String(volume.vmid);
              vmidInput.value = targetVmid;
              checkCollision();
            },
          })
        : null;

      const nameInput = el("input", {
        type: "text",
        placeholder: "Leave blank to keep archived name",
        onInput: (ev) => {
          guestName = ev.target.value.trim();
        },
      });

      const bwInput = el("input", {
        type: "number",
        min: 0,
        placeholder: "0 = unlimited (KiB/s)",
        onInput: (ev) => {
          bwlimit = ev.target.value.trim();
        },
      });

      const uniqueCb = el("input", {
        type: "checkbox",
        checked: true,
        onChange: (ev) => {
          uniqueMac = ev.target.checked;
        },
      });
      const startCb = el("input", {
        type: "checkbox",
        checked: false,
        onChange: (ev) => {
          startAfter = ev.target.checked;
        },
      });
      const forceCb = el("input", {
        type: "checkbox",
        checked: false,
        onChange: (ev) => {
          forceOverwrite = ev.target.checked;
        },
      });

      const submitBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Restore Archive",
        onClick: async () => {
          errBanner.hidden = true;
          const idNum = Number(targetVmid);
          if (!Number.isInteger(idNum) || idNum < 100) {
            errBanner.textContent = "Enter a valid target VMID (>= 100).";
            errBanner.hidden = false;
            return;
          }
          submitBtn.disabled = true;
          try {
            const payload = {
              vmid: idNum,
              archive: volume.volid,
              guest_type: guestType,
              storage: targetStorage || undefined,
              name: guestName || undefined,
              bwlimit: bwlimit ? Number(bwlimit) : undefined,
              unique: uniqueMac,
              start: startAfter,
              force: forceOverwrite,
            };
            const res = await apiPost(
              `/api/nodes/${encodeURIComponent(targetNode)}/restore`,
              payload
            );
            showToast(`Restored ${guestType.toUpperCase()} ${idNum} on ${targetNode}`, "ok");
            const upid = res?.data?.upid;
            if (typeof upid === "string" && upid.startsWith("UPID:")) {
              openTaskInDrawer(upid);
            }
            if (typeof onDone === "function") onDone();
            modalRef.close();
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            submitBtn.disabled = false;
          }
        },
      });

      bodyEl.append(
        errBanner,
        overwriteWarn,
        el(
          "div",
          { className: "sf-grid" },
          el(
            "div",
            { className: "sf-field full" },
            el("label", { className: "sf-label", text: "Source Backup Archive" }),
            el("div", { className: "mono", text: `${volume?.volid || "—"} (${storage || ""})` })
          ),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Target Node" }), nodeSel),
          el(
            "div",
            { className: "sf-field" },
            el("div", { className: "sf-label-row" }, el("label", { className: "sf-label", text: "Target VMID" }), useOrigBtn),
            vmidInput
          ),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Target Disk / Rootfs Storage" }), storageSel),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Guest Name Override (Optional)" }), nameInput),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Bandwidth Limit (KiB/s)" }), bwInput),
          el(
            "div",
            { className: "sf-field" },
            el("label", { className: "sf-checkbox-row" }, uniqueCb, el("span", { text: "Generate unique MAC addresses" })),
            el("label", { className: "sf-checkbox-row" }, startCb, el("span", { text: "Start guest after restore" })),
            el("label", { className: "sf-checkbox-row" }, forceCb, el("span", { text: "Overwrite existing guest (force)" }))
          )
        ),
        el(
          "div",
          { className: "wiz-footer" },
          el("span", { className: "muted", text: `Detected archive type: ${guestType.toUpperCase()}` }),
          el(
            "div",
            { className: "actions-row" },
            el("button", { type: "button", className: "btn btn-secondary", text: "Cancel", onClick: () => modalRef.close() }),
            submitBtn
          )
        )
      );
    },
  });
}

/* ============================================================================
 * 6. EDIT BACKUP NOTES & TOGGLE PROTECTED
 * ============================================================================ */
export async function toggleVolumeProtected(node, storage, volume, onDone = null) {
  const nextProtected = !isProtected(volume);
  try {
    await apiPut(
      `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content/${encodeURIComponent(volume.volid)}`,
      { protected: nextProtected }
    );
    showToast(
      `${volume.volid}: ${nextProtected ? "Protection enabled" : "Protection disabled"}`,
      "ok"
    );
    if (typeof onDone === "function") onDone();
  } catch (err) {
    showToast(`Failed to toggle protection: ${err.message}`, "err");
  }
}

export function openEditVolumeNotesModal({ node, storage, volume, onDone = null } = {}) {
  let notesVal = String(volume?.notes || "");
  let protVal = isProtected(volume);

  openModal({
    title: "Edit Backup Notes & Protection",
    subtitle: volume?.volid || "",
    width: 560,
    renderBody: (bodyEl, modalRef) => {
      const errBanner = el("div", { className: "notice error", hidden: true });
      const previewBox = el("div", { className: "sf-propstring-box" });
      renderNotesPreview(previewBox, notesVal);

      const textarea = el("textarea", {
        rows: 5,
        value: notesVal,
        placeholder: "Enter operator notes for this backup archive...",
        onInput: (ev) => {
          notesVal = ev.target.value;
          renderNotesPreview(previewBox, notesVal);
        },
      });

      const protCb = el("input", {
        type: "checkbox",
        checked: protVal,
        onChange: (ev) => {
          protVal = ev.target.checked;
        },
      });

      const saveBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Save Changes",
        onClick: async () => {
          errBanner.hidden = true;
          saveBtn.disabled = true;
          try {
            await apiPut(
              `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content/${encodeURIComponent(volume.volid)}`,
              { notes: notesVal, protected: protVal }
            );
            showToast("Updated backup notes & protection", "ok");
            if (typeof onDone === "function") onDone();
            modalRef.close();
          } catch (err) {
            errBanner.textContent = err.message;
            errBanner.hidden = false;
            saveBtn.disabled = false;
          }
        },
      });

      bodyEl.append(
        errBanner,
        el(
          "div",
          { className: "form-stack" },
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Notes (XSS-safe plain text)" }), textarea),
          el("div", { className: "sf-field" }, el("label", { className: "sf-label", text: "Safe Preview" }), previewBox),
          el("label", { className: "sf-checkbox-row" }, protCb, el("span", { text: "Protected (block delete & prune)" }))
        ),
        el(
          "div",
          { className: "wiz-footer" },
          el("span", { className: "muted", text: "Rendered strictly via textContent." }),
          el(
            "div",
            { className: "actions-row" },
            el("button", { type: "button", className: "btn btn-secondary", text: "Cancel", onClick: () => modalRef.close() }),
            saveBtn
          )
        )
      );
    },
  });
}

/* ============================================================================
 * 7. PBS / ARCHIVE FILE-RESTORE BROWSER MODAL
 * ============================================================================ */
export function openFileRestoreBrowserModal({ node, storage, volume } = {}) {
  let currentPath = "/";
  let selectedPaths = new Set();
  const folderCache = new Map();
  let folderAbort = null;

  openModal({
    title: "PBS File-Restore Browser",
    subtitle: `${volume?.volid || ""} (${node} / ${storage})`,
    width: 780,
    onClose: () => {
      if (folderAbort) folderAbort.abort();
      folderCache.clear();
    },
    renderBody: (bodyEl) => {
      const breadcrumbsEl = el("div", { className: "fr-breadcrumbs" });
      const statusEl = el("div", { hidden: true });
      const tableHost = el("div");
      const restoreTargetInput = el("input", {
        type: "text",
        className: "mono",
        value: "/tmp/file-restore",
        placeholder: "Target path inside guest...",
        style: { maxWidth: "220px" },
      });

      const renderBreadcrumbs = () => {
        clear(breadcrumbsEl);
        const parts = currentPath === "/" ? [] : currentPath.split("/").filter(Boolean);
        breadcrumbsEl.appendChild(
          el("button", {
            type: "button",
            className: `btn btn-sm ${parts.length === 0 ? "btn-primary" : "btn-secondary"}`,
            text: "/",
            onClick: () => loadPath("/"),
          })
        );
        let acc = "";
        for (let i = 0; i < parts.length; i++) {
          acc += `/${parts[i]}`;
          const target = acc;
          breadcrumbsEl.append(
            el("span", { className: "muted", text: "›" }),
            el("button", {
              type: "button",
              className: `btn btn-sm ${i === parts.length - 1 ? "btn-primary" : "btn-secondary"}`,
              text: parts[i],
              onClick: () => loadPath(target),
            })
          );
        }
        if (parts.length > 0) {
          const parentPath = parts.length === 1 ? "/" : `/${parts.slice(0, -1).join("/")}`;
          breadcrumbsEl.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              style: { marginLeft: "auto" },
              text: "↑ Up",
              onClick: () => loadPath(parentPath),
            })
          );
        }
      };

      const triggerDownload = (entryPath) => {
        const dlUrl = `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/file-restore/download?volume=${encodeURIComponent(volume.volid)}&path=${encodeURIComponent(entryPath)}`;
        const link = document.createElement("a");
        link.href = dlUrl;
        link.download = entryPath.split("/").pop() || "archive-file";
        document.body.appendChild(link);
        link.click();
        link.remove();
        showToast(`Downloading ${entryPath}...`, "info");
      };

      async function loadPath(nextPath, force = false) {
        currentPath = nextPath || "/";
        selectedPaths = new Set();
        renderBreadcrumbs();
        if (folderAbort) folderAbort.abort();
        folderAbort = new AbortController();
        const reqPath = currentPath;

        const renderEntries = (entries) => {
          if (reqPath !== currentPath) return;
          statusEl.hidden = true;
          clear(tableHost);

          const dt = createDataTable({
            rows: entries,
            rowKey: (e) => e.path || e.filepath || e.text,
            selectable: true,
            onSelectionChange: (keys) => {
              selectedPaths = keys;
            },
            searchPlaceholder: "Filter files in current directory...",
            emptyText: "Empty directory or unindexed archive.",
            onRowClick: (row) => {
              if (row.type === "d") {
                loadPath(row.path || `${currentPath === "/" ? "" : currentPath}/${row.text}`);
              }
            },
            toolbarActions: [
              {
                label: "Refresh Folder",
                variant: "secondary",
                onClick: () => loadPath(currentPath, true),
              },
              {
                label: "Restore Selected to Guest",
                variant: "primary",
                requiresSelection: true,
                onClick: async (sel) => {
                  const paths = sel.map(
                    (e) => e.path || `${currentPath === "/" ? "" : currentPath}/${e.text}`
                  );
                  try {
                    const res = await apiPost(
                      `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/file-restore/restore`,
                      {
                        volume: volume.volid,
                        paths,
                        target_vmid: volume.vmid || undefined,
                        target_path: restoreTargetInput.value.trim() || "/",
                      }
                    );
                    showToast(`Queued restore of ${paths.length} item(s)`, "ok");
                    if (typeof res?.data === "string" && res.data.startsWith("UPID:")) {
                      openTaskInDrawer(res.data);
                    }
                  } catch (err) {
                    showToast(`File restore failed: ${err.message}`, "err");
                  }
                },
              },
            ],
            columns: [
              {
                key: "text",
                label: "Name",
                render: (e) =>
                  el(
                    "span",
                    { className: "mono" },
                    e.type === "d" ? `📁 ${e.text}/` : `📄 ${e.text}`
                  ),
              },
              {
                key: "type",
                label: "Type",
                render: (e) => badge(e.type === "d" ? "DIR" : "FILE", e.type === "d" ? "info" : ""),
              },
              {
                key: "size",
                label: "Size",
                mono: true,
                render: (e) => (e.type === "d" ? "—" : formatBytes(e.size || 0)),
              },
              {
                key: "mtime",
                label: "Modified",
                mono: true,
                render: (e) => formatTimestamp(e.mtime),
              },
              {
                key: "actions",
                label: "Actions",
                sortable: false,
                render: (e) => {
                  const entryPath =
                    e.path || `${currentPath === "/" ? "" : currentPath}/${e.text}`;
                  const row = el("div", { className: "actions-row" });
                  if (e.type === "d") {
                    row.appendChild(
                      el("button", {
                        type: "button",
                        className: "btn btn-sm btn-secondary",
                        text: "Open",
                        onClick: () => loadPath(entryPath),
                      })
                    );
                  }
                  row.appendChild(
                    el("button", {
                      type: "button",
                      className: "btn btn-sm btn-secondary",
                      text: "Download",
                      onClick: () => triggerDownload(entryPath),
                    })
                  );
                  return row;
                },
              },
            ],
          });

          tableHost.appendChild(dt.element);
        };

        if (!force && folderCache.has(reqPath)) {
          renderEntries(folderCache.get(reqPath));
          return;
        }

        statusEl.hidden = true;
        clear(tableHost);
        tableHost.appendChild(skeletonTable({ rows: 5, cols: 5 }));

        try {
          const resp = await apiGet(
            `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/file-restore/list?volume=${encodeURIComponent(volume.volid)}&path=${encodeURIComponent(reqPath)}`,
            { signal: folderAbort.signal }
          );
          if (reqPath !== currentPath) return;
          const entries = resp?.data || [];
          folderCache.set(reqPath, entries);
          renderEntries(entries);
        } catch (err) {
          if (isAbortError(err) || reqPath !== currentPath) return;
          clear(tableHost);
          tableHost.appendChild(
            errorBanner(`File-restore browse failed: ${err.message}`, () => loadPath(reqPath, true))
          );
        }
      }

      const destRow = el(
        "div",
        { className: "actions-row", style: { justifyContent: "space-between", marginBottom: "10px" } },
        breadcrumbsEl,
        el(
          "div",
          { className: "actions-row" },
          el("span", { className: "sf-label", text: "Restore dest:" }),
          restoreTargetInput
        )
      );

      bodyEl.append(destRow, statusEl, tableHost);
      loadPath("/");
    },
    actions: [{ label: "Close", variant: "secondary" }],
  });
}

/* ============================================================================
 * 8. STORAGE HEADER ACTIONS & MAIN STORAGE WORKSPACE VIEW
 * ============================================================================ */
export function renderStorageHeaderActions(container, storageItem, { onRefresh = null } = {}) {
  clear(container);
  const canUpload = supportsAny(storageItem, ["iso", "vztmpl", "backup", "snippets"]);
  const canDownloadUrl = supportsAny(storageItem, ["iso", "vztmpl"]);
  const canTemplates = supportsAny(storageItem, ["vztmpl"]);
  const canBackup = supportsAny(storageItem, ["backup"]);

  if (canUpload) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "⬆ Upload...",
        onClick: () =>
          openUploadVolumeModal({
            node: storageItem.node,
            storage: storageItem.storage,
            onDone: onRefresh,
          }),
      })
    );
  }
  if (canDownloadUrl) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Download URL...",
        onClick: () =>
          openDownloadUrlModal({
            node: storageItem.node,
            storage: storageItem.storage,
            onDone: onRefresh,
          }),
      })
    );
  }
  if (canTemplates) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "CT Templates...",
        onClick: () =>
          openTemplateCatalogModal({
            node: storageItem.node,
            storage: storageItem.storage,
            onDone: onRefresh,
          }),
      })
    );
  }
  if (canBackup) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-secondary",
        text: "Backup Now...",
        onClick: () =>
          openBackupNowModal({
            defaultNode: storageItem.node,
            defaultStorage: storageItem.storage,
            onDone: onRefresh,
          }),
      })
    );
  }
}

async function deleteVolumes(node, storage, vols, onDone) {
  const protectedList = vols.filter((v) => isProtected(v));
  if (protectedList.length > 0) {
    showToast(
      `Cannot delete protected volume(s): ${protectedList.map((v) => v.volid).join(", ")}. Disable protection first.`,
      "warn"
    );
    return;
  }
  const ok = await confirmModal({
    title: `Delete ${vols.length} Volume(s)`,
    message: `Permanently delete ${vols.map((v) => v.volid).join(", ")} from ${storage} on ${node}?`,
    confirmLabel: "Delete",
    danger: true,
  });
  if (!ok) return;

  for (const v of vols) {
    try {
      const res = await apiDelete(
        `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content/${encodeURIComponent(v.volid)}`
      );
      showToast(`Deleted ${v.volid}`, "ok");
      if (typeof res?.data === "string" && res.data.startsWith("UPID:")) {
        openTaskInDrawer(res.data);
      }
    } catch (err) {
      showToast(`Failed to delete ${v.volid}: ${err.message}`, "err");
    }
  }
  if (typeof onDone === "function") onDone();
}

async function loadUnusedVolumeMap(storageItem, signal) {
  const map = new Map();
  if (!supportsAny(storageItem, ["images", "rootdir"])) {
    return map;
  }
  const candidates = getGuests().filter(
    (g) => g.type === "qemu" && (storageItem.shared || g.node === storageItem.node)
  );
  const prefix = `${storageItem.storage}:`;
  await Promise.all(
    candidates.map(async (g) => {
      try {
        const res = await apiGetSwr(
          `/api/nodes/${encodeURIComponent(g.node)}/guests/${g.type}/${g.vmid}/config`,
          { freshMs: 10000, signal }
        );
        const cfg = res?.data?.config || {};
        for (const [k, rawVal] of Object.entries(cfg)) {
          if (!k.startsWith("unused") || typeof rawVal !== "string") continue;
          const leading = PropString.parse(rawVal).leading();
          if (leading && leading.startsWith(prefix)) {
            map.set(leading, { vmid: g.vmid, key: k, guestName: g.name || g.id });
          }
        }
      } catch (err) {
        if (isAbortError(err)) throw err;
      }
    })
  );
  return map;
}

async function openVolumeActionsModal({ node, storage, volume, orphanInfo = null, onDone = null } = {}) {
  let meta = volume;
  try {
    const res = await apiGet(
      `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content/${encodeURIComponent(volume.volid)}`
    );
    meta = res?.data || volume;
  } catch {
    meta = volume;
  }

  const ownerGuest =
    meta?.vmid !== undefined && meta?.vmid !== null
      ? getGuests().find((g) => Number(g.vmid) === Number(meta.vmid))
      : null;

  openModal({
    title: `Volume Inspector — ${meta.volid}`,
    subtitle: `${node} / ${storage}`,
    width: 600,
    renderBody: (bodyEl, modalRef) => {
      if (orphanInfo?.isOrphan) {
        bodyEl.appendChild(
          el("div", {
            className: `notice ${orphanInfo.severity === "err" ? "error" : "warn"}`,
            text: `⚠ ${orphanInfo.label}. Review carefully before deleting to reclaim ${formatBytes(meta.size || 0)}.`,
          })
        );
      }

      const kv = el("table", { className: "kv-table" });
      for (const [k, val] of Object.entries(meta).sort(([a], [b]) => a.localeCompare(b))) {
        const display =
          k === "size" || k === "used"
            ? `${formatBytes(val)} (${val} B)`
            : k === "ctime"
              ? formatTimestamp(val)
              : typeof val === "object" && val !== null
                ? JSON.stringify(val)
                : String(val ?? "—");
        kv.appendChild(
          el(
            "tr",
            {},
            el("th", { className: "mono", text: k }),
            el("td", { className: "mono", text: display })
          )
        );
      }
      bodyEl.appendChild(kv);

      const actRow = el("div", { className: "actions-row", style: { marginTop: "12px" } });
      if (ownerGuest) {
        actRow.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: `Open ${ownerGuest.type.toUpperCase()} ${ownerGuest.vmid}`,
            onClick: () => {
              modalRef.close();
              selectResource(ownerGuest.id, "hardware");
            },
          })
        );
      }
      if (meta.content === "backup") {
        actRow.append(
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Restore...",
            onClick: () => {
              modalRef.close();
              openRestoreBackupModal({ node, storage, volume: meta, onDone });
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "File Restore...",
            onClick: () => {
              modalRef.close();
              openFileRestoreBrowserModal({ node, storage, volume: meta });
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: "Edit Notes...",
            onClick: () => {
              modalRef.close();
              openEditVolumeNotesModal({ node, storage, volume: meta, onDone });
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-secondary",
            text: isProtected(meta) ? "Disable Protection" : "Enable Protection",
            onClick: async () => {
              await toggleVolumeProtected(node, storage, meta, onDone);
              modalRef.close();
            },
          })
        );
      }
      actRow.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-danger",
          text: "Delete Volume",
          disabled: isProtected(meta),
          title: isProtected(meta) ? "Disable Protected before deleting" : "Delete volume",
          onClick: async () => {
            modalRef.close();
            await deleteVolumes(node, storage, [meta], onDone);
          },
        })
      );
      bodyEl.appendChild(actRow);
    },
    actions: [{ label: "Close", variant: "secondary" }],
  });
}

export function mountStorageView(container, initialStorageItem, tab = "content") {
  let storageItem = initialStorageItem;
  let destroyed = false;
  let refreshFn = null;

  clear(container);
  const root = el("div", { className: "form-stack" });
  container.appendChild(root);

  if (tab === "summary") {
    const types = parseContentTypes(storageItem.content);
    const usedValEl = el("div", { className: "kpi-value" });
    const usedSubEl = el("div", { className: "kpi-sub" });
    const usedFillEl = el("div", { className: "progress-fill ok", style: { width: "0%" } });
    const statusValEl = el("div", { className: "kpi-value" });
    const freeSubEl = el("div", { className: "kpi-sub" });

    const usageCard = el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "Used Space" }),
      usedValEl,
      usedSubEl,
      el("div", { className: "progress-track" }, usedFillEl)
    );

    const quickRow = el("div", { className: "actions-row" });
    quickRow.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-sm btn-primary",
        text: "Browse Content",
        onClick: () => selectResource(storageItem.id, "content"),
      })
    );
    if (supportsAny(storageItem, ["iso", "vztmpl", "backup", "snippets"])) {
      quickRow.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Upload File...",
          onClick: () =>
            openUploadVolumeModal({
              node: storageItem.node,
              storage: storageItem.storage,
              onDone: () => loadSummaryTreemap(true),
            }),
        })
      );
    }
    if (supportsAny(storageItem, ["vztmpl"])) {
      quickRow.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Open CT Template Catalog...",
          onClick: () =>
            openTemplateCatalogModal({
              node: storageItem.node,
              storage: storageItem.storage,
              onDone: () => loadSummaryTreemap(true),
            }),
        })
      );
    }
    if (supportsAny(storageItem, ["backup"])) {
      quickRow.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-sm btn-secondary",
          text: "Backup Now (vzdump)...",
          onClick: () =>
            openBackupNowModal({
              defaultNode: storageItem.node,
              defaultStorage: storageItem.storage,
              onDone: () => loadSummaryTreemap(true),
            }),
        })
      );
    }

    // U2: Storage Capacity Squarified Treemap host
    const treemapHost = el("div");
    let treemapApi = null;
    let summaryAbort = null;
    let latestVolumes = [];
    let latestUnusedMap = new Map();

    // U7: Synced Storage RRD Telemetry card
    let activeRrdTf = "1H";
    let rrdAbort = null;
    let rrdRaf = null;
    const tfGroup = el("div", { className: "actions-row" });
    const rrdNote = el("span", { className: "muted mono", text: "" });
    const usedCanvas = el("canvas");
    const utilCanvas = el("canvas");
    const storageSyncGroup = `storage-rrd-${storageItem.node}-${storageItem.storage}`;
    const rrdCard = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", {
            className: "card-title",
            text: `Storage ${storageItem.storage} RRD Telemetry`,
          }),
          rrdNote
        ),
        tfGroup
      ),
      el(
        "div",
        { className: "charts-grid" },
        el("div", { className: "chart-canvas-wrap" }, usedCanvas),
        el("div", { className: "chart-canvas-wrap" }, utilCanvas)
      )
    );

    root.append(
      el(
        "div",
        { className: "kpi-grid" },
        el(
          "div",
          { className: "kpi-card" },
          el("div", { className: "kpi-label", text: "Storage Pool" }),
          el("div", { className: "kpi-value mono", text: storageItem.storage }),
          el("div", {
            className: "kpi-sub",
            text: `Plugin: ${storageItem.plugintype || "dir"} · Node: ${storageItem.node}`,
          })
        ),
        usageCard,
        el(
          "div",
          { className: "kpi-card" },
          el("div", { className: "kpi-label", text: "Scope & Content" }),
          el("div", { className: "kpi-value", text: storageItem.shared ? "Shared" : "Local" }),
          el("div", { className: "pill-row", style: { marginTop: "6px" } }, ...types.map((t) => badge(t, "info")))
        ),
        el(
          "div",
          { className: "kpi-card" },
          el("div", { className: "kpi-label", text: "Status" }),
          statusValEl,
          freeSubEl
        )
      ),
      el(
        "div",
        { className: "card" },
        el("div", { className: "card-header" }, el("h3", { className: "card-title", text: "Storage Quick Actions" })),
        quickRow
      ),
      treemapHost,
      rrdCard
    );

    const syncSummary = () => {
      const ratio = storageItem.maxdisk ? storageItem.disk / storageItem.maxdisk : 0;
      const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
      const usedText = formatBytes(storageItem.disk);
      const subText = `Total: ${formatBytes(storageItem.maxdisk)} (${formatPct(ratio)})`;
      const fillCls = `progress-fill ${progressVariant(ratio)}`;
      const stText = storageItem.status || "available";
      const freeText = `Free: ${formatBytes(Math.max(0, (storageItem.maxdisk || 0) - (storageItem.disk || 0)))}`;

      if (usedValEl.textContent !== usedText) usedValEl.textContent = usedText;
      if (usedSubEl.textContent !== subText) usedSubEl.textContent = subText;
      if (usedFillEl.style.width !== `${pct}%`) usedFillEl.style.width = `${pct}%`;
      if (usedFillEl.className !== fillCls) usedFillEl.className = fillCls;
      if (statusValEl.textContent !== stText) statusValEl.textContent = stText;
      if (freeSubEl.textContent !== freeText) freeSubEl.textContent = freeText;
      if (treemapApi) {
        treemapApi.update({
          storageItem,
          guests: getGuests(),
        });
      }
    };

    const mountOrUpdateTreemap = (vols, unusedMap) => {
      if (destroyed) return;
      latestVolumes = vols;
      latestUnusedMap = unusedMap;
      if (!treemapApi) {
        clear(treemapHost);
        treemapApi = createStorageTreemap({
          storageItem,
          volumes: vols,
          guests: getGuests(),
          unusedVolidsByVmid: unusedMap,
          onSelectVolume: (vol, orphanInfo) =>
            openVolumeActionsModal({
              node: storageItem.node,
              storage: storageItem.storage,
              volume: vol,
              orphanInfo,
              onDone: () => loadSummaryTreemap(true),
            }),
          onSelectFreeSpace: () => selectResource(storageItem.id, "content"),
        });
        treemapHost.appendChild(treemapApi.element);
      } else {
        treemapApi.update({
          storageItem,
          volumes: vols,
          guests: getGuests(),
          unusedVolidsByVmid: unusedMap,
        });
      }
    };

    async function loadSummaryTreemap(force = false) {
      if (destroyed) return;
      if (summaryAbort) summaryAbort.abort();
      summaryAbort = new AbortController();
      const url = `/api/nodes/${encodeURIComponent(storageItem.node)}/storage/${encodeURIComponent(storageItem.storage)}/content`;
      if (!treemapApi && !peekApiCache(url).hit) {
        clear(treemapHost);
        treemapHost.appendChild(skeletonBlock({ lines: 4 }));
      }
      try {
        const [contentResp, unusedMap] = await Promise.all([
          apiGetSwr(url, {
            freshMs: 4000,
            force,
            signal: summaryAbort.signal,
            onRevalidate: (fresh) => mountOrUpdateTreemap(fresh?.data || [], latestUnusedMap),
          }),
          loadUnusedVolumeMap(storageItem, summaryAbort.signal),
        ]);
        mountOrUpdateTreemap(contentResp?.data || [], unusedMap);
      } catch (err) {
        if (isAbortError(err) || destroyed) return;
        clear(treemapHost);
        treemapHost.appendChild(
          errorBanner(`Failed to load storage treemap: ${err.message}`, () => loadSummaryTreemap(true))
        );
      }
    }

    async function loadStorageRrd(tf, force = false) {
      activeRrdTf = tf;
      if (rrdAbort) rrdAbort.abort();
      rrdAbort = new AbortController();
      clear(tfGroup);
      for (const item of ["1H", "24H", "7D", "30D", "1Y"]) {
        tfGroup.appendChild(
          el("button", {
            type: "button",
            className: `btn btn-sm ${tf === item ? "btn-primary" : "btn-secondary"}`,
            text: item,
            onClick: () => loadStorageRrd(item, false),
          })
        );
      }
      const drawSeries = (resp) => {
        if (destroyed) return;
        const series = resp?.data || [];
        rrdNote.textContent = resp?.pve_timeframe ? `(PVE tf=${resp.pve_timeframe})` : "";
        if (rrdRaf !== null) {
          cancelAnimationFrame(rrdRaf);
          rrdRaf = null;
        }
        rrdRaf = requestAnimationFrame(() => {
          rrdRaf = null;
          if (destroyed) return;
          renderRrdChart(
            usedCanvas,
            series,
            [
              { key: "used", label: "Used Space" },
              { key: "total", label: "Total Capacity" },
            ],
            { unit: "bytes", syncGroup: storageSyncGroup }
          );
          renderRrdChart(
            utilCanvas,
            series,
            [
              {
                key: "util",
                label: "Utilization",
                transform: (pt) => (Number(pt.total) > 0 ? (Number(pt.used) || 0) / Number(pt.total) : 0),
              },
            ],
            { unit: "pct", syncGroup: storageSyncGroup }
          );
        });
      };
      try {
        const resp = await fetchStorageRrd(storageItem.node, storageItem.storage, tf, {
          force,
          signal: rrdAbort.signal,
          onRevalidate: drawSeries,
        });
        drawSeries(resp);
      } catch (err) {
        if (isAbortError(err) || destroyed) return;
        rrdNote.textContent = `RRD error: ${err.message}`;
      }
    }

    syncSummary();
    loadSummaryTreemap(false);
    loadStorageRrd(activeRrdTf, false);

    return {
      update(nextItem) {
        storageItem = nextItem;
        syncSummary();
      },
      refresh() {
        syncSummary();
        loadSummaryTreemap(true);
        loadStorageRrd(activeRrdTf, true);
      },
      destroy() {
        destroyed = true;
        if (rrdRaf !== null) {
          cancelAnimationFrame(rrdRaf);
          rrdRaf = null;
        }
        destroyRrdChart(usedCanvas);
        destroyRrdChart(utilCanvas);
        if (summaryAbort) summaryAbort.abort();
        if (rrdAbort) rrdAbort.abort();
        if (treemapApi) treemapApi.destroy();
      },
    };
  }

  // Content / Templates / Backups browser
  const fixedContent = tab === "templates" ? "vztmpl" : tab === "backups" ? "backup" : null;
  const notice = el("div", { hidden: true });
  const contentTreemapHost = !fixedContent ? el("div") : null;
  const tableHost = el("div");
  if (contentTreemapHost) {
    root.append(notice, contentTreemapHost, tableHost);
  } else {
    root.append(notice, tableHost);
  }

  let contentAbort = null;
  let contentTableApi = null;
  let contentTreemapApi = null;
  let contentUnusedMap = new Map();

  async function loadContent(force = false) {
    if (destroyed) return;
    if (contentAbort) contentAbort.abort();
    contentAbort = new AbortController();

    const q = fixedContent ? `?content=${encodeURIComponent(fixedContent)}` : "";
    const url = `/api/nodes/${encodeURIComponent(storageItem.node)}/storage/${encodeURIComponent(storageItem.storage)}/content${q}`;

    if (!contentTableApi && !peekApiCache(url).hit) {
      clear(tableHost);
      tableHost.appendChild(skeletonTable({ rows: 5, cols: 6 }));
    }

    const syncContentTreemap = (items, unusedMap) => {
      if (destroyed || !contentTreemapHost) return;
      if (unusedMap) contentUnusedMap = unusedMap;
      if (!contentTreemapApi) {
        clear(contentTreemapHost);
        contentTreemapApi = createStorageTreemap({
          storageItem,
          volumes: items,
          guests: getGuests(),
          unusedVolidsByVmid: contentUnusedMap,
          title: `Volumes Capacity Map (${storageItem.storage})`,
          compact: true,
          onSelectVolume: (vol, orphanInfo) =>
            openVolumeActionsModal({
              node: storageItem.node,
              storage: storageItem.storage,
              volume: vol,
              orphanInfo,
              onDone: () => loadContent(true),
            }),
        });
        contentTreemapHost.appendChild(contentTreemapApi.element);
      } else {
        contentTreemapApi.update({
          storageItem,
          volumes: items,
          guests: getGuests(),
          unusedVolidsByVmid: contentUnusedMap,
        });
      }
    };

    const applyItems = (items, unusedMap = null) => {
      if (destroyed) return;
      notice.hidden = true;
      syncContentTreemap(items, unusedMap);
      if (contentTableApi) {
        contentTableApi.setRows(items);
        return;
      }
      clear(tableHost);

      const pills = [];
      if (!fixedContent) {
        pills.push({ id: "all", label: "All", predicate: () => true });
        if (supportsAny(storageItem, ["iso"]) || items.some((i) => i.content === "iso")) {
          pills.push({ id: "iso", label: "ISOs", predicate: (i) => i.content === "iso" });
        }
        if (supportsAny(storageItem, ["vztmpl"]) || items.some((i) => i.content === "vztmpl")) {
          pills.push({ id: "vztmpl", label: "CT Templates", predicate: (i) => i.content === "vztmpl" });
        }
        if (supportsAny(storageItem, ["backup"]) || items.some((i) => i.content === "backup")) {
          pills.push({ id: "backup", label: "Backups", predicate: (i) => i.content === "backup" });
        }
        if (
          supportsAny(storageItem, ["images", "rootdir"]) ||
          items.some((i) => i.content === "images" || i.content === "rootdir")
        ) {
          pills.push({
            id: "disks",
            label: "VM / CT Disks",
            predicate: (i) => i.content === "images" || i.content === "rootdir",
          });
        }
      }

      const toolbarActions = [
        {
          label: "Refresh",
          variant: "secondary",
          onClick: () => loadContent(true),
        },
      ];

      if (supportsAny(storageItem, ["iso", "vztmpl", "backup", "snippets"])) {
        toolbarActions.push({
          label: "Upload...",
          variant: "primary",
          onClick: () =>
            openUploadVolumeModal({
              node: storageItem.node,
              storage: storageItem.storage,
              defaultContent: fixedContent || undefined,
              onDone: () => loadContent(true),
            }),
        });
      }
      if (supportsAny(storageItem, ["iso", "vztmpl"]) && fixedContent !== "backup") {
        toolbarActions.push({
          label: "Download URL...",
          variant: "secondary",
          onClick: () =>
            openDownloadUrlModal({
              node: storageItem.node,
              storage: storageItem.storage,
              defaultContent: fixedContent || "iso",
              onDone: () => loadContent(true),
            }),
        });
      }
      if (supportsAny(storageItem, ["vztmpl"]) && fixedContent !== "backup") {
        const caps = getState().meta?.capabilities;
        const ociSupported = caps ? Boolean(caps.supports_oci_registry_pull) : true;
        toolbarActions.push(
          {
            label: "Template Catalog...",
            variant: "secondary",
            onClick: () =>
              openTemplateCatalogModal({
                node: storageItem.node,
                storage: storageItem.storage,
                onDone: () => loadContent(true),
              }),
          },
          {
            label: t("oci.pullBtn"),
            variant: "secondary",
            isDisabled: () => !ociSupported,
            onClick: () =>
              openPullOciModal({
                node: storageItem.node,
                storage: storageItem.storage,
                onDone: () => loadContent(true),
              }),
          }
        );
      }
      if (supportsAny(storageItem, ["backup"]) && fixedContent !== "vztmpl") {
        toolbarActions.push(
          {
            label: "Backup Now...",
            variant: "secondary",
            onClick: () =>
              openBackupNowModal({
                defaultNode: storageItem.node,
                defaultStorage: storageItem.storage,
                onDone: () => loadContent(true),
              }),
          },
          {
            label: t("pbs.verifyBtn"),
            variant: "secondary",
            onClick: async () => {
              try {
                const res = await apiPost(
                  `/api/nodes/${encodeURIComponent(storageItem.node)}/storage/${encodeURIComponent(storageItem.storage)}/verify`,
                  {}
                );
                const upid = res?.upid || res?.data;
                showToast(`PBS verification started on ${storageItem.storage}`, "ok");
                if (typeof upid === "string" && upid.startsWith("UPID:")) {
                  openTaskInDrawer(upid);
                }
                loadContent(true);
              } catch (err) {
                showToast(`Verify failed: ${err.message}`, "err");
              }
            },
          },
          {
            label: "Restore...",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1 || sel[0].content !== "backup",
            onClick: (sel) => {
              if (sel[0]) {
                openRestoreBackupModal({
                  node: storageItem.node,
                  storage: storageItem.storage,
                  volume: sel[0],
                  onDone: () => loadContent(true),
                });
              }
            },
          },
          {
            label: "File Restore...",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1 || sel[0].content !== "backup",
            onClick: (sel) => {
              if (sel[0]) {
                openFileRestoreBrowserModal({
                  node: storageItem.node,
                  storage: storageItem.storage,
                  volume: sel[0],
                });
              }
            },
          },
          {
            label: "Edit Notes...",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1 || sel[0].content !== "backup",
            onClick: (sel) => {
              if (sel[0]) {
                openEditVolumeNotesModal({
                  node: storageItem.node,
                  storage: storageItem.storage,
                  volume: sel[0],
                  onDone: () => loadContent(true),
                });
              }
            },
          }
        );
      }

      toolbarActions.push({
        label: "Delete",
        variant: "danger",
        requiresSelection: true,
        isDisabled: (sel) => sel.length === 0 || sel.some((v) => isProtected(v)),
        onClick: (sel) => deleteVolumes(storageItem.node, storageItem.storage, sel, () => loadContent(true)),
      });

      const columns = [
        { key: "volid", label: "Volume ID", mono: true },
        { key: "content", label: "Type", render: (v) => badge(v.content || "—") },
        { key: "format", label: "Format", mono: true },
        {
          key: "vmid",
          label: "Guest",
          mono: true,
          render: (v) => (v.vmid ? String(v.vmid) : "—"),
        },
        {
          key: "size",
          label: "Size",
          mono: true,
          sortValue: (v) => Number(v.size) || 0,
          render: (v) => formatBytes(v.size || 0),
        },
        {
          key: "ctime",
          label: "Created",
          mono: true,
          sortValue: (v) => Number(v.ctime) || 0,
          render: (v) => formatTimestamp(v.ctime),
        },
      ];

      if (supportsAny(storageItem, ["backup"]) || items.some((i) => i.content === "backup")) {
        columns.push(
          {
            key: "verification",
            label: "Verification",
            sortValue: (v) => String(v.verification?.state || ""),
            render: (v) => (v.content === "backup" ? renderPbsProtectionBadge(v) : "—"),
          },
          {
            key: "protected",
            label: "Protected",
            sortValue: (v) => (isProtected(v) ? 1 : 0),
            render: (v) => {
              if (v.content !== "backup") return "—";
              const prot = isProtected(v);
              return el("button", {
                type: "button",
                className: `btn btn-sm ${prot ? "btn-primary" : "btn-secondary"}`,
                text: prot ? "🛡 Protected" : "Unprotected",
                title: "Click to toggle backup protection",
                onClick: () =>
                  toggleVolumeProtected(storageItem.node, storageItem.storage, v, () => loadContent(true)),
              });
            },
          },
          {
            key: "notes",
            label: "Notes",
            render: (v) =>
              v.notes
                ? el("span", { text: String(v.notes) })
                : el("span", { className: "muted", text: "—" }),
          }
        );
      }

      columns.push({
        key: "row_actions",
        label: "Actions",
        sortable: false,
        render: (v) => {
          const row = el("div", { className: "actions-row" });
          row.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-sm btn-secondary",
              text: "Details",
              onClick: async () => {
                try {
                  const res = await apiGet(
                    `/api/nodes/${encodeURIComponent(storageItem.node)}/storage/${encodeURIComponent(storageItem.storage)}/content/${encodeURIComponent(v.volid)}`
                  );
                  const meta = res?.data || v;
                  openModal({
                    title: `Volume Details — ${v.volid}`,
                    subtitle: `${storageItem.node} / ${storageItem.storage}`,
                    width: 560,
                    renderBody: (bodyEl) => {
                      const kv = el("table", { className: "kv-table" });
                      for (const [k, val] of Object.entries(meta).sort(([a], [b]) => a.localeCompare(b))) {
                        const display =
                          k === "size" || k === "used"
                            ? `${formatBytes(val)} (${val} B)`
                            : k === "ctime"
                              ? formatTimestamp(val)
                              : String(val ?? "—");
                        kv.appendChild(
                          el("tr", {}, el("th", { className: "mono", text: k }), el("td", { className: "mono", text: display }))
                        );
                      }
                      bodyEl.appendChild(kv);
                    },
                    actions: [{ label: "Close", variant: "secondary" }],
                  });
                } catch (err) {
                  showToast(`Failed to load volume details: ${err.message}`, "err");
                }
              },
            })
          );
          if (v.content === "backup") {
            row.append(
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: t("pbs.verifyArchive"),
                onClick: async () => {
                  try {
                    const res = await apiPost(
                      `/api/nodes/${encodeURIComponent(storageItem.node)}/storage/${encodeURIComponent(storageItem.storage)}/verify`,
                      { volid: v.volid }
                    );
                    const upid = res?.upid || res?.data;
                    showToast(`Verified ${v.volid}`, "ok");
                    if (typeof upid === "string" && upid.startsWith("UPID:")) {
                      openTaskInDrawer(upid);
                    }
                    loadContent(true);
                  } catch (err) {
                    showToast(`Verify failed: ${err.message}`, "err");
                  }
                },
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "Restore",
                onClick: () =>
                  openRestoreBackupModal({
                    node: storageItem.node,
                    storage: storageItem.storage,
                    volume: v,
                    onDone: () => loadContent(true),
                  }),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "Files",
                onClick: () =>
                  openFileRestoreBrowserModal({
                    node: storageItem.node,
                    storage: storageItem.storage,
                    volume: v,
                  }),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-secondary",
                text: "Notes",
                onClick: () =>
                  openEditVolumeNotesModal({
                    node: storageItem.node,
                    storage: storageItem.storage,
                    volume: v,
                    onDone: () => loadContent(true),
                  }),
              })
            );
          }
          row.appendChild(
            el("button", {
              type: "button",
              className: "btn btn-sm btn-danger",
              text: "Delete",
              disabled: isProtected(v),
              title: isProtected(v) ? "Disable Protected before deleting" : "Delete volume",
              onClick: () => deleteVolumes(storageItem.node, storageItem.storage, [v], () => loadContent(true)),
            })
          );
          return row;
        },
      });

      contentTableApi = createDataTable({
        rows: items,
        rowKey: (v) => v.volid,
        selectable: true,
        searchPlaceholder: "Search volume ID, notes, VMID, format...",
        defaultSort: { key: "ctime", dir: "desc" },
        filterPills: pills,
        toolbarActions,
        columns,
        emptyText: `No ${fixedContent || "volumes"} found in ${storageItem.storage}.`,
      });

      tableHost.appendChild(contentTableApi.element);
    };

    try {
      const [resp, unusedMap] = await Promise.all([
        apiGetSwr(url, {
          freshMs: 4000,
          force,
          signal: contentAbort.signal,
          onRevalidate: (fresh) => applyItems(fresh?.data || []),
        }),
        contentTreemapHost ? loadUnusedVolumeMap(storageItem, contentAbort.signal) : Promise.resolve(null),
      ]);
      applyItems(resp?.data || [], unusedMap);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      contentTableApi = null;
      clear(tableHost);
      tableHost.appendChild(
        errorBanner(`Failed to load storage content: ${err.message}`, () => loadContent(true))
      );
    }
  }

  refreshFn = () => loadContent(true);
  loadContent(false);

  return {
    update(nextItem) {
      storageItem = nextItem;
      if (contentTreemapApi) {
        contentTreemapApi.update({ storageItem, guests: getGuests() });
      }
    },
    refresh() {
      if (refreshFn) refreshFn();
    },
    destroy() {
      destroyed = true;
      if (contentAbort) contentAbort.abort();
      if (contentTreemapApi) contentTreemapApi.destroy();
    },
  };
}

/* ============================================================================
 * 9. GUEST BACKUP TAB (for QEMU VM & LXC Container Workspace)
 * ============================================================================ */
export function mountGuestBackupsTab(container, initialGuest) {
  let guest = initialGuest;
  let destroyed = false;
  let abortCtrl = null;
  let dtApi = null;

  const root = el("div", { className: "form-stack" });
  const statusBanner = el("div", { className: "card", dataset: { guestPbsStatus: "1" }, hidden: true });
  const host = el("div");
  root.append(statusBanner, host);
  container.appendChild(root);

  function renderGuestStatusBanner(allBackups) {
    clear(statusBanner);
    const newest = allBackups
      .slice()
      .sort((a, b) => (Number(b.ctime) || 0) - (Number(a.ctime) || 0))[0];
    statusBanner.hidden = false;
    statusBanner.appendChild(
      el(
        "div",
        { className: "card-header" },
        el(
          "div",
          { className: "actions-row" },
          el("h3", { className: "card-title", text: "Backup Protection Status" }),
          newest
            ? renderPbsProtectionBadge(newest)
            : renderPbsProtectionBadge("Unprotected")
        ),
        el("span", {
          className: "muted mono",
          text: newest
            ? `Latest: ${formatTimestamp(newest.ctime)} (${allBackups.length} archive${allBackups.length === 1 ? "" : "s"})`
            : "0 backup archives found",
        })
      )
    );
  }

  async function refresh(force = false) {
    if (destroyed) return;
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();

    const backupStorages = getStorages().filter(
      (s) => s.node === guest.node && supportsAny(s, ["backup"])
    );
    if (!dtApi) {
      clear(host);
      host.appendChild(skeletonTable({ rows: 4, cols: 7 }));
    }

    try {
      const responses = await Promise.all(
        backupStorages.map((st) =>
          apiGetSwr(
            `/api/nodes/${encodeURIComponent(guest.node)}/storage/${encodeURIComponent(st.storage)}/content?content=backup&vmid=${guest.vmid}`,
            { freshMs: 4000, force, signal: abortCtrl.signal }
          )
            .then((res) => (res?.data || []).map((item) => ({ ...item, _storage: st.storage })))
            .catch((err) => {
              if (isAbortError(err)) throw err;
              return [];
            })
        )
      );
      if (destroyed) return;
      const allBackups = responses.flat();
      renderGuestStatusBanner(allBackups);

      if (dtApi) {
        dtApi.setRows(allBackups);
        return;
      }

      clear(host);
      dtApi = createDataTable({
        rows: allBackups,
        rowKey: (v) => v.volid,
        selectable: true,
        searchPlaceholder: "Filter guest backups by archive or notes...",
        defaultSort: { key: "ctime", dir: "desc" },
        emptyText: `No backups found for ${guest.type.toUpperCase()} ${guest.vmid}. Click "Backup Now" to create one.`,
        toolbarActions: [
          { label: "Refresh", variant: "secondary", onClick: () => refresh(true) },
          {
            label: "Backup Now...",
            variant: "primary",
            onClick: () =>
              openBackupNowModal({
                defaultNode: guest.node,
                defaultVmid: guest.vmid,
                onDone: () => refresh(true),
              }),
          },
          {
            label: "Restore...",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => {
              if (sel[0]) {
                openRestoreBackupModal({
                  node: guest.node,
                  storage: sel[0]._storage,
                  volume: sel[0],
                  onDone: () => refresh(true),
                });
              }
            },
          },
          {
            label: "File Restore...",
            variant: "secondary",
            requiresSelection: true,
            isDisabled: (sel) => sel.length !== 1,
            onClick: (sel) => {
              if (sel[0]) {
                openFileRestoreBrowserModal({
                  node: guest.node,
                  storage: sel[0]._storage,
                  volume: sel[0],
                });
              }
            },
          },
        ],
        columns: [
          { key: "volid", label: "Archive", mono: true },
          { key: "_storage", label: "Storage", mono: true },
          { key: "format", label: "Format", mono: true },
          {
            key: "size",
            label: "Size",
            mono: true,
            render: (v) => formatBytes(v.size || 0),
          },
          {
            key: "ctime",
            label: "Created",
            mono: true,
            render: (v) => formatTimestamp(v.ctime),
          },
          {
            key: "verification",
            label: "Verification",
            render: (v) => renderPbsProtectionBadge(v),
          },
          {
            key: "protected",
            label: "Protected",
            render: (v) => {
              const prot = isProtected(v);
              return el("button", {
                type: "button",
                className: `btn btn-sm ${prot ? "btn-primary" : "btn-secondary"}`,
                text: prot ? "🛡 Protected" : "Unprotected",
                onClick: () => toggleVolumeProtected(guest.node, v._storage, v, () => refresh(true)),
              });
            },
          },
          {
            key: "notes",
            label: "Notes",
            render: (v) =>
              v.notes
                ? el("span", { text: String(v.notes) })
                : el("span", { className: "muted", text: "—" }),
          },
          {
            key: "actions",
            label: "Actions",
            sortable: false,
            render: (v) =>
              el(
                "div",
                { className: "actions-row" },
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: "Notes",
                  onClick: () =>
                    openEditVolumeNotesModal({
                      node: guest.node,
                      storage: v._storage,
                      volume: v,
                      onDone: () => refresh(true),
                    }),
                }),
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-secondary",
                  text: "Files",
                  onClick: () =>
                    openFileRestoreBrowserModal({
                      node: guest.node,
                      storage: v._storage,
                      volume: v,
                    }),
                }),
                el("button", {
                  type: "button",
                  className: "btn btn-sm btn-danger",
                  text: "Delete",
                  disabled: isProtected(v),
                  onClick: () => deleteVolumes(guest.node, v._storage, [v], () => refresh(true)),
                })
              ),
          },
        ],
      });

      host.appendChild(dtApi.element);
    } catch (err) {
      if (isAbortError(err) || destroyed) return;
      dtApi = null;
      clear(host);
      host.appendChild(errorBanner(`Failed to load guest backups: ${err.message}`, () => refresh(true)));
    }
  }

  refresh(false);
  return {
    update(nextGuest) {
      guest = nextGuest;
    },
    destroy() {
      destroyed = true;
      if (abortCtrl) abortCtrl.abort();
    },
  };
}

/**
 * Fetch wrapper for pve-panel API & Smart PVE Proxy routes.
 * Automatically injects X-Panel-CSRF on all non-GET/HEAD requests,
 * supports AbortSignal cancellation, and integrates SWR read caching
 * with automatic invalidation on mutations.
 */

import { getCacheStats, invalidateCache, peekCache, swrFetch } from "./cache.js";

let csrfToken = null;
let activeClusterId = null;
let onUnauthorizedCallback = null;
let onTicketRequiredCallback = null;
let onMutateResponseCallback = null;

export const PAYLOAD_TOO_LARGE_MESSAGE =
  "HTTP 413 Payload Too Large: this upload was blocked before reaching pve-panel. Cloudflare's proxy caps uploads at 100 MB; use the built-in Download from URL feature for larger ISO or CT template files.";

export class ApiError extends Error {
  constructor(message, status, code = "API_ERROR", details = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function isAbortError(err) {
  return Boolean(err && (err.name === "AbortError" || err.code === 20));
}

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function getCsrfToken() {
  return csrfToken;
}

export function setActiveClusterId(clusterId) {
  activeClusterId = clusterId ? String(clusterId).trim() || null : null;
}

export function getActiveClusterId() {
  return activeClusterId;
}

export function setApiErrorHooks({ onUnauthorized, onTicketRequired } = {}) {
  onUnauthorizedCallback = onUnauthorized || null;
  onTicketRequiredCallback = onTicketRequired || null;
}

export function setApiMutationHook(fn) {
  onMutateResponseCallback = typeof fn === "function" ? fn : null;
}

export function extractUpidsFromPayload(payload) {
  const found = [];
  const pushIfUpid = (val) => {
    if (typeof val === "string" && val.startsWith("UPID:") && !found.includes(val)) {
      found.push(val);
    }
  };
  if (!payload) return found;
  if (typeof payload === "string") {
    pushIfUpid(payload);
    return found;
  }
  if (typeof payload !== "object") return found;

  pushIfUpid(payload.upid);
  if (Array.isArray(payload.upids)) {
    for (const u of payload.upids) pushIfUpid(u);
  }
  const data = payload.data;
  if (typeof data === "string") {
    pushIfUpid(data);
  } else if (data && typeof data === "object") {
    pushIfUpid(data.upid);
    if (Array.isArray(data.upids)) {
      for (const u of data.upids) pushIfUpid(u);
    }
    if (Array.isArray(data.results)) {
      for (const r of data.results) pushIfUpid(r?.upid);
    }
  }
  return found;
}

function notifyMutationHook(res) {
  if (!onMutateResponseCallback) return;
  try {
    onMutateResponseCallback(res);
  } catch {
    // isolate hook errors
  }
}

export async function apiRequest(url, options = {}) {
  const { clusterId, suppressAuthHooks = false, ...fetchOptions } = options;
  const method = (fetchOptions.method || "GET").toUpperCase();
  const headers = new Headers(fetchOptions.headers || {});
  let body = fetchOptions.body;

  if (
    body !== undefined &&
    body !== null &&
    typeof body === "object" &&
    !(body instanceof FormData) &&
    !(body instanceof Blob)
  ) {
    if (!headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    body = JSON.stringify(body);
  }

  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-Panel-CSRF", csrfToken);
  }

  const effectiveClusterId = clusterId !== undefined ? clusterId : activeClusterId;
  const isCrossCluster = Boolean(
    effectiveClusterId && activeClusterId && effectiveClusterId !== activeClusterId
  );
  const isFleetRegistryPath = url === "/api/clusters" || url.startsWith("/api/clusters/");
  if (
    effectiveClusterId &&
    !headers.has("X-Cluster-Id") &&
    (clusterId !== undefined || !isFleetRegistryPath)
  ) {
    headers.set("X-Cluster-Id", String(effectiveClusterId));
  }

  const resp = await fetch(url, {
    ...fetchOptions,
    method,
    headers,
    body,
    credentials: "same-origin",
  });

  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const errObj = payload?.error || {};
    const retryAfterHeaderRaw = resp.headers?.get?.("Retry-After");
    const retryAfterHeader =
      retryAfterHeaderRaw !== null && retryAfterHeaderRaw !== undefined
        ? Number.parseInt(String(retryAfterHeaderRaw).trim(), 10)
        : NaN;
    let details = errObj.details ?? null;
    if (Number.isFinite(retryAfterHeader) && retryAfterHeader > 0) {
      if (details && typeof details === "object" && !Array.isArray(details)) {
        if (!Number.isFinite(Number(details.retry_after_secs))) {
          details = { ...details, retry_after_secs: retryAfterHeader };
        }
      } else if (details === null) {
        details = { retry_after_secs: retryAfterHeader };
      }
    }
    const isPayloadTooLarge = resp.status === 413;
    const err = new ApiError(
      isPayloadTooLarge ? PAYLOAD_TOO_LARGE_MESSAGE : errObj.message || `Request failed (${resp.status})`,
      resp.status,
      isPayloadTooLarge ? "PAYLOAD_TOO_LARGE" : errObj.code || "HTTP_ERROR",
      details
    );
    if (
      resp.status === 401 &&
      err.code === "UNAUTHORIZED" &&
      !suppressAuthHooks &&
      !isCrossCluster &&
      onUnauthorizedCallback &&
      !url.startsWith("/api/auth/")
    ) {
      onUnauthorizedCallback(err);
    } else if (
      resp.status === 428 &&
      !suppressAuthHooks &&
      !isCrossCluster &&
      onTicketRequiredCallback
    ) {
      onTicketRequiredCallback(err);
    }
    throw err;
  }
  return payload;
}

export function apiGet(url, options = {}) {
  return apiRequest(url, { ...options, method: "GET" });
}

export function apiGetSwr(
  url,
  {
    freshMs = 2500,
    staleMs = 60000,
    force = false,
    signal = null,
    onRevalidate = null,
    clusterId = undefined,
  } = {}
) {
  const scopeId = clusterId !== undefined ? clusterId || "default" : activeClusterId || "default";
  const cacheKey = `${scopeId}::${url}`;
  return swrFetch(
    cacheKey,
    (sig) => {
      const opts = {};
      if (sig) opts.signal = sig;
      if (clusterId !== undefined) opts.clusterId = clusterId;
      return apiGet(url, opts);
    },
    {
      freshMs,
      staleMs,
      force,
      signal,
      onRevalidate,
    }
  );
}

export function peekApiCache(url, opts = {}) {
  const scopeId =
    opts.clusterId !== undefined ? opts.clusterId || "default" : activeClusterId || "default";
  return peekCache(`${scopeId}::${url}`, opts);
}

export async function apiPost(url, body, options = {}) {
  const res = await apiRequest(url, { ...options, method: "POST", body });
  invalidateCache();
  notifyMutationHook(res);
  return res;
}

export async function apiPut(url, body, options = {}) {
  const res = await apiRequest(url, { ...options, method: "PUT", body });
  invalidateCache();
  notifyMutationHook(res);
  return res;
}

export async function apiDelete(url, options = {}) {
  const res = await apiRequest(url, { ...options, method: "DELETE" });
  invalidateCache();
  notifyMutationHook(res);
  return res;
}

function normalizePvePath(path) {
  const trimmed = String(path || "").replace(/^\/+/, "");
  return `/api/pve/${trimmed}`;
}

export async function pveGet(path, options = {}) {
  const res = await apiGet(normalizePvePath(path), options);
  return res.data;
}

export async function pvePost(path, body, options = {}) {
  const res = await apiPost(normalizePvePath(path), body, options);
  return res.data;
}

export async function pvePut(path, body, options = {}) {
  const res = await apiPut(normalizePvePath(path), body, options);
  return res.data;
}

export async function pveDelete(path, options = {}) {
  const res = await apiDelete(normalizePvePath(path), options);
  return res.data;
}

export async function fetchTaskLog(node, upid, start = 0, limit = 500, options = {}) {
  const encNode = encodeURIComponent(node);
  const encUpid = encodeURIComponent(upid);
  const res = await apiGet(
    `/api/nodes/${encNode}/tasks/${encUpid}/log?start=${start}&limit=${limit}`,
    options
  );
  return res.data || [];
}

export async function fetchTaskStatus(node, upid, options = {}) {
  const encNode = encodeURIComponent(node);
  const encUpid = encodeURIComponent(upid);
  const res = await apiGet(`/api/nodes/${encNode}/tasks/${encUpid}/status`, options);
  return res.data || null;
}

export async function stopTask(node, upid) {
  const encNode = encodeURIComponent(node);
  const encUpid = encodeURIComponent(upid);
  const res = await apiDelete(`/api/nodes/${encNode}/tasks/${encUpid}`);
  return res.data;
}

export async function fetchNodeRrd(node, timeframe = "1H", options = {}) {
  const encNode = encodeURIComponent(node);
  const encTf = encodeURIComponent(timeframe);
  return apiGetSwr(`/api/rrd/nodes/${encNode}?timeframe=${encTf}`, {
    freshMs: 4000,
    staleMs: 60000,
    force: Boolean(options.force),
    signal: options.signal || null,
    onRevalidate: options.onRevalidate || null,
  });
}

export async function fetchGuestRrd(guestType, node, vmid, timeframe = "1H", options = {}) {
  const encNode = encodeURIComponent(node);
  const encTf = encodeURIComponent(timeframe);
  return apiGetSwr(`/api/rrd/guests/${guestType}/${encNode}/${vmid}?timeframe=${encTf}`, {
    freshMs: 4000,
    staleMs: 60000,
    force: Boolean(options.force),
    signal: options.signal || null,
    onRevalidate: options.onRevalidate || null,
  });
}

export async function fetchStorageRrd(node, storage, timeframe = "1H", options = {}) {
  const encNode = encodeURIComponent(node);
  const encStorage = encodeURIComponent(storage);
  const encTf = encodeURIComponent(timeframe);
  return apiGetSwr(`/api/rrd/storage/${encNode}/${encStorage}?timeframe=${encTf}`, {
    freshMs: 4000,
    staleMs: 60000,
    force: Boolean(options.force),
    signal: options.signal || null,
    onRevalidate: options.onRevalidate || null,
  });
}

export { getCacheStats, invalidateCache };

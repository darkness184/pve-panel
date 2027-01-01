/**
 * Stage 10: Pure-JS Stale-While-Revalidate (SWR) & In-Flight Request Deduplication Cache.
 * Prevents tab-switch refetch storms, supports AbortSignal, and guards against
 * pre-mutation stale responses via monotonic epoch invalidation.
 */

const entryMap = new Map(); // key -> { data, updatedAt }
const inFlightMap = new Map(); // key -> { promise, epoch }
let cacheEpoch = 0;

const stats = {
  hits: 0,
  staleHits: 0,
  misses: 0,
  deduped: 0,
  revalidations: 0,
  invalidations: 0,
};

function makeAbortError() {
  if (typeof DOMException !== "undefined") {
    return new DOMException("The operation was aborted.", "AbortError");
  }
  const err = new Error("The operation was aborted.");
  err.name = "AbortError";
  return err;
}

/**
 * Synchronously inspects cache freshness for a key without triggering a fetch.
 */
export function peekCache(key, { freshMs = 2500, staleMs = 60000 } = {}) {
  const entry = entryMap.get(key);
  if (!entry) {
    return { hit: false, fresh: false, stale: false, data: undefined };
  }
  const age = Date.now() - entry.updatedAt;
  if (age <= freshMs) {
    return { hit: true, fresh: true, stale: false, data: entry.data };
  }
  if (age <= staleMs) {
    return { hit: true, fresh: false, stale: true, data: entry.data };
  }
  entryMap.delete(key);
  return { hit: false, fresh: false, stale: false, data: undefined };
}

function runNetworkFetch(key, fetcher, signal) {
  const epochAtStart = cacheEpoch;
  const canShare = !signal;

  if (canShare) {
    const existing = inFlightMap.get(key);
    if (existing && existing.epoch === epochAtStart) {
      stats.deduped += 1;
      return existing.promise;
    }
  }

  const p = Promise.resolve()
    .then(() => fetcher(signal || undefined))
    .then((data) => {
      if (epochAtStart === cacheEpoch) {
        entryMap.set(key, { data, updatedAt: Date.now() });
      }
      return data;
    })
    .finally(() => {
      const cur = inFlightMap.get(key);
      if (cur && cur.promise === p) {
        inFlightMap.delete(key);
      }
    });

  if (canShare) {
    inFlightMap.set(key, { promise: p, epoch: epochAtStart });
  }
  return p;
}

/**
 * Stale-While-Revalidate fetch wrapper with single-flight deduplication and AbortSignal support.
 */
export async function swrFetch(
  key,
  fetcher,
  { freshMs = 2500, staleMs = 60000, force = false, signal = null, onRevalidate = null } = {}
) {
  if (signal?.aborted) {
    throw makeAbortError();
  }

  if (!force) {
    const peek = peekCache(key, { freshMs, staleMs });
    if (peek.fresh) {
      stats.hits += 1;
      return peek.data;
    }
    if (peek.stale) {
      stats.staleHits += 1;
      const epochAtStart = cacheEpoch;
      stats.revalidations += 1;
      // Background revalidation (single-flight when no custom signal or isolated per caller signal)
      runNetworkFetch(key, fetcher, signal)
        .then((freshData) => {
          if (signal?.aborted || epochAtStart !== cacheEpoch) {
            return;
          }
          if (typeof onRevalidate === "function") {
            onRevalidate(freshData);
          }
        })
        .catch(() => {
          // Background revalidation errors are silent because caller already has stale data
        });
      return peek.data;
    }
  }

  stats.misses += 1;
  return runNetworkFetch(key, fetcher, signal);
}

/**
 * Invalidates cached entries (all entries when prefix is empty, or keys matching prefix).
 * Bumps cacheEpoch so in-flight pre-mutation GETs cannot re-populate stale data.
 */
export function invalidateCache(prefix = "") {
  cacheEpoch += 1;
  stats.invalidations += 1;
  if (!prefix) {
    entryMap.clear();
    inFlightMap.clear();
    return;
  }
  for (const k of entryMap.keys()) {
    if (k.startsWith(prefix)) {
      entryMap.delete(k);
    }
  }
  for (const k of inFlightMap.keys()) {
    if (k.startsWith(prefix)) {
      inFlightMap.delete(k);
    }
  }
}

export function getCacheStats() {
  return {
    ...stats,
    size: entryMap.size,
    inFlight: inFlightMap.size,
    epoch: cacheEpoch,
  };
}

export function resetCacheStats() {
  stats.hits = 0;
  stats.staleHits = 0;
  stats.misses = 0;
  stats.deduped = 0;
  stats.revalidations = 0;
  stats.invalidations = 0;
}

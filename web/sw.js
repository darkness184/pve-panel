/**
 * Wave 2 (U8): Static-only Service Worker for pve-panel.
 *
 * Security & correctness invariants:
 * - ONLY caches static shell assets under /css/*, /js/*, /vendor/*, /icons/*
 *   using Stale-While-Revalidate.
 * - STRICTLY NEVER intercepts or caches /api/*, /api2/*, /ws/*, /api/events,
 *   /sw.js, auth endpoints, cross-origin requests, or non-GET requests.
 */

const CACHE_NAME = "pve-panel-shell-v3";
const STATIC_PREFIXES = ["/css/", "/js/", "/vendor/", "/icons/"];

function isCacheableStaticRequest(request) {
  if (!request || request.method !== "GET") {
    return false;
  }
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return false;
  }
  if (url.origin !== self.location.origin) {
    return false;
  }
  const pathname = url.pathname;
  if (
    pathname === "/api" ||
    pathname.startsWith("/api/") ||
    pathname === "/api2" ||
    pathname.startsWith("/api2/") ||
    pathname === "/ws" ||
    pathname.startsWith("/ws/") ||
    pathname === "/sw.js"
  ) {
    return false;
  }
  const accept = (request.headers && request.headers.get("accept")) || "";
  if (accept.includes("text/event-stream")) {
    return false;
  }
  if (request.headers && request.headers.has("range")) {
    return false;
  }
  return STATIC_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      );
      await self.clients.claim();
    })()
  );
});

self.addEventListener("fetch", (event) => {
  if (!isCacheableStaticRequest(event.request)) {
    return;
  }

  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(event.request);

      const networkPromise = fetch(event.request)
        .then((response) => {
          if (
            response &&
            response.ok &&
            response.status === 200 &&
            response.type === "basic"
          ) {
            cache.put(event.request, response.clone()).catch(() => {});
          }
          return response;
        })
        .catch(() => null);

      if (cached) {
        event.waitUntil(networkPromise);
        return cached;
      }

      const fresh = await networkPromise;
      if (fresh) {
        return fresh;
      }
      return new Response("Offline", {
        status: 503,
        statusText: "Service Unavailable",
      });
    })()
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    (async () => {
      const clientsList = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const client of clientsList) {
        if ("focus" in client) {
          await client.focus();
          return;
        }
      }
      if (self.clients.openWindow) {
        await self.clients.openWindow("/");
      }
    })()
  );
});

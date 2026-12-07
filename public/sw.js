/* heyJo Service Worker — Caches static shell only, NEVER caches /api/ responses */
const CACHE_NAME = "heyjournal-v9";
const SHELL_ASSETS = [
  "/",
  "/index.html",
  "/styles.css?v=9",
  "/theme-boot.js?v=9",
  "/app.js?v=9",
  "/crypto.js?v=9",
  "/quiz-engine.js?v=9",
  "/charts.js?v=9",
  "/theme-engine.js?v=9",
  "/export.js?v=9",
  "/print-summary.js?v=9",
  "/icon.svg?v=9",
  "/icon-192.png?v=9",
  "/icon-512.png?v=9",
  "/manifest.json?v=9"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET") return;
  // Never cache API endpoints or auth responses
  if (url.pathname.startsWith("/api/")) return;

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res && res.status === 200 && url.origin === self.location.origin) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});

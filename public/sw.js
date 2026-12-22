// 联网时总是取最新页面，断网时用缓存；不缓存任何 /api/ 数据
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || u.pathname.startsWith("/api/")) return;
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const c = r.clone(); caches.open("shell-v1").then(x => x.put(e.request, c)); }
    return r;
  }).catch(() => caches.match(e.request)));
});

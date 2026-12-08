/* ibhax PWA core — appended to each app's service worker. Never caches HTML documents or API/auth calls. */
const PWA_PREFIX='iauth', PWA_VERSION=PWA_PREFIX+'-v1', PWA_OFFLINE='/offline.html';
const PWA_SKIP=["/api/", "/sso/github", "/sso/google", "/__legacy/"];                       // path prefixes that always go to the network
const PWA_STATIC=["/assets/", "/ds/", "/static/vendor/", "/icons/"];                   // path prefixes treated as cacheable static files
self.addEventListener('install',e=>e.waitUntil(caches.open(PWA_VERSION).then(c=>c.addAll([PWA_OFFLINE])).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k.startsWith(PWA_PREFIX+'-')&&k!==PWA_VERSION).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  const r=e.request; if(r.method!=='GET') return;
  const u=new URL(r.url); if(u.origin!==location.origin) return;
  if(PWA_SKIP.some(p=>u.pathname.startsWith(p))) return;
  if(r.mode==='navigate'){                      // pages: always fresh, offline page as fallback
    e.respondWith(fetch(r).catch(()=>caches.match(PWA_OFFLINE).then(x=>x||new Response('Offline',{status:503}))));
    return;
  }
  if(!PWA_STATIC.some(p=>u.pathname.startsWith(p))&&!/\.(?:js|css|woff2?|png|svg|jpe?g|webp|ico)$/.test(u.pathname)) return;
  const immutable=u.pathname.startsWith('/assets/');
  e.respondWith(caches.open(PWA_VERSION).then(async c=>{
    const hit=await c.match(r);
    if(hit&&immutable) return hit;
    const net=fetch(r).then(res=>{if(res.ok)c.put(r,res.clone());return res}).catch(()=>hit);
    return hit||net;
  }));
});

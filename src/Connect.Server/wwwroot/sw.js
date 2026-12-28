function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
const CACHE = 'tlbx-connect-shell-v85';
const WORKSPACE_ASSETS = 'tlbx-connect-workspace-assets-v1';
const ASSET_VERSION_HEADER = 'x-tlbx-asset-version';
const ASSET_IMMUTABLE_HEADER = 'x-tlbx-asset-immutable';
const DOC_PUBLIC_ORIGIN_HEADER = 'x-tlbx-doc-public-origin';
const DOC_PREVIEW_ORIGIN_HEADER = 'x-tlbx-doc-preview-origin';
const STARTUP_ASSETS = {
  '/js/login.min.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/js/terminal.min.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/js/appRefreshBootstrap.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/js/webAudioAccess.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/js/dom-capture.min.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/pdf/viewer.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/pdf/worker.js': { destination: 'script', mime: /^(?:text|application)\/javascript$/ },
  '/pdf/viewer.css': { destination: 'style', mime: /^text\/css$/ },
  '/css/app.css': { destination: 'style', mime: /^text\/css$/ },
  '/css/xterm.css': { destination: 'style', mime: /^text\/css$/ },
  '/css/boards.css': { destination: 'style', mime: /^text\/css$/ },
};
const SHELL = [
  '/',
  '/__connect/v3-crypto.js?v=2',
  '/__connect/v3-store.js?v=1',
  '/__connect/v3-security.js?v=47',
  '/__connect/qr.js?v=1',
  '/__connect/v3-bridge.js?v=52',
  '/__connect/v3-superstructure.js?v=59',
  '/__connect/timings.js?v=2',
  '/__connect/app.css',
  '/__connect/icon.svg',
  '/__connect/icon.png',
  '/__connect/tlbx-mark.svg',
  '/workspace.html',
  '/__connect/workspace.js?v=48',
  '/__connect/workspace.css?v=1',
  '/__connect/bridge.js?v=49',
  '/__connect/socket-bridge.js?v=48',
  '/manifest.webmanifest',
];
const TRUSTED_DOCUMENTS = new Set(['/', '/index.html', '/login.html', '/trust', '/trust.html', '/web-preview-popup.html', '/pdf/index.html']);
self.addEventListener('install', event => { event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL.map(path => new Request(path, { cache: 'reload' })))).then(() => self.skipWaiting())); });
self.addEventListener('activate', event => { event.waitUntil(Promise.all([self.clients.claim(), caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('tlbx-connect-shell-') && key !== CACHE).map(key => caches.delete(key))))])); });
function connectionFromUrl(value) {
  try { const url = new URL(value); if (url.origin !== self.location.origin) return null; const match = /^\/remote\/([A-Za-z0-9_-]{16,128})(?:\/|$)/.exec(url.pathname); if (match) return match[1]; if (url.pathname === '/workspace.html') return url.searchParams.get('connectionId'); } catch {}
  return null;
}
const brokerLookups = new Map();
function findBroker(connectionId) {
  let pending = brokerLookups.get(connectionId);
  if (!pending) {
    pending = self.clients.matchAll({ type: 'window', includeUncontrolled: false }).then(clients =>
      clients.find(client => {
        const url = new URL(client.url);
        return url.origin === self.location.origin && url.pathname === '/workspace.html' && url.searchParams.get('connectionId') === connectionId;
      })).finally(() => brokerLookups.delete(connectionId));
    brokerLookups.set(connectionId, pending);
  }
  return pending;
}
function startupAsset(request, path, client, connectionId, broker) {
  const separator = path.indexOf('?');
  if (separator < 0) return null;
  const pathname = path.slice(0, separator);
  const query = path.slice(separator);
  let version = /^\?v=([a-f0-9]{12})$/.exec(query)?.[1];
  let asset = Object.hasOwn(STARTUP_ASSETS, pathname) ? STARTUP_ASSETS[pathname] : null;
  if (!asset && /^\/fonts\/[A-Za-z0-9._-]+\.woff2$/.test(pathname)) asset = { destination: 'font', mime: /^font\/woff2$/ };
  else if (!asset && /^\/fonts\/[A-Za-z0-9._-]+\.woff$/.test(pathname)) asset = { destination: 'font', mime: /^font\/woff$/ };
  else if (!asset && /^\/locales\/[a-z]{2}\.json$/.test(pathname)) asset = { destination: '', mime: /^application\/json$/ };
  else if (!asset && /^\/js\/office\/[A-Za-z0-9._-]+\.js$/.test(pathname)) asset = { destination: 'script', mime: /^(?:text|application)\/javascript$/ };
  else if (!asset && /^\/img\/[A-Za-z0-9._/-]+\.svg$/.test(pathname)) asset = { destination: 'image', mime: /^image\/svg\+xml$/ };
  else if (!asset && /^\/img\/[A-Za-z0-9._/-]+\.(?:webp|png)$/.test(pathname)) asset = { destination: 'image', mime: /^image\/(?:webp|png)$/ };
  else if (!asset && pathname === '/api/settings/background-image') {
    const bgMatch = /^\?v=(\d+)(?:&encoding=\d+)?$/.exec(query);
    if (bgMatch) {
      version = bgMatch[1];
      asset = { destination: 'image', mime: /^image\/(?:webp|png|jpeg|avif)$/, versionedImage: true };
    }
  }
  if (!version || !asset || request.method !== 'GET' || (asset.destination && request.destination !== asset.destination && !(pathname === '/api/settings/background-image' && request.destination === '')) ||
      ['range', 'if-range', 'if-match', 'if-none-match', 'if-modified-since', 'if-unmodified-since'].some(name => request.headers.has(name))) return null;
  const clientPath = client && new URL(client.url);
  const root = `/remote/${connectionId}/`;
  if (clientPath?.origin !== self.location.origin || (clientPath.pathname !== root && clientPath.pathname !== root + 'index.html')) return null;
  const deviceId = new URL(broker.url).searchParams.get('deviceId');
  if (!/^[a-f0-9]{32}$/.test(deviceId || '')) return null;
  // A single slot per asset and host. The fingerprint comes from the freshly loaded native document.
  return { key: `${self.location.origin}/__connect/workspace-assets/${deviceId}${pathname}`, version, mime: asset.mime, versionedImage: asset.versionedImage === true };
}
function isAssetValidator(value) {
  return /^(?:W\/)?"[\x21\x23-\x7e]{1,128}"$/.test(value || '');
}
self.addEventListener('message', event => {
  if (event.data?.type !== 'connect-register' || event.ports.length !== 1 || !event.source?.url) return;
  event.waitUntil((async () => {
    const url = new URL(event.source.url), match = /^\/remote\/([A-Za-z0-9_-]{16,128})(\/.*)?$/.exec(url.pathname);
    if (url.origin !== self.location.origin || !match || match[1] !== event.data.connectionId || !TRUSTED_DOCUMENTS.has(match[2] || '/')) return;
    const broker = await findBroker(match[1]);
    broker?.postMessage({ type:'connect-register',connectionId:match[1],documentUrl:url.href }, [event.ports[0]]);
  })());
});
let cachedConfig = null;
async function getConfig() {
  if (cachedConfig) return cachedConfig;
  const cache = await caches.open(CACHE).catch(() => null);
  const hit = cache ? await cache.match('/api/config').catch(() => null) : null;
  const refresh = fetch('/api/config', { signal: AbortSignal.timeout(10000) }).then(async r => {
    if (!r.ok) return null;
    const clone = r.clone();
    const cfg = await r.json();
    cachedConfig = cfg;
    cache?.put('/api/config', clone).catch(() => {});
    return cfg;
  }).catch(() => null);
  if (hit) {
    try {
      cachedConfig = await hit.json();
      void refresh;
      return cachedConfig;
    } catch {}
  }
  return refresh;
}
function buildWorkspaceHtmlResponse(rawBytes, baseHeaders, connectionId, deviceId, publicOrigin, previewOrigin) {
  const resultHeaders = new Headers(baseHeaders);
  resultHeaders.delete('content-security-policy');
  resultHeaders.delete('content-security-policy-report-only');
  resultHeaders.delete('x-frame-options');
  resultHeaders.delete(DOC_PUBLIC_ORIGIN_HEADER);
  resultHeaders.delete(DOC_PREVIEW_ORIGIN_HEADER);
  resultHeaders.set('Cache-Control', 'no-store');
  resultHeaders.set('Referrer-Policy', 'no-referrer');
  resultHeaders.set('X-Content-Type-Options', 'nosniff');
  let html = new TextDecoder().decode(rawBytes);
  html = html.replace(/<link\b[^>]*\brel\s*=\s*["']manifest["'][^>]*>/gi, '');
  const script = `<script referrerpolicy="no-referrer" src="/__connect/socket-bridge.js?v=48"></script><script referrerpolicy="no-referrer" src="/__connect/bridge.js?v=49" data-connection="${connectionId}" data-device="${deviceId}" data-preview-origin="${previewOrigin}"></script>`;
  html = /<head\b[^>]*>/i.test(html) ? html.replace(/<head\b[^>]*>/i, match => match + script) : script + html;
  const data = new TextEncoder().encode(html);
  resultHeaders.set('Content-Security-Policy', `default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https: wss:; frame-src 'self' blob: ${previewOrigin}; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'self' ${publicOrigin}`);
  return new Response(data, { status: 200, headers: resultHeaders });
}
async function swrShellFetch(event, request) {
  const cache = await caches.open(CACHE).catch(() => null);
  const url = new URL(request.url);
  const key = request.mode === 'navigate'
    ? new Request(new URL(url.pathname === '/workspace.html' || url.pathname === '/preview.html' ? url.pathname : '/', self.location.origin))
    : request;
  const hit = cache ? await cache.match(key).catch(() => null) : null;
  // The workspace creates the outer sandbox. A stale copy would keep its old
  // restrictions for the entire session, even after the preview has updated.
  const workspace = request.mode === 'navigate' && url.pathname === '/workspace.html';
  const revalidate = fetch(new Request(request.mode === 'navigate' ? key : request, {
    cache: 'no-cache', signal: workspace && hit ? AbortSignal.timeout(2500) : undefined,
  })).then(response => {
    if (response.ok && cache) cache.put(key, response.clone()).catch(() => {});
    return response;
  });
  if (hit) {
    if (workspace) return revalidate.then(response => response.ok ? response : hit, () => hit);
    event.waitUntil(revalidate.catch(() => {}));
    return hit;
  }
  return revalidate.catch(err => { throw err; });
}
async function remoteFetch(event) {
  const request = event.request, url = new URL(request.url);
  const clientId = event.clientId || event.replacesClientId;
  const client = clientId ? await self.clients.get(clientId) : null;
  const sourceConnection = connectionFromUrl(client?.url) || connectionFromUrl(request.referrer);
  const pathMatch = /^\/remote\/([A-Za-z0-9_-]{16,128})(\/.*)?$/.exec(url.pathname);
  const connectionId = pathMatch?.[1] || sourceConnection;
  if (!connectionId) return swrShellFetch(event, request);
  if (sourceConnection && sourceConnection !== connectionId) return new Response('Workspace boundary violation', { status: 403 });
  const broker = await findBroker(connectionId);
  if (!broker) return new Response('Arbeitsplatz nicht verbunden. Öffne den Rechner erneut in Link.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  if (request.mode === 'navigate' && !pathMatch) return Response.redirect(`${self.location.origin}/remote/${connectionId}${url.pathname}${url.search}`, 302);
  const path = `${pathMatch ? pathMatch[2] || '/' : url.pathname}${url.search}`;
  const asset = startupAsset(request, path, client, connectionId, broker);
  let assetCache, cachedAsset;
  if (asset) {
    try {
      assetCache = await caches.open(WORKSPACE_ASSETS);
      const hit = await assetCache.match(asset.key);
      if (hit?.headers.get(ASSET_VERSION_HEADER) === asset.version && (asset.versionedImage || isAssetValidator(hit.headers.get('etag')))) {
        // Content-hashed immutable assets (?v=<12-hex>) and version-stamped background images (?v=<ticks>)
        // never change for the same version: serve directly from Cache API with zero tunnel roundtrips.
        if (hit.headers.get(ASSET_IMMUTABLE_HEADER) === '1' || asset.versionedImage) {
          const hitHeaders = new Headers(hit.headers);
          hitHeaders.delete(ASSET_VERSION_HEADER);
          hitHeaders.delete(ASSET_IMMUTABLE_HEADER);
          return new Response(hit.body, { status: 200, headers: hitHeaders });
        }
        cachedAsset = hit;
      }
    } catch { /* The live tunnel remains available when browser storage fails. */ }
  }
  const headers = {};
  for (const [key, value] of request.headers) if (!['cookie', 'authorization', 'host', 'origin', 'referer', 'content-length', 'accept-encoding'].includes(key.toLowerCase()) && !key.toLowerCase().startsWith('sec-')) headers[key] = value;
  if (cachedAsset) headers['if-none-match'] = cachedAsset.headers.get('etag');
  if (Number(request.headers.get('content-length')) > 20 * 1024 * 1024) return new Response('Upload too large (20 MiB maximum)', { status: 413 });
  const body = ['GET', 'HEAD'].includes(request.method) ? null : await request.arrayBuffer();
  if (body && body.byteLength > 20 * 1024 * 1024) return new Response('Upload too large (20 MiB maximum)', { status: 413 });
  const documentNavigation = request.mode === 'navigate' || ['document','iframe','frame','object','embed'].includes(request.destination);
  const trustedDocument = TRUSTED_DOCUMENTS.has(path.split('?')[0]);
  const isMainShellDoc = documentNavigation && request.method === 'GET' && (path === '/' || path === '/index.html');
  const deviceId = new URL(broker.url).searchParams.get('deviceId') || '';
  const docCacheKey = isMainShellDoc && /^[a-f0-9]{32}$/.test(deviceId)
    ? `${self.location.origin}/__connect/workspace-doc/${deviceId}/index.html`
    : null;
  // Start the same-origin policy lookup while the native document is in flight.
  const configurationReady = documentNavigation && trustedDocument && request.method === 'GET'
    ? getConfig()
    : null;
  const fetchFromTunnel = (overrideHeaders) => new Promise((resolve, reject) => {
    const channel = new MessageChannel(), id = crypto.randomUUID();
    let timer = setTimeout(() => { channel.port1.close(); reject(new Error('Target request timed out')); }, httpTimeout(body, 10000));
    let streamController = null;
    let streamClosed = false;
    const resetStreamTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (streamClosed) return;
        streamClosed = true;
        try { channel.port1.postMessage({ type: 'http-cancel', id }); } catch {}
        channel.port1.close();
        try { streamController?.error(new Error('Target stream timed out')); } catch {}
      }, 35000);
    };
    channel.port1.onmessage = event => {
      const msg = event.data;
      if (msg?.id !== id) return;
      if (msg.type === 'http-head' && !streamController) {
        resetStreamTimer();
        const stream = new ReadableStream({
          start(controller) { streamController = controller; },
          cancel() {
            if (streamClosed) return;
            streamClosed = true;
            clearTimeout(timer);
            try { channel.port1.postMessage({ type: 'http-cancel', id }); } catch {}
            channel.port1.close();
          },
        });
        resolve({ status: msg.status, headers: msg.headers, stream });
        return;
      }
      if (msg.type === 'http-chunk' && streamController) {
        if (streamClosed) return;
        resetStreamTimer();
        if (msg.chunk instanceof ArrayBuffer && msg.chunk.byteLength > 0) {
          try { streamController.enqueue(new Uint8Array(msg.chunk)); } catch {}
        }
        return;
      }
      if (msg.type === 'http-end' && streamController) {
        if (streamClosed) return;
        streamClosed = true;
        clearTimeout(timer);
        channel.port1.close();
        try { streamController.close(); } catch {}
        return;
      }
      if (msg.type === 'http-error' && streamController) {
        if (streamClosed) return;
        streamClosed = true;
        clearTimeout(timer);
        channel.port1.close();
        try { streamController.error(new Error(msg.message || 'Stream error')); } catch {}
        return;
      }
      if (!['http-result', 'http-error'].includes(msg.type)) return;
      clearTimeout(timer); channel.port1.close();
      msg.type === 'http-error' ? reject(new Error(msg.message)) : resolve(msg);
    };
    broker.postMessage({ type: 'connect-fetch', connectionId, id, path, method: request.method, headers: overrideHeaders || headers, body, acceptStream }, [channel.port2, ...(body ? [body] : [])]);
  });
  const acceptStream = !documentNavigation && !asset && request.method !== 'HEAD';
  // Serve cached workspace shell (index.html) immediately so tlbx boots in parallel with WebRTC,
  // while revalidating the raw HTML in the background over the tunnel once connected.
  if (docCacheKey) {
    try {
      const docCache = await caches.open(WORKSPACE_ASSETS);
      const docHit = await docCache.match(docCacheKey);
      const pubOrigin = docHit?.headers.get(DOC_PUBLIC_ORIGIN_HEADER);
      const prevOrigin = docHit?.headers.get(DOC_PREVIEW_ORIGIN_HEADER);
      if (docHit && pubOrigin && prevOrigin) {
        const rawCached = await docHit.arrayBuffer();
        const etag = docHit.headers.get('etag');
        const revalHeaders = etag ? { ...headers, 'if-none-match': etag } : headers;
        event.waitUntil(fetchFromTunnel(revalHeaders).then(async fresh => {
          if (fresh.status === 200 && fresh.body?.byteLength > 0) {
            const h = new Headers(fresh.headers || {});
            for (const k of ['set-cookie', 'content-length', 'content-encoding', 'transfer-encoding', 'clear-site-data', 'service-worker-allowed']) h.delete(k);
            const cfg = await configurationReady;
            if (cfg && new URL(cfg.workspaceOrigin).origin === self.location.origin) {
              h.set(DOC_PUBLIC_ORIGIN_HEADER, new URL(cfg.publicOrigin).origin);
              h.set(DOC_PREVIEW_ORIGIN_HEADER, new URL(cfg.previewOrigin).origin);
              await docCache.put(docCacheKey, new Response(fresh.body, { headers: h }));
            }
          }
        }).catch(() => {}));
        return buildWorkspaceHtmlResponse(rawCached, docHit.headers, connectionId, deviceId, pubOrigin, prevOrigin);
      }
    } catch {}
  }
  const response = await fetchFromTunnel();
  // Revalidate through the authenticated host, including rebuilds that share a source fingerprint.
  if (response.status === 304 && cachedAsset) {
    const headers = new Headers(cachedAsset.headers);
    headers.delete(ASSET_VERSION_HEADER);
    headers.delete(ASSET_IMMUTABLE_HEADER);
    return new Response(cachedAsset.body, { status: 200, headers });
  }
  const resultHeaders = new Headers(response.headers || {});
  const cacheControl = (resultHeaders.get('cache-control') || '').toLowerCase().split(',').map(value => value.trim());
  const stripHeaders = response.stream
    ? ['set-cookie', 'content-encoding', 'transfer-encoding', 'clear-site-data', 'service-worker-allowed']
    : ['set-cookie', 'content-length', 'content-encoding', 'transfer-encoding', 'clear-site-data', 'service-worker-allowed'];
  for (const key of stripHeaders) resultHeaders.delete(key);
  resultHeaders.delete(ASSET_VERSION_HEADER);
  resultHeaders.delete(ASSET_IMMUTABLE_HEADER);
  resultHeaders.set('Cache-Control', asset && cacheControl.includes('immutable') ? 'private, max-age=31536000, immutable' : 'no-store');
  const redirect = resultHeaders.get('location');
  if (redirect?.startsWith('/') && !redirect.startsWith('//')) resultHeaders.set('location', `/remote/${connectionId}${redirect}`);
  if (response.stream) {
    resultHeaders.set('X-Content-Type-Options', 'nosniff');
    return new Response(request.method === 'HEAD' || [204, 205, 304].includes(response.status) ? null : response.stream, { status: response.status, headers: resultHeaders });
  }
  let data = response.body;
  const mime = resultHeaders.get('content-type')?.split(';')[0].trim().toLowerCase();
  const attachment = resultHeaders.get('content-disposition')?.toLowerCase().startsWith('attachment');
  const htmlDocument = mime === 'text/html' && documentNavigation && !attachment;
  const inertDocument = ['text/plain','text/csv','application/json','application/pdf','image/png','image/jpeg','image/gif','image/webp','image/avif','image/bmp','image/x-icon','image/vnd.microsoft.icon'].includes(mime);
  if (documentNavigation) resultHeaders.set('Referrer-Policy','no-referrer');
  resultHeaders.set('X-Content-Type-Options', 'nosniff');
  if (documentNavigation && !trustedDocument && !attachment && !inertDocument) return new Response('Dieser aktive Inhalt benötigt eine getrennte Vorschau-Origin.', { status: 403, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options':'nosniff' } });
  if (htmlDocument && data && request.method !== 'HEAD') {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(deviceId)) throw new Error('Invalid device identity');
    const configuration = await configurationReady;
    if (!configuration || new URL(configuration.workspaceOrigin).origin !== self.location.origin) throw new Error('Ungültige Arbeitsplatz-Konfiguration.');
    const publicOrigin = new URL(configuration.publicOrigin).origin;
    const previewOrigin = new URL(configuration.previewOrigin).origin;
    if (docCacheKey && response.status === 200 && data.byteLength > 0 && data.byteLength <= 2 * 1024 * 1024) {
      const cacheHeaders = new Headers(resultHeaders);
      cacheHeaders.set(DOC_PUBLIC_ORIGIN_HEADER, publicOrigin);
      cacheHeaders.set(DOC_PREVIEW_ORIGIN_HEADER, previewOrigin);
      const rawCopy = data.slice(0);
      event.waitUntil(caches.open(WORKSPACE_ASSETS).then(c => c.put(docCacheKey, new Response(rawCopy, { headers: cacheHeaders }))).catch(() => {}));
    }
    return buildWorkspaceHtmlResponse(data, resultHeaders, connectionId, deviceId, publicOrigin, previewOrigin);
  }
  const canCacheImmutableAsset = assetCache && response.status === 200 && data?.byteLength > 0 && data.byteLength <= 5 * 1024 * 1024 && asset.mime.test(mime || '') &&
      !redirect && !resultHeaders.has('content-disposition') && !resultHeaders.has('content-range') && (
        asset.versionedImage || (
          isAssetValidator(resultHeaders.get('etag')) &&
          cacheControl.includes('public') && !cacheControl.some(value => /^(?:private|no-store|no-cache)\b/.test(value)) &&
          /^(?:accept-encoding)?$/i.test(resultHeaders.get('vary') || '')
        )
      );
  if (canCacheImmutableAsset) {
    const headers = new Headers(resultHeaders);
    headers.set(ASSET_VERSION_HEADER, asset.version);
    if (cacheControl.includes('immutable') || asset.versionedImage) headers.set(ASSET_IMMUTABLE_HEADER, '1');
    event.waitUntil(assetCache.put(asset.key, new Response(data, { headers })).catch(() => {}));
  }
  return new Response(request.method === 'HEAD' || [204, 205, 304].includes(response.status) ? null : data, { status: response.status, headers: resultHeaders });
}
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname === '/api/config') {
    event.respondWith((async () => {
      const client = event.clientId ? await self.clients.get(event.clientId) : null;
      if (connectionFromUrl(client?.url) && new URL(client.url).pathname !== '/workspace.html') return remoteFetch(event);
      return swrShellFetch(event, event.request);
    })());
    return;
  }
  if (url.pathname.startsWith('/__connect/') || ['/sw.js', '/workspace.html', '/manifest.webmanifest'].includes(url.pathname)) {
    if (event.request.method === 'GET' && !['/sw.js', '/api/config'].includes(url.pathname)) event.respondWith(swrShellFetch(event, event.request));
    return;
  }
  if (url.pathname === '/' || url.pathname === '/index.html' || url.pathname.startsWith('/remote/') || connectionFromUrl(event.request.referrer) || event.clientId) {
    event.respondWith(remoteFetch(event).catch(error => new Response(error.message, { status: 502, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } })));
  }
});

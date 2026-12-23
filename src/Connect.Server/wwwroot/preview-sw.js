/* This origin can route ONLY native preview capabilities. It never carries a
   main-workspace request, cookie or privileged workspace bridge. */
function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
const CACHE = 'tlbx-preview-shell-v46';
const SHELL = ['/preview.html','/__connect/preview.js','/__connect/preview-bridge.js','/__connect/socket-bridge.js','/__connect/workspace.css'];
SHELL.push(...['preview.js', 'preview-bridge.js', 'socket-bridge.js'].map(file => '/__connect/' + file + '?v=45'));
const encoder = new TextEncoder();
let cachedConfigPromise = null;
function getPreviewConfig() {
  if (!cachedConfigPromise) {
    cachedConfigPromise = fetch('/api/config').then(r => { if (!r.ok) throw new Error('Config failed'); return r.json(); }).catch(err => { cachedConfigPromise = null; throw err; });
  }
  return cachedConfigPromise;
}
function buildHtmlInjectionHeader(resultHeaders, config, connectionId, routeKey) {
  if (new URL(config.previewOrigin).origin !== self.location.origin) throw new Error('Invalid preview origin');
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18))));
  const route = encodeURIComponent(routeKey);
  const script = `<script nonce="${nonce}" referrerpolicy="no-referrer" src="/__connect/socket-bridge.js?v=45"></script><script nonce="${nonce}" referrerpolicy="no-referrer" src="/__connect/preview-bridge.js?v=45" data-connection="${connectionId}" data-route="${route}"></script>`;
  const policy = resultHeaders.get('content-security-policy');
  const nativeSandbox = 'sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads';
  const nativeSandboxes = new Set([nativeSandbox, nativeSandbox + ' allow-top-navigation-by-user-activation']);
  const directives = policy ? policy.split(';').map(value => value.trim()).filter(value => value && !/^frame-ancestors\b/i.test(value) && !nativeSandboxes.has(value.replace(/\s+/g, ' '))) : [];
  if (policy) {
    let hasScript = false;
    for (let index = 0; index < directives.length; index++) if (/^script-src(?:-elem)?\s/i.test(directives[index])) { directives[index] += ` 'nonce-${nonce}'`; if (/^script-src\s/i.test(directives[index])) hasScript = true; }
    if (!hasScript) { const fallback = directives.find(value => /^default-src\s/i.test(value)); if (fallback) directives.push(`script-src ${fallback.replace(/^default-src\s/i,'')} 'nonce-${nonce}'`); }
  }
  directives.push(`frame-ancestors 'self' ${new URL(config.publicOrigin).origin} ${new URL(config.workspaceOrigin).origin}`);
  resultHeaders.set('Content-Security-Policy', directives.join('; '));
  return encoder.encode(script);
}
function createHeadInjectingStream(rawStream, scriptBytes) {
  const reader = rawStream.getReader();
  const dec = new TextDecoder();
  let injected = false;
  let pending = new Uint8Array(0);
  const MAX_PROBE_BYTES = 65536;
  return new ReadableStream({
    async pull(controller) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          if (!injected) {
            injected = true;
            controller.enqueue(scriptBytes);
            if (pending.byteLength > 0) controller.enqueue(pending);
            pending = new Uint8Array(0);
          }
          controller.close();
          return;
        }
        if (injected) {
          controller.enqueue(value);
          return;
        }
        const combined = new Uint8Array(pending.byteLength + value.byteLength);
        combined.set(pending, 0);
        combined.set(value, pending.byteLength);
        const probeLen = Math.min(combined.byteLength, MAX_PROBE_BYTES);
        const text = dec.decode(combined.subarray(0, probeLen), { stream: false });
        const match = /<head\b[^>]*>/i.exec(text);
        if (match) {
          const insertCharPos = match.index + match[0].length;
          const beforeBytes = encoder.encode(text.slice(0, insertCharPos));
          const afterProbeStart = beforeBytes.byteLength;
          injected = true;
          controller.enqueue(beforeBytes);
          controller.enqueue(scriptBytes);
          if (afterProbeStart < combined.byteLength) controller.enqueue(combined.subarray(afterProbeStart));
          pending = new Uint8Array(0);
          return;
        }
        if (combined.byteLength >= MAX_PROBE_BYTES) {
          injected = true;
          controller.enqueue(scriptBytes);
          controller.enqueue(combined);
          pending = new Uint8Array(0);
          return;
        }
        pending = combined;
      }
    },
    cancel(reason) { return reader.cancel(reason); }
  });
}
self.addEventListener('install', event => { event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', event => { event.waitUntil(Promise.all([self.clients.claim(), caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('tlbx-preview-shell-') && key !== CACHE).map(key => caches.delete(key))))])); });
function contextFromUrl(value) {
  try {
    const url = new URL(value); if (url.origin !== self.location.origin) return null;
    const match = /^\/p\/([A-Za-z0-9_-]{16,128})\/([^/]+)(\/.*)?$/.exec(url.pathname);
    if (match) return { connectionId: match[1], routeKey: decodeURIComponent(match[2]), path: match[3] || '/' };
    if (url.pathname === '/preview.html') return { connectionId: url.searchParams.get('connectionId'), routeKey: url.searchParams.get('routeKey') };
  } catch {}
  return null;
}
async function remoteFetch(event) {
  const request = event.request, url = new URL(request.url), clientId = event.clientId || event.replacesClientId, client = clientId ? await self.clients.get(clientId) : null;
  const source = contextFromUrl(client?.url) || contextFromUrl(request.referrer), destination = contextFromUrl(url);
  if (source && destination && (source.connectionId !== destination.connectionId || source.routeKey !== destination.routeKey)) return new Response('Preview boundary violation', { status: 403 });
  const context = source || destination;
  if (!context?.connectionId || !context.routeKey) return new Response('Preview not connected', { status: 403 });
  const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: false });
  const broker = clients.find(client => { const candidate = new URL(client.url); return candidate.pathname === '/preview.html' && candidate.searchParams.get('connectionId') === context.connectionId && candidate.searchParams.get('routeKey') === context.routeKey; });
  if (!broker) return new Response('Preview not connected', { status: 503 });
  const path = `${destination?.path || url.pathname}${url.search}`;
  if (request.mode === 'navigate' && !destination?.path) return Response.redirect(`${self.location.origin}/p/${context.connectionId}/${encodeURIComponent(context.routeKey)}${url.pathname}${url.search}`, 302);
  const headers = {};
  for (const [key,value] of request.headers) if (!['cookie','authorization','host','origin','referer','content-length','accept-encoding'].includes(key.toLowerCase()) && !key.toLowerCase().startsWith('sec-')) headers[key] = value;
  const body = ['GET','HEAD'].includes(request.method) ? null : await request.arrayBuffer();
  if (body && body.byteLength > 20 * 1024 * 1024) return new Response('Preview upload limit is 20 MiB', { status: 413 });
  const documentNavigation = request.mode === 'navigate' || ['document','iframe','frame','object','embed'].includes(request.destination);
  const response = await new Promise((resolve,reject) => {
    const channel = new MessageChannel(), id = crypto.randomUUID();
    let timer = setTimeout(() => { channel.port1.close(); reject(new Error('Preview request timed out')); }, httpTimeout(body, 20000));
    let streamController = null;
    const resetTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        channel.port1.close();
        if (streamController) { try { streamController.error(new Error('Preview stream timed out')); } catch {} }
        else reject(new Error('Preview stream timed out'));
      }, 30000);
    };
    channel.port1.onmessage = event => {
      const msg = event.data;
      if (msg.type === 'http-head') {
        resetTimer();
        const stream = new ReadableStream({
          start(controller) { streamController = controller; },
          cancel() { clearTimeout(timer); channel.port1.close(); }
        });
        resolve({ status: msg.status, headers: msg.headers, stream });
      } else if (msg.type === 'http-chunk') {
        resetTimer();
        if (streamController && msg.chunk instanceof ArrayBuffer) {
          streamController.enqueue(new Uint8Array(msg.chunk));
        }
      } else if (msg.type === 'http-end') {
        clearTimeout(timer); channel.port1.close();
        if (streamController) { try { streamController.close(); } catch {} }
      } else if (msg.type === 'http-error') {
        clearTimeout(timer); channel.port1.close();
        if (streamController) { try { streamController.error(new Error(msg.message)); } catch {} }
        else reject(new Error(msg.message));
      } else {
        clearTimeout(timer); channel.port1.close();
        resolve(msg);
      }
    };
    broker.postMessage({ type: 'preview-fetch', connectionId: context.connectionId, previewRouteKey: context.routeKey, id, path, method: request.method, headers, body }, [channel.port2, ...(body ? [body] : [])]);
  });
  const resultHeaders = new Headers(response.headers || {});
  for (const name of ['set-cookie','content-length','content-encoding','transfer-encoding','clear-site-data','service-worker-allowed']) resultHeaders.delete(name);
  resultHeaders.set('Cache-Control','no-store');
  if (documentNavigation) resultHeaders.set('Referrer-Policy','no-referrer');
  const location = resultHeaders.get('location');
  if (location?.startsWith('/') && !location.startsWith('//')) resultHeaders.set('location', `/p/${context.connectionId}/${encodeURIComponent(context.routeKey)}${location}`);
  const document = resultHeaders.get('content-type')?.toLowerCase().includes('text/html') && documentNavigation && !resultHeaders.get('content-disposition')?.toLowerCase().startsWith('attachment');
  if (response.stream) {
    if (request.method === 'HEAD' || [204,205,304].includes(response.status)) {
      return new Response(null, { status: response.status, headers: resultHeaders });
    }
    if (document) {
      const config = await getPreviewConfig();
      const scriptBytes = buildHtmlInjectionHeader(resultHeaders, config, context.connectionId, context.routeKey);
      return new Response(createHeadInjectingStream(response.stream, scriptBytes), { status: response.status, headers: resultHeaders });
    }
    return new Response(response.stream, { status: response.status, headers: resultHeaders });
  }
  let data = response.body;
  if (document && data && request.method !== 'HEAD') {
    const config = await getPreviewConfig();
    const scriptBytes = buildHtmlInjectionHeader(resultHeaders, config, context.connectionId, context.routeKey);
    const raw = new Uint8Array(data);
    const probeLen = Math.min(raw.byteLength, 65536);
    const text = new TextDecoder().decode(raw.subarray(0, probeLen));
    const match = /<head\b[^>]*>/i.exec(text);
    if (match) {
      const before = encoder.encode(text.slice(0, match.index + match[0].length));
      const merged = new Uint8Array(raw.byteLength + scriptBytes.byteLength);
      merged.set(before, 0);
      merged.set(scriptBytes, before.byteLength);
      merged.set(raw.subarray(before.byteLength), before.byteLength + scriptBytes.byteLength);
      data = merged;
    } else {
      const merged = new Uint8Array(raw.byteLength + scriptBytes.byteLength);
      merged.set(scriptBytes, 0);
      merged.set(raw, scriptBytes.byteLength);
      data = merged;
    }
  }
  return new Response(request.method === 'HEAD' || [204,205,304].includes(response.status) ? null : data, { status: response.status, headers: resultHeaders });
}
function previewFailure(request, error) {
  const url = new URL(request.url), destination = contextFromUrl(url);
  const path = (destination?.path || url.pathname).replace(/^\/webpreview\/[^/]+(?:\/_access\/[^/]+\/[^/]+)?/, '') || '/';
  const reason = String(error?.message || 'Unknown transport error').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 512);
  return new Response(`tlbx Link preview request failed.\nStage: browser-to-host tunnel\nRequest: ${request.method} ${path}\nCause: ${reason}\nThe application response was not received. Check the Link connection and retry.`, { status: 502, headers: { 'Content-Type':'text/plain; charset=utf-8', 'Cache-Control':'no-store', 'X-Tlbx-Failure-Stage':'link-preview-transport' } });
}
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url); if (url.origin !== self.location.origin) return;
  if (url.pathname === '/api/config') {
    event.respondWith((async () => { const client = event.clientId ? await self.clients.get(event.clientId) : null; return client && new URL(client.url).pathname !== '/preview.html' ? remoteFetch(event) : fetch(event.request); })()); return;
  }
  if (url.pathname.startsWith('/__connect/') || ['/preview.html','/preview-sw.js'].includes(url.pathname)) {
    if (event.request.method === 'GET' && !['/api/config','/preview-sw.js'].includes(url.pathname)) event.respondWith(fetch(new Request(event.request, { cache: 'no-cache' })).catch(() => caches.match(event.request)));
    return;
  }
  event.respondWith(remoteFetch(event).catch(error => previewFailure(event.request, error)));
});

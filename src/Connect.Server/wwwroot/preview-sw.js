/* This origin can route ONLY native preview capabilities. It never carries a
   main-workspace request, cookie or privileged workspace bridge. */
function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
const CACHE = 'tlbx-preview-shell-v43';
const SHELL = ['/preview.html','/__connect/preview.js','/__connect/preview-bridge.js','/__connect/socket-bridge.js','/__connect/workspace.css'];
SHELL.push(...['preview.js', 'preview-bridge.js', 'socket-bridge.js'].map(file => '/__connect/' + file + '?v=44'));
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
  const response = await new Promise((resolve,reject) => {
    const channel = new MessageChannel(), id = crypto.randomUUID();
    const timer = setTimeout(() => { channel.port1.close(); reject(new Error('Preview request timed out')); }, httpTimeout(body, 20000));
    channel.port1.onmessage = event => { clearTimeout(timer); channel.port1.close(); event.data.type === 'http-error' ? reject(new Error(event.data.message)) : resolve(event.data); };
    broker.postMessage({ type: 'preview-fetch', connectionId: context.connectionId, previewRouteKey: context.routeKey, id, path, method: request.method, headers, body }, [channel.port2, ...(body ? [body] : [])]);
  });
  const resultHeaders = new Headers(response.headers || {});
  for (const name of ['set-cookie','content-length','content-encoding','transfer-encoding','clear-site-data','service-worker-allowed']) resultHeaders.delete(name);
  resultHeaders.set('Cache-Control','no-store');
  const documentNavigation = request.mode === 'navigate' || ['document','iframe','frame','object','embed'].includes(request.destination);
  if (documentNavigation) resultHeaders.set('Referrer-Policy','no-referrer');
  const location = resultHeaders.get('location');
  if (location?.startsWith('/') && !location.startsWith('//')) resultHeaders.set('location', `/p/${context.connectionId}/${encodeURIComponent(context.routeKey)}${location}`);
  let data = response.body;
  const document = resultHeaders.get('content-type')?.toLowerCase().includes('text/html') && documentNavigation && !resultHeaders.get('content-disposition')?.toLowerCase().startsWith('attachment');
  if (document && data && request.method !== 'HEAD') {
    resultHeaders.set('Referrer-Policy','no-referrer');
    const config = await (await fetch('/api/config')).json();
    if (new URL(config.previewOrigin).origin !== self.location.origin) throw new Error('Invalid preview origin');
    const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18))));
    const route = encodeURIComponent(context.routeKey);
    const script = `<script nonce="${nonce}" referrerpolicy="no-referrer" src="/__connect/socket-bridge.js?v=44"></script><script nonce="${nonce}" referrerpolicy="no-referrer" src="/__connect/preview-bridge.js?v=44" data-connection="${context.connectionId}" data-route="${route}"></script>`;
    let html = new TextDecoder().decode(data); html = /<head\b[^>]*>/i.test(html) ? html.replace(/<head\b[^>]*>/i, match => match + script) : script + html;
    data = new TextEncoder().encode(html);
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
    // The application stays on the dedicated preview origin. Native SAMEORIGIN
    // remains meaningful; a native DENY policy is intentionally preserved.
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

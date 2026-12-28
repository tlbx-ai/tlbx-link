const query = new URLSearchParams(location.search), fragment = new URLSearchParams(location.hash.slice(1));
const connectionId = query.get('connectionId'), previewRouteKey = query.get('routeKey'), target = fragment.get('url');
const pending = new Map(), sockets = new Map();
let parentPort, childFrame, parentOrigin;
function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
function fail(message) { const loading = document.querySelector('#loading'); loading.hidden = false; loading.textContent = message; }
async function start() {
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(connectionId || '') || !previewRouteKey || previewRouteKey.length > 512 || window.parent === window) throw new Error('Ã–ffne die App-Vorschau aus deinem tlbx-Arbeitsplatz.');
  const config = await (await fetch('/api/config')).json(); parentOrigin = new URL(config.workspaceOrigin).origin;
  if (location.origin !== new URL(config.previewOrigin).origin) throw new Error('Invalid preview origin');
  const path = new URL(target, location.origin);
  if (path.origin !== location.origin || !path.pathname.startsWith(`/webpreview/${encodeURIComponent(previewRouteKey)}/`)) throw new Error('Invalid preview target');
  await navigator.serviceWorker.register('/preview-sw.js', { updateViaCache: 'none' }); await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Preview transport unavailable')), 10000);
    navigator.serviceWorker.addEventListener('controllerchange', () => { clearTimeout(timer); resolve(); }, { once: true });
  });
  const channel = new MessageChannel(); parentPort = channel.port1;
  parentPort.onmessage = event => {
    const message = event.data;
    if (message.type === 'connected') {
      childFrame = document.createElement('iframe'); childFrame.title = 'App-Vorschau';
      childFrame.name = window.name;
      childFrame.sandbox = 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-modals allow-pointer-lock';
      childFrame.allow = 'clipboard-read; clipboard-write; microphone; camera; fullscreen';
      childFrame.src = `/p/${connectionId}/${encodeURIComponent(previewRouteKey)}${path.pathname}${path.search}${path.hash}`;
      childFrame.addEventListener('load', () => { document.querySelector('#loading').hidden = true; });
      document.querySelector('#host').replaceChildren(childFrame);
    } else if (message.type === 'http-head' || message.type === 'http-chunk') {
      const entry = pending.get(message.id); if (!entry) return;
      clearTimeout(entry.timer);
      entry.timer = setTimeout(() => { pending.delete(message.id); entry.port.postMessage({ type: 'http-error', id: message.id, message: 'Preview stream timed out' }); if (entry.once) entry.port.close(); }, 30000);
      if (message.type === 'http-head') reportPreviewFailure(message, entry);
      entry.port.postMessage(message, message.chunk instanceof ArrayBuffer ? [message.chunk] : []);
    } else if (message.type === 'http-end') {
      const entry = pending.get(message.id); if (!entry) return; pending.delete(message.id); clearTimeout(entry.timer);
      entry.port.postMessage(message); if (entry.once) entry.port.close();
    } else if (message.type === 'http-result' || message.type === 'http-error') {
      const entry = pending.get(message.id); if (!entry) return; pending.delete(message.id); clearTimeout(entry.timer);
      reportPreviewFailure(message, entry);
      entry.port.postMessage(message, message.body instanceof ArrayBuffer ? [message.body] : []); if (entry.once) entry.port.close();
    } else if (['ws-opened','ws-data','ws-close','ws-error'].includes(message.type)) {
      const socket = sockets.get(message.id); socket?.port.postMessage(message, message.rawData instanceof ArrayBuffer ? [message.rawData] : []);
      if (message.type === 'ws-close' || message.type === 'ws-error') { socket?.owned.delete(message.id); sockets.delete(message.id); }
    }
  };
  parentPort.start(); window.parent.postMessage({ type: 'connect-preview-ready', connectionId, previewRouteKey }, parentOrigin, [channel.port2]);
}
const reportedFailures = new Set();
function reportPreviewFailure(message, entry) {
  if (message.type !== 'http-error' && !(message.status >= 500)) return;
  const headers = new Headers(message.headers || {});
  const stage = headers.get('X-Tlbx-Failure-Stage') || 'link-preview-transport';
  const cause = message.type === 'http-error' ? message.message
    : headers.has('X-Tlbx-Failure-Stage') && message.body ? new TextDecoder().decode(message.body).slice(0, 2048) : 'The upstream returned an HTTP error. Inspect the response in Network.';
  const key = `${message.status || 'transport'}:${stage}:${cause}`;
  if (reportedFailures.has(key) || reportedFailures.size >= 8) return;
  reportedFailures.add(key);
  const resource = String(entry.path || '').split('?')[0].replace(/^\/webpreview\/[^/]+(?:\/_access\/[^/]+\/[^/]+)?/, '') || '/';
  console.error('[tlbx Link preview]', { stage, status: message.status || 'transport error', resource, cause });
}
function forwardHttp(message, port, once) {
  if (!parentPort || pending.size >= 128 || typeof message.id !== 'string' || pending.has(message.id)) { port.postMessage({ type: 'http-error', id: message.id, message: 'Preview request limit reached' }); if (once) port.close(); return; }
  const timer = setTimeout(() => { pending.delete(message.id); port.postMessage({ type: 'http-error', id: message.id, message: 'Preview request timed out' }); if (once) port.close(); }, httpTimeout(message.body, 15000));
  pending.set(message.id, { port, timer, once, path: message.path });
  parentPort.postMessage({ ...message, type: 'http', surface: 'preview', previewRouteKey }, message.body instanceof ArrayBuffer ? [message.body] : []);
}
navigator.serviceWorker.addEventListener('message', event => {
  if (event.data?.type !== 'preview-fetch' || event.data.connectionId !== connectionId || event.data.previewRouteKey !== previewRouteKey || event.ports.length !== 1) return;
  forwardHttp(event.data, event.ports[0], true);
});
window.addEventListener('message', event => {
  if (event.source === window.parent && event.origin === parentOrigin && event.data?.type?.startsWith('mt-')) { childFrame?.contentWindow.postMessage(event.data, location.origin); return; }
  if (event.source !== childFrame?.contentWindow || event.origin !== location.origin) return;
  if (event.data?.type?.startsWith('mt-')) { window.parent.postMessage(event.data, parentOrigin); return; }
  if (event.data?.type !== 'preview-bridge' || event.data.connectionId !== connectionId || event.data.previewRouteKey !== previewRouteKey || event.ports.length !== 1) return;
  const port = event.ports[0], owned = new Set();
  port.onmessage = event => {
    const message = event.data;
    if (message?.type === 'ws-open') {
      if (sockets.size >= 32 || typeof message.id !== 'string' || sockets.has(message.id)) { port.postMessage({ type: 'ws-close', id: message.id, code: 1008, reason: 'Socket limit reached' }); return; }
      owned.add(message.id); sockets.set(message.id, { port, owned }); parentPort.postMessage({ ...message, surface: 'preview', previewRouteKey });
    } else if (['ws-data','ws-close'].includes(message?.type) && owned.has(message.id)) parentPort.postMessage({ ...message, surface: 'preview', previewRouteKey }, message.rawData instanceof ArrayBuffer ? [message.rawData] : []);
  };
  port.start(); port.postMessage({ type: 'preview-bridge-ready' });
});
window.addEventListener('pagehide', () => {
  for (const [id] of sockets) parentPort?.postMessage({ type: 'ws-close', id, code: 1000, reason: 'Preview closed', surface: 'preview', previewRouteKey });
  for (const entry of pending.values()) clearTimeout(entry.timer); sockets.clear(); pending.clear(); parentPort?.close();
});
void start().catch(error => fail(error.message));

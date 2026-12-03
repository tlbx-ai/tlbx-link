(() => {
  'use strict';
  const connectionId = document.currentScript?.dataset.connection, previewRouteKey = decodeURIComponent(document.currentScript?.dataset.route || '');
  if (!connectionId || !previewRouteKey || window.parent === window || !window.__tlbxSocketBridgeFactory) return;
  const prefix = `/p/${connectionId}/${encodeURIComponent(previewRouteKey)}`, channel = new MessageChannel(), port = channel.port1, queue = [];
  let ready = false;
  function path(value) {
    const url = new URL(value, location.href); if (url.host !== location.host || !['http:','https:','ws:','wss:'].includes(url.protocol)) return null;
    const pathname = url.pathname.startsWith(prefix + '/') ? url.pathname.slice(prefix.length) : url.pathname;
    return pathname + url.search;
  }
  function send(message) { const transfer = message.rawData instanceof ArrayBuffer ? [message.rawData] : []; if (ready) port.postMessage(message, transfer); else { if (queue.length >= 128) throw new Error('Preview queue full'); queue.push(message); } }
  const sockets = window.__tlbxSocketBridgeFactory({ send, resolve: value => { const target = path(value); return target === null ? null : { path: target, surface:'preview', previewRouteKey }; } });
  port.onmessage = event => { if (event.data?.type === 'preview-bridge-ready') { ready = true; for (const message of queue.splice(0)) port.postMessage(message, message.rawData instanceof ArrayBuffer ? [message.rawData] : []); } else sockets.receive(event.data); };
  port.start(); window.parent.postMessage({ type:'preview-bridge', connectionId, previewRouteKey }, location.origin, [channel.port2]);
  window.WebSocket = sockets.WebSocket;
  window.addEventListener('keydown', event => {
    const key = event.key?.toLowerCase();
    if (event.altKey || (key !== 'f5' && !((event.ctrlKey || event.metaKey) && key === 'r'))) return;
    event.preventDefault(); event.stopPropagation();
    window.location.reload();
  }, true);
  const NativeWorker = window.Worker;
  if (NativeWorker) window.Worker = class extends NativeWorker { constructor(url, options) { const target = path(url); super(target === null ? url : prefix + target, options); } };
  if ('serviceWorker' in navigator) {
    const container = navigator.serviceWorker;
    container.register = async () => { const registration = await container.getRegistration('/'); if (!registration) throw new Error('Preview service worker missing'); return registration; };
  }
  window.addEventListener('pagehide', () => { if (ready) sockets.closeAll(); port.close(); });
})();

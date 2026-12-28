const params = new URLSearchParams(location.search);
const connectionId = params.get('connectionId'), deviceId = params.get('deviceId');
const pending = new Map(), sockets = new Map();
const bridges = new Set();
let workspaceState = { type: 'workspace-state', name: '', path: 'unknown' };
let broker, hostFrame, parentOrigin, hostLoaded = false;
const validId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(value);
function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
function cancelRequest(id, message) {
  const request = pending.get(id);
  if (!request) return;
  pending.delete(id);
  clearTimeout(request.timer);
  // Release the host reader and the tunnel slot together, including on idle timeout.
  broker?.postMessage({ type: 'http-cancel', id });
  if (message) request.port.postMessage({ type: 'http-error', id, message });
  if (request.once) request.port.close();
}
function fail(message, report = true) {
  const element = document.querySelector('#loading'); element.hidden = false; element.textContent = message;
  if (report && parentOrigin) window.parent.postMessage({ type: 'workspace-failed', connectionId }, parentOrigin);
}
async function bounded(operation, message, milliseconds = 15000) {
  let timer;
  try { return await Promise.race([operation, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), milliseconds); })]); }
  finally { clearTimeout(timer); }
}
async function start() {
  if (!validId(connectionId) || !deviceId || window.parent === window) throw new Error('Öffne den Arbeitsplatz über tlbx Link.');
  const configReady = (async () => {
    const cacheKey = 'tlbx-link-ws-config-v1';
    let cached = null;
    try { cached = JSON.parse(localStorage.getItem(cacheKey) || 'null'); } catch {}
    const refresh = fetch('/api/config', { signal: AbortSignal.timeout(15000) })
      .then(async response => {
        if (!response.ok) throw new Error('Link-Konfiguration nicht erreichbar.');
        const cfg = await response.json();
        try { localStorage.setItem(cacheKey, JSON.stringify(cfg)); } catch {}
        return cfg;
      });
    const config = (cached && typeof cached.publicOrigin === 'string' && typeof cached.workspaceOrigin === 'string')
      ? (refresh.catch(() => {}), cached)
      : await refresh;
    parentOrigin = new URL(config.publicOrigin).origin;
    if (location.origin !== new URL(config.workspaceOrigin).origin) throw new Error('Ungültige Arbeitsplatz-Adresse.');
  })();
  const transportReady = bounded((async () => {
    const registration = await navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' });
    const worker = registration.installing || registration.waiting;
    if (worker && worker.state !== 'activated') await new Promise((resolve, reject) => {
      const changed = () => {
        if (worker.state === 'activated' || worker.state === 'redundant') {
          worker.removeEventListener('statechange', changed);
          worker.state === 'activated' ? resolve() : reject(new Error('Das Arbeitsplatz-Update konnte nicht aktiviert werden.'));
        }
      };
      worker.addEventListener('statechange', changed); changed();
    });
    await navigator.serviceWorker.ready;
  })(), 'Der Arbeitsplatz-Transport konnte nicht gestartet werden. Prüfe die Freigabe von Website-Daten und Service Workern.');
  await Promise.all([configReady, transportReady]);
  if (!navigator.serviceWorker.controller) await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Der Arbeitsplatz-Transport konnte nicht gestartet werden.')), 10000);
    navigator.serviceWorker.addEventListener('controllerchange', () => { clearTimeout(timer); resolve(); }, { once: true });
  });
  const channel = new MessageChannel(); broker = channel.port1;
  const mountHostFrame = () => {
    if (hostFrame) return;
    hostFrame = document.createElement('iframe'); hostFrame.title = 'tlbx';
    hostFrame.allow = 'clipboard-read; clipboard-write; fullscreen; microphone; camera';
    hostFrame.sandbox = 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-modals allow-pointer-lock';
    hostFrame.src = `/remote/${encodeURIComponent(connectionId)}/`;
    document.querySelector('#host').replaceChildren(hostFrame);
  };
  broker.onmessage = event => {
    const message = event.data;
    if (message.type === 'premount') {
      mountHostFrame();
      return;
    }
    if (message.type === 'connected') {
      updateWorkspaceState(message.workspace);
      if (hostFrame && hostLoaded) {
        document.querySelector('#loading').hidden = true;
        broker.postMessage({ type: 'workspace-loaded' });
        return;
      }
      mountHostFrame();
    } else if (message.type === 'workspace-state') updateWorkspaceState(message);
    else if (message.type === 'http-head' || message.type === 'http-chunk') {
      const request = pending.get(message.id); if (!request) return;
      clearTimeout(request.timer);
      request.timer = setTimeout(() => cancelRequest(message.id, 'Zeitüberschreitung beim Streamen.'), 30000);
      request.port.postMessage(message, message.chunk instanceof ArrayBuffer ? [message.chunk] : []);
    } else if (message.type === 'http-end') {
      const request = pending.get(message.id); if (!request) return; pending.delete(message.id); clearTimeout(request.timer);
      request.port.postMessage(message); if (request.once) request.port.close();
    } else if (message.type === 'http-result' || message.type === 'http-error') {
      const request = pending.get(message.id); if (!request) return; pending.delete(message.id); clearTimeout(request.timer);
      request.port.postMessage(message, message.body instanceof ArrayBuffer ? [message.body] : []); if (request.once) request.port.close();
    } else if (['ws-opened', 'ws-data', 'ws-close', 'ws-error'].includes(message.type)) {
      const socket = sockets.get(message.id);
      socket?.port.postMessage(message, message.rawData instanceof ArrayBuffer ? [message.rawData] : []);
      if (message.type === 'ws-close' || message.type === 'ws-error') { socket?.owned.delete(message.id); sockets.delete(message.id); }
    } else if (message.type === 'transport-closed') {
      updateWorkspaceState({ ...workspaceState, path: 'closed', detailsAvailable: true, details: { dtlsState: 'closed', verified: false, signaling: 'closed' } });
      if (!hostLoaded) fail(message.reason || 'Verbindung wird automatisch wiederhergestellt …', false);
      for (const [id, socket] of sockets) { socket.port.postMessage({ type: 'ws-close', id, code: 1006, reason: 'Verbindung getrennt' }); socket.owned.delete(id); }
      sockets.clear();
      for (const [id, request] of pending) { clearTimeout(request.timer); request.port.postMessage({ type: 'http-error', id, message: 'Verbindung getrennt' }); request.port.close(); }
      pending.clear();
    }
  };
  broker.start(); window.parent.postMessage({ type: 'workspace-ready', connectionId }, parentOrigin, [channel.port2]);
}
navigator.serviceWorker.addEventListener('message', event => {
  if (event.data?.type === 'connect-register' && event.data.connectionId === connectionId && event.ports.length === 1 && event.source === navigator.serviceWorker.controller) { bindBridge(event.ports[0], event.data.documentUrl); return; }
  if (event.source !== navigator.serviceWorker.controller || event.data?.type !== 'connect-fetch' || event.data.connectionId !== connectionId || event.ports.length !== 1) return;
  const port = event.ports[0], message = event.data;
  if (!broker || pending.size >= 128 || typeof message.id !== 'string' || pending.has(message.id)) { port.postMessage({ type: 'http-error', id: message.id, message: 'Arbeitsplatz nicht bereit.' }); port.close(); return; }
  const timer = setTimeout(() => cancelRequest(message.id, 'Zeitüberschreitung beim Zielrechner.'), httpTimeout(message.body, 5000));
  port.onmessage = portEvt => {
    if (portEvt.data?.type === 'http-cancel' && portEvt.data.id === message.id) cancelRequest(message.id);
  };
  port.start();
  pending.set(message.id, { port, timer, once: true });
  broker.postMessage({ ...message, type: 'http' }, message.body instanceof ArrayBuffer ? [message.body] : []);
});
function updateWorkspaceState(message) {
  if (typeof message?.name !== 'string' || !['unknown', 'direct', 'relay', 'closed'].includes(message.path)) return;
  const details = { verified: message.details?.verified === true };
  for (const key of ['source', 'target', 'sourceType', 'targetType', 'protocol', 'relayProtocol', 'dtlsState', 'tlsVersion', 'cipher', 'signaling']) {
    if (typeof message.details?.[key] === 'string') details[key] = message.details[key].slice(0, 270);
  }
  if (typeof message.details?.iceDiag === 'string') details.iceDiag = message.details.iceDiag.slice(0, 1200);
  const detailsAvailable = typeof message.detailsAvailable === 'boolean' ? message.detailsAvailable
    : typeof message.details?.verified === 'boolean' && typeof message.details?.signaling === 'string';
  workspaceState = { type: 'workspace-state', name: message.name.slice(0, 100), path: message.path, detailsAvailable, details };
  for (const port of bridges) port.postMessage(workspaceState);
}
function bindBridge(port, documentUrl) {
  if (!broker) { port.close(); return; }
  let mainDocument = false;
  try {
    const source = new URL(documentUrl), target = new URL(hostFrame.src, location.origin);
    mainDocument = source.origin === target.origin && source.pathname === target.pathname;
  } catch { /* Older workers do not attest a document URL. The startup deadline remains active. */ }
  const owned = new Set();
  bridges.add(port);
  port.onmessage = event => {
    const message = event.data;
    if (message?.type === 'workspace-loaded' && mainDocument) {
      hostLoaded = true;
      document.querySelector('#loading').hidden = true;
      broker.postMessage({ type: 'workspace-loaded' });
    }
    else if (message?.type === 'workspace-switch') broker.postMessage({ type: 'workspace-switch' });
    else if (message?.type === 'workspace-host-restarting' && mainDocument) broker.postMessage({ type: 'workspace-host-restarting' });
    else if (message?.type === 'bridge-close') {
      bridges.delete(port);
      for (const [id, request] of pending) if (request.port === port) cancelRequest(id);
      for (const id of owned) { broker.postMessage({ type: 'ws-close', id, code: 1000, reason: 'Document closed' }); sockets.delete(id); }
      owned.clear(); port.close();
    } else if (message?.type === 'http' && message.surface === 'preview') {
      if (pending.size >= 128 || typeof message.id !== 'string' || pending.has(message.id)) { port.postMessage({ type: 'http-error', id: message.id, message: 'Too many requests' }); return; }
      const timer = setTimeout(() => cancelRequest(message.id, 'Preview request timed out'), httpTimeout(message.body, 5000));
      pending.set(message.id, { port, timer, once: false }); broker.postMessage(message, message.body instanceof ArrayBuffer ? [message.body] : []);
    } else if (message?.type === 'ws-open') {
      if (sockets.size >= 32 || typeof message.id !== 'string' || message.id.length > 80 || sockets.has(message.id)) { port.postMessage({ type: 'ws-close', id: message.id, code: 1008, reason: 'Verbindungslimit erreicht.' }); return; }
      sockets.set(message.id, { port, owned }); owned.add(message.id); broker.postMessage(message);
    } else if (['ws-data', 'ws-close'].includes(message?.type) && owned.has(message.id)) { broker.postMessage(message, message.rawData instanceof ArrayBuffer ? [message.rawData] : []); }
  };
  port.start(); port.postMessage({ type: 'bridge-ready', deviceId }); port.postMessage(workspaceState);
}
window.addEventListener('pagehide', () => { broker?.close(); for (const port of bridges) port.close(); bridges.clear(); for (const value of pending.values()) clearTimeout(value.timer); });
void start().catch(error => fail(error.message));

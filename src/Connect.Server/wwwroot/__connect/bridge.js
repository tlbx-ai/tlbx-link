(() => {
  'use strict';
  function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
  const connectionId = document.currentScript?.dataset.connection, deviceId = document.currentScript?.dataset.device;
  const previewOrigin = document.currentScript?.dataset.previewOrigin;
  if (!connectionId || !/^[A-Za-z0-9_-]{16,128}$/.test(connectionId) || !navigator.serviceWorker?.controller || !window.__tlbxSocketBridgeFactory) return;
  const prefix = `/remote/${connectionId}`, nativeFetch = window.fetch.bind(window), http = new Map(), previewSockets = new Map(), previewPorts = new Map();
  const channel = new MessageChannel(), port = channel.port1, queued = [];
  let ready = false;
  let workspaceState, transportLost = false;
  // English is also the native frontend's fallback for older hosts. On current
  // hosts every lookup uses tlbx's catalogs and its selected settings language.
  const fallbackText = Object.freeze({
    machine: 'Computer', connection: 'Connection', switch: 'Switch computer', details: 'Connection details',
    update: 'This session does not yet send connection details. Reload this Link portal and reconnect. Your saved access keys are retained.',
    route: 'Route', mode: 'Mode', source: 'Source', target: 'Target', encryption: 'Protection', identity: 'Identity', signaling: 'Signaling',
    explanation: 'Selected ICE endpoints as reported by the browser. With TURN these may be relay addresses. Hidden IPs are not inferred.',
    typeUnknown: 'Unknown type', direct: 'Connected directly', relay: 'Connected via relay', closed: 'Disconnected',
    candidateHost: 'Host', candidateSrflx: 'NAT / STUN', candidatePrflx: 'NAT / discovered', candidateRelay: 'TURN relay',
    routeDirect: 'Browser → tlbx', routeRelay: 'Browser → TURN → tlbx', routeUnknown: 'Route not confirmed', routeClosed: 'Connection ended',
    turnVia: 'TURN via {protocol}', addressMissing: 'Not reported by browser', e2e: 'End-to-end · {version}', active: '{version} active',
    unconfirmed: 'Not confirmed', encryptionHint: 'Encryption between the browser and tlbx, including when using TURN.',
    identityVerified: 'Key verified', signalingConnected: 'Link · WSS active', signalingMissing: 'Not reported',
    signalingHint: 'The signaling connection remains open during use. The application data path is shown under Route.',
  });
  function translate(key, values = {}) {
    const fullKey = `connect.sidebar.${key}`, native = window.__tlbxI18n?.t(fullKey);
    const text = native && native !== fullKey ? native : fallbackText[key];
    return text.replace(/\{(\w+)\}/g, (match, name) => values[name] ?? match);
  }
  function renderWorkspaceControls() {
    const content = document.querySelector('#network-section-content');
    if (!content || !workspaceState) return;
    const chevron = document.querySelector('#btn-toggle-network .network-section-chevron');
    let indicator = document.getElementById('connect-relay-indicator');
    if (!indicator && chevron && workspaceState.path === 'relay') {
      indicator = document.createElement('span');
      indicator.id = 'connect-relay-indicator';
      indicator.textContent = 'TURN';
      indicator.setAttribute('role', 'img');
      indicator.style.cssText = 'margin-inline: auto 6px; padding: 1px 4px; border: 1px solid currentColor; border-radius: 3px; color: var(--accent-red, #c94055); font-weight: 700; white-space: nowrap';
      chevron.before(indicator);
    }
    if (indicator) {
      indicator.hidden = workspaceState.path !== 'relay';
      indicator.title = translate('relay');
      indicator.setAttribute('aria-label', indicator.title);
    }
    for (const selector of ['#network-list', '.network-actions']) document.querySelector(selector)?.setAttribute('style', 'display:none');
    let controls = document.querySelector('#connect-workspace-controls');
    if (!controls) {
      controls = document.createElement('div'); controls.id = 'connect-workspace-controls';
      const list = document.createElement('div'); list.className = 'network-list';
      for (const [label, id] of [['machine', 'connect-workspace-name'], ['connection', 'connect-workspace-status']]) {
        const row = document.createElement('div'); row.className = 'network-item';
        const name = document.createElement('span'); name.className = 'network-name'; name.dataset.i18n = `connect.sidebar.${label}`;
        const value = document.createElement('span'); value.id = id; value.className = 'network-name';
        value.setAttribute('style', 'color:inherit');
        if (id === 'connect-workspace-status') { value.setAttribute('role', 'status'); value.setAttribute('aria-live', 'polite'); }
        row.append(name, value); list.append(row);
      }
      const change = document.createElement('a'); change.id = 'connect-workspace-switch'; change.className = 'network-action-link';
      change.href = '#connect-devices'; change.dataset.i18n = 'connect.sidebar.switch';
      change.addEventListener('click', event => { event.preventDefault(); if (ready) send({ type: 'workspace-switch' }); });
      const details = document.createElement('details'); details.id = 'connect-connection-details';
      const summary = document.createElement('summary'); summary.dataset.i18n = 'connect.sidebar.details';
      summary.style.cssText = 'cursor:pointer;padding:4px 0;color:var(--text-secondary);font-size:var(--fs-xs)';
      const update = document.createElement('p'); update.id = 'connect-details-update'; update.hidden = true;
      update.dataset.i18n = 'connect.sidebar.update';
      update.style.cssText = 'font-size:var(--fs-xs);color:var(--text-secondary);line-height:1.5;margin:8px 0';
      const values = document.createElement('dl');
      values.style.cssText = 'display:grid;gap:7px;margin:8px 0;max-height:min(44vh,360px);overflow-y:auto;overscroll-behavior:contain;font-size:var(--fs-xs);line-height:1.5';
      for (const id of ['route', 'mode', 'source', 'target', 'encryption', 'identity', 'signaling', 'ice']) {
        const row = document.createElement('div'); row.style.cssText = 'display:grid;grid-template-columns:64px minmax(0,1fr);gap:6px';
        const term = document.createElement('dt');
        if (id === 'ice') term.textContent = 'ICE'; else term.dataset.i18n = `connect.sidebar.${id}`;
        term.style.color = 'var(--text-muted)';
        const value = document.createElement('dd'); value.id = `connect-detail-${id}`;
        value.style.cssText = 'margin:0;min-width:0;white-space:normal;overflow-wrap:anywhere;color:var(--text-secondary);user-select:text' + (id === 'ice' ? ';font-family:monospace;font-size:11px' : '');
        row.append(term, value); values.append(row);
      }
      const explanation = document.createElement('p'); explanation.dataset.i18n = 'connect.sidebar.explanation';
      explanation.style.cssText = 'font-size:var(--fs-xs);color:var(--text-muted);line-height:1.5;margin:8px 0';
      details.append(summary, update, values, explanation);
      const style = document.createElement('style');
      style.textContent = '.network-section:not(.collapsed) .connect-network-details{max-height:none}#connect-workspace-controls [hidden]{display:none!important}';
      content.classList.add('connect-network-details');
      controls.append(style, list, details, change); content.prepend(controls);
    }
    for (const element of controls.querySelectorAll('[data-i18n]')) {
      element.textContent = translate(element.dataset.i18n.slice('connect.sidebar.'.length));
    }
    const name = controls.querySelector('#connect-workspace-name'), status = controls.querySelector('#connect-workspace-status');
    name.textContent = workspaceState.name; name.title = workspaceState.name;
    status.dataset.path = workspaceState.path;
    status.textContent = translate({ unknown: 'typeUnknown', direct: 'direct', relay: 'relay', closed: 'closed' }[workspaceState.path]);
    status.title = status.textContent;
    const available = workspaceState.detailsAvailable === true;
    controls.querySelector('#connect-details-update').hidden = available;
    controls.querySelector('#connect-connection-details dl').hidden = !available;
    controls.querySelector('#connect-connection-details > p:last-child').hidden = !available;
    if (!available) return;
    const data = workspaceState.details || {}, closed = workspaceState.path === 'closed';
    const candidateType = value => translate({ host: 'candidateHost', srflx: 'candidateSrflx', prflx: 'candidatePrflx', relay: 'candidateRelay' }[value] || 'typeUnknown');
    function detail(id, value, title = value) {
      const element = controls.querySelector(`#connect-detail-${id}`);
      if (element.textContent !== value) element.textContent = value;
      element.title = title;
    }
    detail('route', translate({ direct: 'routeDirect', relay: 'routeRelay', unknown: 'routeUnknown', closed: 'routeClosed' }[workspaceState.path]));
    const protocol = { udp: 'UDP', tcp: 'TCP' }[data.protocol];
    const relayProtocol = { udp: 'UDP', tcp: 'TCP', tls: 'TLS/TCP' }[data.relayProtocol];
    detail('mode', closed ? translate('closed') : `WebRTC${protocol ? ' · ' + protocol : ''}${relayProtocol ? ' · ' + translate('turnVia', { protocol: relayProtocol }) : ''}`);
    for (const [id, type] of [['source', 'sourceType'], ['target', 'targetType']]) {
      detail(id, closed ? '—' : data[id] ? `${data[id]} · ${candidateType(data[type])}` : translate('addressMissing'));
    }
    const version = { FEFF: 'DTLS 1.0', FEFD: 'DTLS 1.2', FEFC: 'DTLS 1.3' }[data.tlsVersion?.toUpperCase()] || 'DTLS';
    detail('encryption', closed ? translate('closed') : data.dtlsState === 'connected' ? data.verified ? translate('e2e', { version }) : translate('active', { version }) : translate('unconfirmed'), data.cipher || translate('encryptionHint'));
    detail('identity', !closed && data.verified ? translate('identityVerified') : translate('unconfirmed'));
    detail('signaling', data.signaling === 'connected' && !closed ? translate('signalingConnected') : closed ? translate('closed') : translate('signalingMissing'), translate('signalingHint'));
    detail('ice', data.iceDiag || '—');
  }
  document.addEventListener('DOMContentLoaded', renderWorkspaceControls, { once: true });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => send({ type: 'workspace-loaded' }), { once: true });
  else send({ type: 'workspace-loaded' });
  document.addEventListener('tlbx-locale-changed', renderWorkspaceControls);
  window.addEventListener('tlbx-host-restarting', () => { if (ready) send({ type: 'workspace-host-restarting' }); });
  function send(message) {
    const transfer = message.body instanceof ArrayBuffer ? [message.body] : message.rawData instanceof ArrayBuffer ? [message.rawData] : [];
    if (ready) port.postMessage(message, transfer); else { if (queued.length >= 128) throw new Error('Connect transport queue full'); queued.push(message); }
  }
  function pathFromUrl(value) {
    const url = new URL(value, location.href);
    if (url.host !== location.host || !['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol)) return null;
    let path = url.pathname;
    if (path === prefix) path = '/'; else if (path.startsWith(prefix + '/')) path = path.slice(prefix.length);
    return path + url.search;
  }
  function remoteUrl(value) { const path = pathFromUrl(value); return path === null || path.startsWith('/__connect/') ? value : prefix + path + new URL(value, location.href).hash; }
  const socketBridge = window.__tlbxSocketBridgeFactory({ send, resolve: value => { const path = pathFromUrl(value); return path === null ? null : { path }; } });
  function requestPreview(message, onStream = null) {
    if (http.size >= 128) return Promise.reject(new Error('Too many preview requests'));
    const id = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { http.delete(id); reject(new Error('Preview request timed out')); }, httpTimeout(message.body, 10000));
      http.set(id, { resolve, reject, timer, onStream, head: null, chunks: null, totalBytes: 0 });
      send({ ...message, type: 'http', id, surface: 'preview', acceptStream: true });
    });
  }
  port.onmessage = event => {
    const message = event.data;
    if (message.type === 'bridge-ready') { ready = true; for (const item of queued.splice(0)) port.postMessage(item, item.body instanceof ArrayBuffer ? [item.body] : item.rawData instanceof ArrayBuffer ? [item.rawData] : []); return; }
    if (message.type === 'workspace-state') {
      if (message.path === 'closed') transportLost = true;
      const restored = transportLost && message.path !== 'closed' && message.details?.verified === true;
      if (typeof message.name === 'string' && ['unknown', 'direct', 'relay', 'closed'].includes(message.path)) {
        const details = { verified: message.details?.verified === true };
        for (const key of ['source', 'target', 'sourceType', 'targetType', 'protocol', 'relayProtocol', 'dtlsState', 'tlsVersion', 'cipher', 'signaling']) {
          if (typeof message.details?.[key] === 'string') details[key] = message.details[key].slice(0, 270);
        }
        if (typeof message.details?.iceDiag === 'string') details.iceDiag = message.details.iceDiag.slice(0, 1200);
        const detailsAvailable = typeof message.detailsAvailable === 'boolean' ? message.detailsAvailable
          : typeof message.details?.verified === 'boolean' && typeof message.details?.signaling === 'string';
        workspaceState = { name: message.name.slice(0, 100), path: message.path, detailsAvailable, details }; renderWorkspaceControls();
        if (restored) { transportLost = false; window.dispatchEvent(new Event('tlbx-link-restored')); }
      }
      return;
    }
    if (message.type === 'http-head' || message.type === 'http-chunk') {
      const entry = http.get(message.id); if (!entry) return;
      clearTimeout(entry.timer);
      entry.timer = setTimeout(() => { http.delete(message.id); entry.reject(new Error('Preview stream timed out')); }, 30000);
      if (entry.onStream) { entry.onStream(message); return; }
      if (message.type === 'http-head') { entry.head = message; entry.chunks = []; entry.totalBytes = 0; }
      else if (entry.chunks && message.chunk instanceof ArrayBuffer) { entry.chunks.push(new Uint8Array(message.chunk)); entry.totalBytes += message.chunk.byteLength; }
      return;
    }
    if (message.type === 'http-end') {
      const entry = http.get(message.id); if (!entry) return; http.delete(message.id); clearTimeout(entry.timer);
      if (entry.onStream) { entry.onStream(message); entry.resolve(null); return; }
      const merged = new Uint8Array(entry.totalBytes || 0); let offset = 0;
      for (const chunk of entry.chunks || []) { merged.set(chunk, offset); offset += chunk.byteLength; }
      entry.resolve({ type: 'http-result', id: message.id, status: entry.head?.status || 200, headers: entry.head?.headers || {}, body: merged.buffer });
      return;
    }
    if (message.type === 'http-result' || message.type === 'http-error') {
      const entry = http.get(message.id); if (!entry) return; http.delete(message.id); clearTimeout(entry.timer);
      message.type === 'http-error' ? entry.reject(new Error(message.message)) : entry.resolve(message); return;
    }
    const preview = previewSockets.get(message.id);
    if (preview) { preview.port.postMessage(message, message.rawData instanceof ArrayBuffer ? [message.rawData] : []); if (message.type === 'ws-close' || message.type === 'ws-error') { preview.owned.delete(message.id); previewSockets.delete(message.id); } return; }
    socketBridge.receive(message);
  };
  if (deviceId && /^[A-Za-z0-9_-]{1,128}$/.test(deviceId)) {
    const storagePrefix = `tlbx-connect:${deviceId}:`, proto = Storage.prototype, get = proto.getItem, set = proto.setItem, remove = proto.removeItem, key = proto.key;
    const length = Object.getOwnPropertyDescriptor(proto, 'length').get;
    proto.getItem = function(name) { return get.call(this, storagePrefix + name); };
    proto.setItem = function(name, value) { return set.call(this, storagePrefix + name, value); };
    proto.removeItem = function(name) { return remove.call(this, storagePrefix + name); };
    proto.clear = function() { const keys = []; for (let i = 0; i < length.call(this); i++) { const name = key.call(this, i); if (name?.startsWith(storagePrefix)) keys.push(name); } for (const name of keys) remove.call(this, name); };
    proto.key = function(index) { const keys = []; for (let i = 0; i < length.call(this); i++) { const name = key.call(this, i); if (name?.startsWith(storagePrefix)) keys.push(name.slice(storagePrefix.length)); } return keys[index] ?? null; };
    Object.defineProperty(proto, 'length', { get() { let count = 0; for (let i = 0; i < length.call(this); i++) if (key.call(this, i)?.startsWith(storagePrefix)) count++; return count; } });
  }
  port.start(); navigator.serviceWorker.controller.postMessage({ type: 'connect-register', connectionId }, [channel.port2]);
  window.WebSocket = socketBridge.WebSocket;
  window.fetch = function(input, init) { if (input instanceof Request) { const target = remoteUrl(input.url); return nativeFetch(target === input.url ? input : new Request(new URL(target, location.origin), input), init); } return nativeFetch(remoteUrl(input), init); };
  const nativeOpen = window.open.bind(window);
  window.open = function(url, target, features) { return nativeOpen(url == null || url === '' ? url : remoteUrl(url), target, features); };
  const NativeWorker = window.Worker;
  if (NativeWorker) window.Worker = class extends NativeWorker { constructor(url, options) { super(remoteUrl(url), options); } };
  if ('serviceWorker' in navigator) { const container = navigator.serviceWorker; container.register = async () => { const registration = await container.getRegistration('/'); if (!registration) throw new Error('Connect service worker missing'); return registration; }; }
  function previewPath(value) {
    const url = new URL(value, previewOrigin), match = /^\/webpreview\/([^/]+)(?:\/|$)/.exec(url.pathname);
    if (url.origin !== previewOrigin || !match) throw new Error('Invalid preview route');
    return { path: url.pathname + url.search, hash: url.hash, routeKey: decodeURIComponent(match[1]) };
  }
  function releasePreview(frame) {
    const previous = previewPorts.get(frame); if (!previous) return;
    for (const id of previous.owned) { if (ready) send({ type:'ws-close', id, code:1000, reason:'Preview retired', surface:'preview', previewRouteKey:previous.routeKey }); previewSockets.delete(id); }
    previous.owned.clear(); previous.port.close(); previewPorts.delete(frame);
  }
  const previewObserver = new MutationObserver(() => { for (const frame of previewPorts.keys()) if (!frame.isConnected) releasePreview(frame); });
  previewObserver.observe(document.documentElement, { childList:true, subtree:true });
  if (previewOrigin) window.__tlbxConnectPreview = {
    origin: previewOrigin,
    workspaceUrl: remoteUrl,
    wrapUrl(value) {
      const preview = previewPath(value), url = new URL('/preview.html', previewOrigin);
      url.searchParams.set('connectionId', connectionId); url.searchParams.set('routeKey', preview.routeKey);
      url.hash = 'url=' + encodeURIComponent(preview.path + preview.hash); return url.href;
    },
    async fetch(value, init = {}) {
      const request = new Request(value instanceof Request ? value : new URL(value, previewOrigin), init);
      const preview = previewPath(request.url), headers = Object.fromEntries(request.headers);
      const body = request.body === null ? undefined : await request.arrayBuffer();
      if (body && body.byteLength > 20 * 1024 * 1024) return new Response('Preview upload limit is 20 MiB', { status: 413 });
      const response = await requestPreview({ method: request.method, path: preview.path, previewRouteKey: preview.routeKey, headers, body });
      return new Response([204,205,304].includes(response.status) ? null : response.body, { status: response.status, headers: response.headers });
    }
  };
  window.addEventListener('message', event => {
    if (!previewOrigin || event.origin !== previewOrigin || event.data?.type !== 'connect-preview-ready' || event.data.connectionId !== connectionId || event.ports.length !== 1) return;
    const frame = [...document.querySelectorAll('iframe')].find(frame => frame.contentWindow === event.source);
    if (!frame) return;
    const frameUrl = new URL(frame.src, location.href), routeKey = frameUrl.searchParams.get('routeKey');
    if (frameUrl.origin !== previewOrigin || frameUrl.pathname !== '/preview.html' || frameUrl.searchParams.get('connectionId') !== connectionId || !routeKey || routeKey !== event.data.previewRouteKey) return;
    releasePreview(frame);
    const previewPort = event.ports[0], owned = new Set(); previewPorts.set(frame, { port:previewPort, owned, routeKey });
    previewPort.onmessage = async event => {
      const message = event.data;
      if (message?.type === 'http') {
        try {
          const response = await requestPreview(
            { method: message.method, path: message.path, headers: message.headers, body: message.body, previewRouteKey: routeKey },
            streamMsg => previewPort.postMessage({ ...streamMsg, id: message.id }, streamMsg.chunk instanceof ArrayBuffer ? [streamMsg.chunk] : []),
          );
          if (response) previewPort.postMessage({ ...response, id: message.id }, response.body instanceof ArrayBuffer ? [response.body] : []);
        }
        catch (error) { previewPort.postMessage({ type: 'http-error', id: message.id, message: error.message }); }
      } else if (message?.type === 'ws-open') {
        if (previewSockets.size >= 32 || typeof message.id !== 'string' || previewSockets.has(message.id)) { previewPort.postMessage({ type: 'ws-close', id: message.id, code: 1008, reason: 'Socket limit reached' }); return; }
        owned.add(message.id); previewSockets.set(message.id, { port: previewPort, owned }); send({ ...message, surface: 'preview', previewRouteKey: routeKey });
      } else if (['ws-data', 'ws-close'].includes(message?.type) && owned.has(message.id)) send({ ...message, surface: 'preview', previewRouteKey: routeKey });
    };
    previewPort.start(); previewPort.postMessage({ type: 'connected' });
  });
  const style = document.createElement('style'); style.textContent = 'a[href="/connect.html"]{display:none!important}'; document.head.append(style);
  window.addEventListener('pagehide', () => {
    previewObserver.disconnect();
    for (const frame of [...previewPorts.keys()]) releasePreview(frame);
    if (ready) socketBridge.closeAll();
    if (ready) send({ type: 'bridge-close' });
    for (const entry of http.values()) { clearTimeout(entry.timer); entry.reject(new Error('Document closed')); }
    previewPorts.clear(); previewSockets.clear(); http.clear(); port.close();
  });
})();

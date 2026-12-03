import { gzipSync } from 'node:zlib';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { requestedLink, deviceLink, resolveLink } from '../src/Connect.Server/wwwroot/__connect/links.js';

test('System links resolve case-insensitively and never select an ambiguous or unknown computer', () => {
  const a = { deviceId: 'a'.repeat(32), name: 'Brain' }, b = { deviceId: 'b'.repeat(32), name: 'ATR57' };
  const statuses = new Map([[a.deviceId, { linkSlug: 'brain5700' }]]), entries = [a, b];
  assert.equal(deviceLink(a, entries, statuses), 'brain5700');
  assert.equal(deviceLink(b, entries, statuses), 'atr57');
  assert.equal(resolveLink(requestedLink('/BrAiN5700/'), entries, statuses), a);
  assert.equal(resolveLink(requestedLink('/ATR57'), entries, statuses), b);
  assert.equal(resolveLink('unknown', entries, statuses), null);
  assert.equal(requestedLink('/'), null);
  assert.equal(requestedLink('/api'), '');
  assert.equal(requestedLink('/a/b'), '');
  assert.equal(requestedLink('/%2Fatr57'), '');
  const twin = { deviceId: 'c'.repeat(32), name: 'ATR57' };
  assert.equal(resolveLink('atr57', [...entries, twin], statuses), null);
  assert.equal(resolveLink(`device-${b.deviceId}`, [...entries, twin], statuses), b);
  const cached = { ...a, linkSlug: 'brain5700' };
  assert.equal(resolveLink('brain5700', [cached, b], new Map()), cached);
  assert.equal(resolveLink('brain5700', [cached, b], new Map([[a.deviceId, { linkSlug: null }]])), null);
});

test('A remembered deeplink connects without waiting for the all-computer presence scan', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/app.js', import.meta.url), 'utf8');
  const entry = { deviceId: 'a'.repeat(32), name: 'Brain', linkSlug: 'brain5700' };
  const selected = [], paths = [], context = {
    location: { pathname: '/BrAiN5700' }, requestedLink, resolveLink, deviceLink, savedEntries: [entry], presence: new Map(),
    authGeneration: 0, active: {}, recoveryEnabled: true, document: { documentElement: { classList: { remove() {} } } },
    show() {}, setLinkPath(path) { paths.push(path); }, async selectStored(id) { selected.push(id); },
    async refreshPresence() { throw new Error('Cached link must not scan presence'); },
  };
  vm.runInNewContext(source.slice(source.indexOf('async function openLinkFromLocation()'), source.indexOf("window.addEventListener('popstate'")) + '\nglobalThis.openLink = openLinkFromLocation;', context);
  await context.openLink();
  assert.deepEqual(selected, [entry.deviceId]); assert.deepEqual(paths, ['/brain5700']);
});
import { selectedPath, connectionDetails, WorkspaceConnection, decodeHttpBody, parseCandidateTelemetry, formatIceTelemetry, prioritizeIpv6Candidate } from '../src/Connect.Server/wwwroot/__connect/rtc.js';
import { encode, decode } from '../src/Connect.Server/wwwroot/__connect/keys.js?v=43';
import * as link from '../src/Connect.Server/wwwroot/__connect/link-crypto.js?v=43';

function stats(local = 'host', remote = 'srflx', extra = []) {
  return new Map([
    ['transport', { type: 'transport', selectedCandidatePairId: 'pair' }],
    ['pair', { type: 'candidate-pair', state: 'succeeded', nominated: true, localCandidateId: 'local', remoteCandidateId: 'remote' }],
    ['local', { type: 'local-candidate', candidateType: local }],
    ['remote', { type: 'remote-candidate', candidateType: remote }], ...extra,
  ]);
}

test('Trickle ICE delivers queued and live completion markers in signaling order', async () => {
  const received = [];
  const context = { candidates: [], peer: {
    remoteDescription: null,
    async setRemoteDescription(description) { this.remoteDescription = description; },
    async addIceCandidate(candidate) { received.push(candidate); },
  } };
  const signal = message => WorkspaceConnection.prototype.onSignal.call(context, JSON.stringify(message));
  await signal({ type: 'candidate', candidate: 'candidate:test', sdpMid: '0', sdpMLineIndex: 0 });
  await signal({ type: 'candidate', candidate: '' });
  assert.deepEqual(received, []);
  await signal({ type: 'answer', sdp: 'test answer' });
  assert.deepEqual(received.map(item => item.candidate), ['candidate:test', '']);
  await signal({ type: 'candidate', candidate: '', sdpMid: '0' });
  assert.deepEqual(received.at(-1), { candidate: '', sdpMid: '0', sdpMLineIndex: 0 });
});

test('Direct requires both known non-relay candidate types from the selected pair', () => {
  for (const local of ['host', 'srflx', 'prflx']) for (const remote of ['host', 'srflx', 'prflx']) {
    assert.equal(selectedPath(stats(local, remote)).type, 'direct');
  }
  for (const missing of [undefined, null, '', 'other']) {
    const report = stats(); report.get('local').candidateType = missing;
    assert.deepEqual(selectedPath(report), { type: 'unknown', relay: null });
    report.get('local').candidateType = 'host'; report.get('remote').candidateType = missing;
    assert.equal(selectedPath(report).type, 'unknown');
  }
});

test('Relay is reported for either selected relay candidate, never an unused relay pair', () => {
  assert.equal(selectedPath(stats('relay', 'host')).type, 'relay');
  assert.equal(selectedPath(stats('host', 'relay')).type, 'relay');
  assert.equal(selectedPath(stats('host', 'host', [
    ['unused', { type: 'candidate-pair', state: 'succeeded', nominated: true, localCandidateId: 'relay', remoteCandidateId: 'remote' }],
    ['relay', { type: 'local-candidate', candidateType: 'relay' }],
  ])).type, 'direct');
});

test('A selected peer-reflexive address on a relay-only browser is reported as relayed', () => {
  assert.equal(selectedPath(stats('prflx', 'host')).type, 'direct');
  assert.deepEqual(selectedPath(stats('prflx', 'host'), true), { type: 'relay', relay: true, localType: 'prflx', remoteType: 'host' });
  assert.equal(selectedPath(stats('host', 'host'), true).type, 'unknown');
  assert.equal(selectedPath(new Map(), true).type, 'unknown');
});

test('Missing, unresolved and ambiguous selected pairs stay unknown', () => {
  assert.equal(selectedPath(new Map()).type, 'unknown');
  const report = stats(); report.delete('pair'); assert.equal(selectedPath(report).type, 'unknown');
  report.set('pair', { type: 'candidate-pair', state: 'in-progress' }); assert.equal(selectedPath(report).type, 'unknown');
  const fallback = stats(); fallback.delete('transport'); assert.equal(selectedPath(fallback).type, 'direct');
  fallback.set('other', { ...fallback.get('pair') }); assert.equal(selectedPath(fallback).type, 'unknown');
  const ambiguous = stats(); ambiguous.set('other-transport', { type: 'transport', selectedCandidatePairId: 'other' });
  assert.equal(selectedPath(ambiguous).type, 'unknown');
});

test('Stats failure or loss of connectivity clears an earlier Direct status', async () => {
  const changed = [];
  const connection = {
    closed: false, authenticated: true, path: { type: 'direct', relay: false },
    peer: { connectionState: 'connected', getStats: async () => { throw new Error('unavailable'); } },
    dispatchEvent(event) { changed.push(event.detail); },
    setPath: WorkspaceConnection.prototype.setPath,
  };
  await WorkspaceConnection.prototype.reportPath.call(connection);
  assert.equal(connection.path.type, 'unknown'); assert.equal(changed.length, 1);
  connection.peer.getStats = async () => stats('relay', 'host');
  await WorkspaceConnection.prototype.reportPath.call(connection); assert.equal(connection.path.type, 'relay');
  connection.peer.connectionState = 'disconnected';
  await WorkspaceConnection.prototype.reportPath.call(connection); assert.equal(connection.path.type, 'unknown');
});

test('Connection details describe only the selected pair and its negotiated DTLS transport', () => {
  const report = stats('host', 'host');
  Object.assign(report.get('local'), { address: '192.168.1.5', port: 50101, protocol: 'udp' });
  Object.assign(report.get('remote'), { address: 'fd00::42', port: 50202, protocol: 'udp' });
  Object.assign(report.get('transport'), { dtlsState: 'connected', tlsVersion: 'FEFD', dtlsCipher: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256' });
  report.set('unused', { type: 'local-candidate', candidateType: 'relay', address: '203.0.113.9', port: 3478 });
  const details = connectionDetails(report, { connectionState: 'connected' }, true);
  assert.equal(details.source, '192.168.1.5:50101'); assert.equal(details.target, '[fd00::42]:50202');
  assert.equal(details.protocol, 'udp'); assert.equal(details.dtlsState, 'connected');
  assert.equal(details.verified, true); assert.equal(details.tlsVersion, 'FEFD');
  assert.ok(!JSON.stringify(details).includes('203.0.113.9'));
});

test('Relay allocation and relay transport remain distinct from the browser endpoint and ICE protocol', () => {
  const report = stats('relay', 'host');
  Object.assign(report.get('local'), { address: '203.0.113.8', port: 50123, protocol: 'udp', relayProtocol: 'tls' });
  Object.assign(report.get('remote'), { address: '198.51.100.9', port: 51000, protocol: 'udp' });
  Object.assign(report.get('transport'), { dtlsState: 'connected' });
  const details = connectionDetails(report, { connectionState: 'connected' }, true);
  assert.equal(details.sourceType, 'relay'); assert.equal(details.source, '203.0.113.8:50123');
  assert.equal(details.protocol, 'udp'); assert.equal(details.relayProtocol, 'tls');
  assert.equal(details.dtlsState, 'connected'); assert.equal(details.verified, true);
});

test('Redacted addresses stay unknown and diagnostics never expose ICE credentials or guess a related address', () => {
  const report = stats();
  Object.assign(report.get('local'), { address: null, port: 50123, relatedAddress: '192.168.2.99', url: 'turn:secret@relay.test', usernameFragment: 'private-fragment' });
  Object.assign(report.get('remote'), { address: 'hidden.local', port: 12345 });
  const details = connectionDetails(report, { connectionState: 'connected', sctp: { transport: { state: 'connected' } } }, false);
  assert.equal(details.source, ''); assert.equal(details.target, 'hidden.local:12345');
  assert.equal(details.dtlsState, 'connected'); assert.equal(details.verified, false);
  for (const value of ['192.168.2.99', 'secret', 'private-fragment']) assert.ok(!JSON.stringify(details).includes(value));
});

test('Lost or ambiguous paths clear endpoint and cipher details instead of retaining earlier addresses', async () => {
  const report = stats();
  Object.assign(report.get('local'), { address: '192.168.2.5', port: 12345 });
  report.set('other-transport', { type: 'transport', selectedCandidatePairId: 'other' });
  assert.equal(connectionDetails(report, { connectionState: 'connected' }, true).source, '');
  assert.deepEqual(connectionDetails(report, { connectionState: 'disconnected' }, true), { dtlsState: 'disconnected', verified: false });
  const connection = { closed: false, authenticated: true, peer: { connectionState: 'connected', getStats: async () => { throw Error('unavailable'); } }, setPath(value) { this.path = value; } };
  await WorkspaceConnection.prototype.reportPath.call(connection);
  assert.equal(connection.path.type, 'unknown'); assert.equal(connection.path.details.source, '');
  assert.equal(connection.path.details.tlsVersion, '');
});

test('An endpoint change publishes new details even when the connection stays Direct', async () => {
  const report = stats('host', 'host'), changes = [];
  Object.assign(report.get('local'), { address: '192.168.2.5', port: 50001, protocol: 'udp' });
  Object.assign(report.get('remote'), { address: '192.168.2.6', port: 50002, protocol: 'udp' });
  const connection = {
    closed: false, authenticated: true, peer: { connectionState: 'connected', getStats: async () => report },
    dispatchEvent(event) { changes.push(event.detail); }, setPath: WorkspaceConnection.prototype.setPath,
  };
  await WorkspaceConnection.prototype.reportPath.call(connection);
  report.get('remote').port = 50123;
  await WorkspaceConnection.prototype.reportPath.call(connection);
  await WorkspaceConnection.prototype.reportPath.call(connection);
  assert.equal(changes.length, 2); assert.equal(changes[1].type, 'direct');
  assert.equal(changes[1].details.target, '192.168.2.6:50123');
});

const workspaceSource = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/workspace.js', import.meta.url), 'utf8');
const connectionId = 'a'.repeat(32);
async function waitFor(predicate) {
  const deadline = Date.now() + 1000;
  while (!predicate()) { if (Date.now() >= deadline) throw new Error('Protocol fixture timed out'); await new Promise(resolve => setTimeout(resolve, 5)); }
}

async function workspaceFixture({ stalledWorker = false } = {}) {
  const listeners = new Map(), windowListeners = new Map(), frames = [], loading = {}, parentMessages = [];
  let transferred;
  const controller = { postMessage() {} };
  const serviceWorker = { controller, ready: stalledWorker ? new Promise(() => {}) : Promise.resolve(), register: async () => ({}), addEventListener: (type, callback) => listeners.set(type, callback) };
  const window = { parent: { postMessage(message, origin, ports) { parentMessages.push(message); if (ports) transferred = { message, origin, port: ports[0] }; } }, addEventListener: (type, callback) => windowListeners.set(type, callback) };
  const document = { querySelector: selector => selector === '#loading' ? loading : { replaceChildren(frame) { frames.push(frame); } }, createElement: () => ({ addEventListener() {} }) };
  vm.runInNewContext(workspaceSource, {
    window, document, navigator: { serviceWorker }, location: { search: `?connectionId=${connectionId}&deviceId=fixture`, origin: 'https://workspace.example' },
    fetch: async () => ({ ok: true, json: async () => ({ publicOrigin: 'https://portal.example', workspaceOrigin: 'https://workspace.example' }) }),
    URL, URLSearchParams, MessageChannel, AbortSignal, setTimeout: (callback, delay) => setTimeout(callback, stalledWorker ? 5 : delay), clearTimeout, Map, Set,
  });
  if (stalledWorker) { await waitFor(() => parentMessages.length); return { parentMessages, loading }; }
  await waitFor(() => transferred);
  assert.equal(transferred.origin, 'https://portal.example');
  assert.equal(transferred.message.type, 'workspace-ready');
  const brokerMessages = [];
  transferred.port.onmessage = event => brokerMessages.push(event.data);
  transferred.port.start();
  transferred.port.postMessage({ type: 'connected', workspace: { name: 'Fixture host', path: 'unknown' } });
  await waitFor(() => frames.length === 1);
  return {
    controller, listeners, brokerMessages, parentMessages, loading, frames, port: transferred.port,
    close() { windowListeners.get('pagehide')(); transferred.port.close(); },
  };
}

test('Only the controlling service worker can submit HTTP requests and pending IDs stay unique', async () => {
  const fixture = await workspaceFixture(), accepted = new MessageChannel(), duplicate = new MessageChannel(), foreign = new MessageChannel();
  const replies = [];
  duplicate.port1.onmessage = event => replies.push(event.data);
  duplicate.port1.start();
  const request = { type: 'connect-fetch', connectionId, id: 'same-request', method: 'GET', path: '/' };
  try {
    for (const [source, channel] of [[{}, foreign], [fixture.controller, accepted], [fixture.controller, duplicate]]) {
      fixture.listeners.get('message')({ source, data: request, ports: [channel.port2] });
    }
    await waitFor(() => fixture.brokerMessages.length === 1 && replies.length === 1);
    assert.equal(fixture.brokerMessages[0].type, 'http');
    assert.equal(replies[0].type, 'http-error');
  } finally { fixture.close(); for (const channel of [accepted, duplicate, foreign]) { channel.port1.close(); channel.port2.close(); } }
});

test('A stalled service worker reports a bounded failure to the trusted parent', async () => {
  const fixture = await workspaceFixture({ stalledWorker: true });
  assert.equal(fixture.parentMessages[0].type, 'workspace-failed');
  assert.equal(fixture.parentMessages[0].connectionId, connectionId);
  assert.equal(fixture.loading.hidden, false);
  assert.match(fixture.loading.textContent, /Service Workern/);
});

test('Only the service-worker-authenticated main document can finish workspace startup', async () => {
  const fixture = await workspaceFixture(), main = new MessageChannel(), other = new MessageChannel();
  try {
    for (const [channel, path] of [[other, '/pdf/index.html'], [main, '/?board=fixture#terminal']]) {
      fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId, documentUrl: `https://workspace.example/remote/${connectionId}${path}` }, ports: [channel.port2], source: fixture.controller });
    }
    other.port1.postMessage({ type: 'workspace-loaded' });
    await new Promise(resolve => setTimeout(resolve, 15));
    assert.ok(!fixture.brokerMessages.some(message => message.type === 'workspace-loaded'));
    main.port1.postMessage({ type: 'workspace-loaded' });
    await waitFor(() => fixture.brokerMessages.some(message => message.type === 'workspace-loaded'));
    assert.equal(fixture.loading.hidden, true);
  } finally { fixture.close(); main.port1.close(); other.port1.close(); }
});

test('A replacement authenticated transport preserves the loaded host document without covering it with a loss overlay', async () => {
  const fixture = await workspaceFixture(), main = new MessageChannel(), messages = [];
  main.port1.onmessage = event => messages.push(event.data); main.port1.start();
  try {
    fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId, documentUrl: `https://workspace.example/remote/${connectionId}/` }, ports: [main.port2], source: fixture.controller });
    main.port1.postMessage({ type: 'workspace-loaded' });
    await waitFor(() => fixture.loading.hidden === true);
    const original = fixture.frames[0];
    fixture.port.postMessage({ type: 'transport-closed', reason: 'Fixture outage' });
    await waitFor(() => messages.some(message => message.path === 'closed'));
    assert.equal(fixture.loading.hidden, true);
    assert.ok(!fixture.parentMessages.some(message => message.type === 'workspace-failed'));
    fixture.port.postMessage({ type: 'connected', workspace: { name: 'Fixture host', path: 'direct', details: { verified: true } } });
    await waitFor(() => fixture.brokerMessages.filter(message => message.type === 'workspace-loaded').length === 2);
    assert.equal(fixture.frames.length, 1); assert.equal(fixture.frames[0], original);
    assert.equal(fixture.loading.hidden, true);
    assert.ok(messages.some(message => message.path === 'direct' && message.details.verified));
  } finally { fixture.close(); main.port1.close(); main.port2.close(); }
});

test('Foreground HTTP probes have their own short deadline and release the pending request slot', async () => {
  const connection = { authenticated: true, pending: new Map(), send: async () => {} };
  await assert.rejects(WorkspaceConnection.prototype.request.call(connection, { method: 'GET', path: '/api/version' }, 5), /antwortet nicht/);
  assert.equal(connection.pending.size, 0);
});

test('Host failure states stop the browser connection immediately', async () => {
  for (const state of ['failed', 'closed', 'authentication-timeout']) {
    const failures = [];
    await WorkspaceConnection.prototype.onSignal.call({ fail: error => failures.push(error.message) }, JSON.stringify({ type: 'state', state }));
    assert.equal(failures.length, 1);
    assert.match(failures[0], state === 'authentication-timeout' ? /Zeitüberschreitung/ : /TURN/);
  }
});

test('A connected peer cannot cancel the startup deadline before key proof succeeds', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/rtc.js', import.meta.url), 'utf8');
  const timers = new Map(); let nextTimer = 0;
  class Channel extends EventTarget { readyState = 'connecting'; close() { this.readyState = 'closed'; } }
  class Peer extends EventTarget {
    connectionState = 'new'; iceConnectionState = 'new'; channel = new Channel();
    createDataChannel() { return this.channel; }
    async createOffer() { this.offerPrepared = true; return { sdp: 'fixture' }; }
    async setLocalDescription() {}
    async getStats() { return new Map(); }
    close() { this.connectionState = 'closed'; }
  }
  class Socket extends EventTarget { static OPEN = 1; readyState = 1; messages = []; send(value) { this.messages.push(JSON.parse(value)); } close() {} }
  const context = {
    connectionTiming() {}, EventTarget, Event, CustomEvent, TextEncoder, TextDecoder, ArrayBuffer, DataView, Uint8Array, URL, Map, Set,
    RTCPeerConnection: Peer, WebSocket: Socket, location: { origin: 'https://portal.example', protocol: 'https:' }, console: { warn() {} },
    setTimeout: (callback, delay) => { const id = ++nextTimer; timers.set(id, { callback, delay }); return id; }, clearTimeout: id => timers.delete(id),
    setInterval: () => ++nextTimer, clearInterval() {},
  };
  vm.runInNewContext(source.replace(/^import[^\n]*\n/gm, '').replaceAll('export ', '') + '\nglobalThis.Connection = WorkspaceConnection;', context);
  const connection = new context.Connection(connectionId, [], false, { root: {} });
  try {
    const started = connection.start();
    await Promise.resolve(); await Promise.resolve();
    assert.equal(connection.peer.offerPrepared, true);
    const candidate = new Event('icecandidate'); candidate.candidate = { candidate: 'candidate:fixture', sdpMid: '0', sdpMLineIndex: 0 };
    connection.peer.dispatchEvent(candidate);
    assert.equal(connection.socket.messages.length, 0);
    connection.socket.dispatchEvent(new Event('open')); await started;
    assert.deepEqual(Array.from(connection.socket.messages, message => message.type), ['offer', 'candidate']);
    const deadline = connection.connectTimer;
    connection.peer.connectionState = 'connected'; connection.peer.dispatchEvent(new Event('connectionstatechange'));
    assert.equal(timers.get(deadline)?.delay, 45000);
    connection.authState = 'proofSent'; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } };
    const payload = new TextEncoder().encode(JSON.stringify({ type: 'authOk' })), frame = new Uint8Array(13 + payload.length);
    frame[0] = 1; new DataView(frame.buffer).setUint32(1, 1, true); new DataView(frame.buffer).setUint32(9, payload.length, true); frame.set(payload, 13);
    await connection.receive(frame.buffer);
    assert.equal(connection.authenticated, true); assert.equal(timers.has(deadline), false);
  } finally { connection.close(); }
});

async function peerProofFixture() {
  const origin = 'https://portal.example', deviceId = 'a'.repeat(32);
  const root = await link.importRoot(crypto.getRandomValues(new Uint8Array(32)));
  const secret = await link.peerSecret(root, origin, deviceId);
  const credential = { data: { deviceId }, root, origin };
  const payload = { kind: 'tlbx-link-peer', version: 2, connectionId, deviceId, browserFingerprint: 'c'.repeat(64), hostFingerprint: 'd'.repeat(64), nonce: 'n'.repeat(43), expiresAt: Math.floor(Date.now() / 1000) + 60 };
  const peer = { localDescription: { sdp: 'a=fingerprint:sha-256 ' + 'CC:'.repeat(31) + 'CC' }, remoteDescription: { sdp: 'a=fingerprint:sha-256 ' + 'DD:'.repeat(31) + 'DD' } };
  return {
    credential, secret,
    connection: () => ({ id: connectionId, closed: false, authState: 'waiting', partial: new Map(), receiveMessage: WorkspaceConnection.prototype.receiveMessage, credential, peer, sent: [], async send(message) { this.sent.push(message); } }),
    async frame(overrides = {}, invalidSignature = false) {
      const bytes = new TextEncoder().encode(JSON.stringify({ ...payload, ...overrides }));
      const signature = invalidSignature ? new Uint8Array(32) : await link.hostProof(secret, bytes);
      const data = new TextEncoder().encode(JSON.stringify({ type: 'authChallenge', data: encode(bytes), signature: encode(signature) }));
      const frame = new Uint8Array(13 + data.length); frame[0] = 1;
      new DataView(frame.buffer).setUint32(1, 1, true); new DataView(frame.buffer).setUint32(9, data.length, true); frame.set(data, 13);
      return { buffer: frame.buffer, bytes };
    },
  };
}

test('An expired peer challenge is rejected without a proof and a fresh challenge yields an HMAC proof and channel ciphers', async () => {
  const fixture = await peerProofFixture(), expiredConnection = fixture.connection();
  const expired = await fixture.frame({ expiresAt: Math.floor(Date.now() / 1000) - 1 });
  await assert.rejects(WorkspaceConnection.prototype.receive.call(expiredConnection, expired.buffer), error => error.retryable === true && /abgelaufen/.test(error.message));
  assert.equal(expiredConnection.sent.length, 0);
  const freshConnection = fixture.connection(), fresh = await fixture.frame();
  await WorkspaceConnection.prototype.receive.call(freshConnection, fresh.buffer);
  assert.equal(freshConnection.sent.length, 1); assert.equal(freshConnection.sent[0].type, 'authProof');
  const expected = await link.browserProof(fixture.secret, fresh.bytes, decode(freshConnection.sent[0].nonce));
  assert.equal(freshConnection.sent[0].data, encode(expected));
  assert.ok(freshConnection.ciphers?.send && freshConnection.ciphers.receive && freshConnection.ciphers.bulk);
});

test('After the proof every inbound frame must authenticate; plaintext and replayed frames close the connection', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame();
  await WorkspaceConnection.prototype.receive.call(connection, challenge.buffer);
  const proof = connection.sent[0];
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', link.concat(challenge.bytes, decode(proof.nonce))));
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('tlbx-link/v2/channel|h2c') }, fixture.secret.base, 256);
  const host = new link.FrameCipher(await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt']));
  const payload = new TextEncoder().encode(JSON.stringify({ type: 'authOk' })), frame = new Uint8Array(13 + payload.length);
  frame[0] = 1; new DataView(frame.buffer).setUint32(1, 1, true); new DataView(frame.buffer).setUint32(9, payload.length, true); frame.set(payload, 13);
  const plaintextConnection = fixture.connection();
  Object.assign(plaintextConnection, { authState: 'proofSent', ciphers: connection.ciphers });
  await assert.rejects(WorkspaceConnection.prototype.receive.call(plaintextConnection, frame.slice().buffer), /authentifiziert/);
  const sealed = await host.seal(frame);
  const events = [];
  Object.assign(connection, { authState: 'proofSent', dispatchEvent: event => events.push(event.type), progress() {}, reportPath() {}, openBulkChannel() {} });
  const freshConnection = fixture.connection(), freshChallenge = await fixture.frame();
  await WorkspaceConnection.prototype.receive.call(freshConnection, freshChallenge.buffer);
  await assert.rejects(WorkspaceConnection.prototype.receive.call(freshConnection, sealed.slice().buffer), /authentifiziert/);
});

test('Oversized frames are rejected before the peer proof can reserve a buffer', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection();
  const { buffer } = await fixture.frame();
  new DataView(buffer).setUint32(9, 16385, true);
  await assert.rejects(WorkspaceConnection.prototype.receive.call(connection, buffer), /Transportgrenzen/);
  assert.equal(connection.partial.size, 0);
  assert.equal(connection.sent.length, 0);
});

test('A peer challenge that expires during either asynchronous crypto operation is never returned as a proof', async () => {
  const { provePeer } = await import('../src/Connect.Server/wwwroot/__connect/keys.js?v=43');
  const realNow = Date.now, realVerify = crypto.subtle.verify, realSign = crypto.subtle.sign;
  for (const freezeDuring of ['verify', 'sign']) {
    const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame();
    const message = JSON.parse(new TextDecoder().decode(new Uint8Array(challenge.buffer, 13)));
    let now = realNow(), signCalls = 0;
    Date.now = () => now;
    crypto.subtle.verify = async (...args) => { const verified = await realVerify.apply(crypto.subtle, args); if (freezeDuring === 'verify') now += 120000; return verified; };
    crypto.subtle.sign = async (...args) => { signCalls++; const proof = await realSign.apply(crypto.subtle, args); if (freezeDuring === 'sign') now += 120000; return proof; };
    try {
      await assert.rejects(provePeer(connection.credential, message, connection.peer, connectionId), error => error.retryable === true && /abgelaufen/.test(error.message));
      assert.equal(signCalls, freezeDuring === 'verify' ? 0 : 1);
    } finally { Date.now = realNow; delete crypto.subtle.verify; delete crypto.subtle.sign; }
  }
});

test('A host proof mismatch remains a terminal peer authentication failure', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame({}, true);
  await assert.rejects(WorkspaceConnection.prototype.receive.call(connection, challenge.buffer), error => error.retryable === false && /Identität/.test(error.message));
  assert.equal(connection.sent.length, 0);
});

test('A challenge bound to a different DTLS fingerprint remains a terminal identity failure', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame({ browserFingerprint: 'e'.repeat(64) });
  await assert.rejects(WorkspaceConnection.prototype.receive.call(connection, challenge.buffer), error => error.retryable === false && /Verbindung/.test(error.message));
  assert.equal(connection.sent.length, 0);
});

test('A v1 challenge is rejected instead of downgrading the handshake', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame({ kind: 'tlbx-connect-peer', version: 1 });
  await assert.rejects(WorkspaceConnection.prototype.receive.call(connection, challenge.buffer), error => error.retryable === false);
  assert.equal(connection.sent.length, 0);
});

test('Invalid key material remains terminal instead of looping authentication attempts', async () => {
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame();
  connection.credential = { ...fixture.credential, root: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']) };
  await assert.rejects(WorkspaceConnection.prototype.receive.call(connection, challenge.buffer), error => error.name === 'InvalidAccessError' && error.retryable === false);
  assert.equal(connection.sent.length, 0);
});

test('An operational proof interruption does not permanently disable peer recovery', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/rtc.js', import.meta.url), 'utf8');
  const interrupted = Object.assign(new Error('Proof interrupted'), { name: 'OperationError' });
  const context = { EventTarget, TextEncoder, TextDecoder, ArrayBuffer, DataView, Uint8Array, Map, provePeer: async () => { throw interrupted; } };
  vm.runInNewContext(source.replace(/^import[^\n]*\n/gm, '').replaceAll('export ', '') + '\nglobalThis.Connection = WorkspaceConnection;', context);
  const fixture = await peerProofFixture(), connection = fixture.connection(), challenge = await fixture.frame();
  connection.receiveMessage = context.Connection.prototype.receiveMessage;
  await assert.rejects(context.Connection.prototype.receive.call(connection, challenge.buffer), error => error === interrupted && error.retryable !== false);
  assert.equal(connection.sent.length, 0);
});

test('Link key text, records and frame ciphers match the published protocol vectors', async () => {
  const vectors = JSON.parse(await readFile(new URL('../docs/protocol-v2-vectors.json', import.meta.url), 'utf8'));
  const rootBytes = await link.parseRootKey(vectors.rootKeyText);
  assert.equal(Buffer.from(rootBytes).toString('hex'), vectors.rootKeyHex);
  await assert.rejects(link.parseRootKey(vectors.rootKeyText.slice(0, -1) + (vectors.rootKeyText.endsWith('A') ? 'B' : 'A')), /Prüfsumme|unvollständig/);
  const root = await link.importRoot(rootBytes);
  assert.equal(await link.vaultToken(root, vectors.origin), vectors.vaultToken);
  assert.equal(JSON.stringify(await link.decryptRecord(root, vectors.origin, vectors.deviceId, vectors.record)), vectors.recordPlaintext);
  await assert.rejects(link.decryptRecord(root, vectors.origin, 'f'.repeat(32), vectors.record));
  const secret = await link.peerSecret(root, vectors.origin, vectors.deviceId), transcript = decode(vectors.transcriptB64u);
  assert.equal(await link.verifyHostProof(secret, transcript, decode(vectors.hostProof)), true);
  const nonce = Uint8Array.from(Buffer.from(vectors.browserNonceHex, 'hex'));
  assert.equal(encode(await link.browserProof(secret, transcript, nonce)), vectors.browserProof);
  const ciphers = await link.channelCiphers(secret, transcript, nonce);
  assert.equal(encode(await ciphers.send.seal(new TextEncoder().encode('hello'))), vectors.frames.c2h0);
  assert.equal(new TextDecoder().decode(await ciphers.receive.open(decode(vectors.frames.h2c0))), 'hello');
  assert.equal(new TextDecoder().decode(await ciphers.receive.open(decode(vectors.frames.h2c1))), 'world!');
  assert.equal(new TextDecoder().decode(await ciphers.bulk.open(decode(vectors.frames.h2cBulk0))), 'hello');
});
test('Workspace status and switch stay on the SW-authenticated bridge port', async () => {
  const fixture = await workspaceFixture(), valid = new MessageChannel(), foreign = new MessageChannel(), wrongConnection = new MessageChannel();
  const received = [];
  valid.port1.onmessage = event => received.push(event.data); valid.port1.start();
  try {
    fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId }, ports: [foreign.port2], source: {} });
    fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId: 'b'.repeat(32) }, ports: [wrongConnection.port2], source: fixture.controller });
    foreign.port1.postMessage({ type: 'workspace-switch' }); wrongConnection.port1.postMessage({ type: 'workspace-switch' });
    fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId }, ports: [valid.port2], source: fixture.controller });
    await waitFor(() => received.length === 2);
    assert.equal(received[0].type, 'bridge-ready'); assert.equal(received[1].path, 'unknown');
    fixture.port.postMessage({ type: 'workspace-state', name: 'Fixture host', path: 'relay', details: { source: '192.168.1.5:50001', dtlsState: 'connected', verified: true, signaling: 'connected', url: 'turn:secret@relay.test' } });
    await waitFor(() => received.length === 3); assert.equal(received[2].path, 'relay');
    assert.equal(received[2].detailsAvailable, true);
    assert.equal(received[2].details.source, '192.168.1.5:50001'); assert.equal(received[2].details.verified, true);
    assert.equal(Object.hasOwn(received[2].details, 'url'), false);
    assert.equal(fixture.brokerMessages.length, 0);
    valid.port1.postMessage({ type: 'workspace-switch' });
    await waitFor(() => fixture.brokerMessages.length === 1); assert.equal(fixture.brokerMessages[0].type, 'workspace-switch');
    fixture.port.postMessage({ type: 'transport-closed', reason: 'Fixture disconnected' });
    await waitFor(() => received.length === 4); assert.equal(received[3].path, 'closed');
    assert.equal(received[3].details.source, undefined); assert.equal(received[3].details.verified, false);
    valid.port1.postMessage({ type: 'bridge-close' });
  } finally {
    fixture.close(); for (const channel of [valid, foreign, wrongConnection]) { channel.port1.close(); channel.port2.close(); }
  }
});

test('Legacy workspace snapshots identify missing diagnostics instead of treating them as failed verification', async () => {
  const fixture = await workspaceFixture(), channel = new MessageChannel(), received = [];
  channel.port1.onmessage = event => received.push(event.data); channel.port1.start();
  try {
    fixture.listeners.get('message')({ data: { type: 'connect-register', connectionId }, ports: [channel.port2], source: fixture.controller });
    await waitFor(() => received.length === 2);
    fixture.port.postMessage({ type: 'workspace-state', name: 'Brain', path: 'direct' });
    await waitFor(() => received.length === 3);
    assert.equal(received[2].path, 'direct'); assert.equal(received[2].detailsAvailable, false);
    fixture.port.postMessage({ type: 'workspace-state', name: 'Brain', path: 'direct', detailsAvailable: true, details: { verified: true, signaling: 'connected' } });
    await waitFor(() => received.length === 4); assert.equal(received[3].detailsAvailable, true); assert.equal(received[3].details.verified, true);
    fixture.port.postMessage({ type: 'workspace-state', name: 'Brain', path: 'direct' });
    await waitFor(() => received.length === 5); assert.equal(received[4].detailsAvailable, false); assert.equal(received[4].details.source, undefined);
  } finally { fixture.close(); channel.port1.close(); channel.port2.close(); }
});

test('Workspace and injected bridges use the same versioned module graph as the portal', async () => {
  const root = new URL('../src/Connect.Server/wwwroot/', import.meta.url);
  const start = await readFile(new URL('__connect/start.js', root), 'utf8');
  const version = /app\.js\?v=(\d+)/.exec(start)?.[1]; assert.ok(version);
  const index = await readFile(new URL('index.html', root), 'utf8');
  const workspace = await readFile(new URL('workspace.html', root), 'utf8');
  const worker = await readFile(new URL('sw.js', root), 'utf8');
  assert.ok(index.includes(`/__connect/start.js?v=${version}`));
  assert.ok(workspace.includes(`/__connect/workspace.js?v=${version}`));
  for (const file of ['bridge.js', 'socket-bridge.js']) assert.ok(worker.includes(`src="/__connect/${file}?v=${version}"`));
  for (const file of ['app.js', 'rtc.js', 'keys.js']) {
    const source = await readFile(new URL('__connect/' + file, root), 'utf8');
    for (const match of source.matchAll(/(?:from\s+|import\s+)['"]\.\/([^'"]+)['"]/g)) assert.ok(match[1].endsWith(`?v=${version}`), match[1]);
  }
});

async function previewFetchFixture() {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/bridge.js', import.meta.url), 'utf8');
  const requests = [], delays = [], listeners = new Map(); let broker;
  const location = { href: `https://workspace.example/remote/${connectionId}/`, host: 'workspace.example', origin: 'https://workspace.example' };
  const window = { fetch: async () => {}, open() {}, addEventListener: (type, callback) => listeners.set(type, callback), __tlbxSocketBridgeFactory: () => ({ WebSocket: class {}, receive() {}, closeAll() {} }) };
  const document = { currentScript: { dataset: { connection: connectionId, previewOrigin: 'https://preview.example' } }, readyState: 'loading', addEventListener() {}, querySelector: () => null, querySelectorAll: () => [], documentElement: {}, createElement: () => ({}), head: { append() {} } };
  const controller = { postMessage(message, ports) {
    broker = ports[0]; broker.onmessage = event => {
      if (event.data.type !== 'http') return;
      requests.push(event.data); const body = new ArrayBuffer(0);
      broker.postMessage({ type: 'http-result', id: event.data.id, status: 200, headers: {}, body }, [body]);
    }; broker.start(); broker.postMessage({ type: 'bridge-ready' });
  } };
  vm.runInNewContext(source, { window, document, navigator: { serviceWorker: { controller } }, location, MessageChannel, ArrayBuffer, URL, Request, Response, Headers, crypto, MutationObserver: class { observe() {} disconnect() {} }, setTimeout: (callback, delay) => { delays.push(delay); return setTimeout(callback, delay); }, clearTimeout });
  return { fetch: window.__tlbxConnectPreview.fetch, requests, delays, close() { listeners.get('pagehide')(); broker.close(); } };
}

test('Preview fetch preserves browser-generated multipart boundary and exact binary file bytes', async () => {
  const fixture = await previewFetchFixture();
  try {
    const bytes = Uint8Array.from({ length: 65539 }, (_, index) => index * 73 & 255), form = new FormData();
    form.append('label', 'binary upload'); form.append('file', new File([bytes], 'image-é.png', { type: 'image/png' }));
    const response = await fixture.fetch('https://preview.example/webpreview/fixture-route/upload', { method: 'POST', body: form });
    assert.equal(response.status, 200); assert.equal(fixture.requests.length, 1);
    const sent = fixture.requests[0]; assert.equal(fixture.delays.at(-1), 70000 + Math.ceil(sent.body.byteLength / 65536) * 1000); assert.equal(sent.surface, 'preview'); assert.equal(sent.previewRouteKey, 'fixture-route');
    assert.match(sent.headers['content-type'] || '', /^multipart\/form-data; boundary=/);
    const received = await new Request('https://upstream.example/upload', { method: 'POST', headers: sent.headers, body: sent.body }).formData();
    assert.equal(received.get('label'), 'binary upload'); assert.equal(received.get('file').name, 'image-é.png');
    assert.deepEqual(new Uint8Array(await received.get('file').arrayBuffer()), bytes);
  } finally { fixture.close(); }
});

test('Preview fetch preserves Blob MIME and accepts Request bodies without re-encoding', async () => {
  const fixture = await previewFetchFixture();
  try {
    const bytes = Uint8Array.of(0, 255, 128, 13, 10, 195, 169);
    await fixture.fetch('https://preview.example/webpreview/fixture-route/blob', { method: 'PUT', body: new Blob([bytes], { type: 'application/octet-stream' }) });
    const source = new Request('https://preview.example/webpreview/fixture-route/request', { method: 'POST', body: new File([bytes], 'binary.bin', { type: 'application/octet-stream' }) });
    await fixture.fetch(source);
    assert.equal(fixture.requests.length, 2);
    for (const sent of fixture.requests) { assert.equal(sent.headers['content-type'], 'application/octet-stream'); assert.deepEqual(new Uint8Array(sent.body), bytes); }
    assert.equal(fixture.requests[0].method, 'PUT'); assert.equal(fixture.requests[1].method, 'POST');
  } finally { fixture.close(); }
});

async function workerUploadFixture(preview, options = {}) {
  const file = preview ? 'preview-sw.js' : 'sw.js';
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/' + file, import.meta.url), 'utf8');
  const origin = preview ? 'https://preview.example' : 'https://workspace.example', route = 'fixture-route';
  const requests = [], delays = [], client = { url: origin + (preview ? `/p/${connectionId}/${route}/webpreview/${route}/page` : `/remote/${connectionId}/`) };
  const broker = { url: origin + (preview ? `/preview.html?connectionId=${connectionId}&routeKey=${route}` : `/workspace.html?connectionId=${connectionId}&deviceId=fixture`), postMessage(message, ports) {
    requests.push({ ...message, body: message.body && new Uint8Array(message.body).slice() });
    const body = options.documentPolicy !== undefined ? new TextEncoder().encode('<html><head></head><body>preview</body></html>').buffer : message.body ? new Uint8Array(message.body).slice().buffer : new ArrayBuffer(0);
    const headers = options.documentPolicy !== undefined ? { 'content-type': 'text/html', 'content-security-policy': options.documentPolicy } : { 'content-type': 'application/octet-stream' };
    const response = options.response?.(message) || { status: 200, headers, body };
    ports[0].postMessage({ type: 'http-result', id: message.id, ...response }, [response.body]); ports[0].close();
  } };
  const self = { location: { origin }, addEventListener() {}, clients: { get: async () => client, matchAll: async () => [broker] } };
  const context = { self, URL, Request, Response, Headers, MessageChannel, AbortSignal, crypto, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, btoa, fetch: async () => ({ json: async () => ({ previewOrigin: options.previewOrigin || origin, publicOrigin: 'https://portal.example', workspaceOrigin: 'https://workspace.example' }) }), setTimeout: (callback, delay) => { delays.push(delay); return setTimeout(callback, delay); }, clearTimeout };
  vm.runInNewContext(source + '\nglobalThis.forwardUpload = remoteFetch;', context);
  context.caches = options.caches;
  return { origin, requests, delays, broker, client, async forward(request) {
    const pending = [];
    const response = await context.forwardUpload({ request, clientId: 'fixture-client', waitUntil: operation => pending.push(operation) });
    await Promise.all(pending);
    return response;
  } };
}

test('Workspace startup assets reuse host-validated bytes across connections and stay scoped by device and version', async () => {
  const entries = new Map(), cache = {
    async match(key) { return entries.get(key)?.clone(); },
    async put(key, response) { entries.set(key, response); },
  };
  let etag = '"build-a"', cacheControl = 'public, max-age=0, must-revalidate';
  const fixture = await workerUploadFixture(false, {
    caches: { open: async () => cache },
    response(message) {
      if (message.headers['if-none-match'] === etag) return { status: 304, headers: { etag }, body: new ArrayBuffer(0) };
      const mime = message.path.startsWith('/css/') ? 'text/css' : 'text/javascript';
      return { status: 200, headers: { etag, 'cache-control': cacheControl, 'content-type': mime, vary: 'Accept-Encoding' }, body: new TextEncoder().encode(etag).buffer };
    },
  });
  const device = (id, connection = connectionId) => {
    fixture.broker.url = `${fixture.origin}/workspace.html?connectionId=${connection}&deviceId=${id.repeat(32)}`;
    fixture.client.url = `${fixture.origin}/remote/${connection}/`;
  };
  const load = async (path = '/js/terminal.min.js?v=0123456789ab', destination = 'script') => {
    const request = new Request(fixture.origin + path);
    Object.defineProperty(request, 'destination', { value: destination });
    const response = await fixture.forward(request);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('x-tlbx-asset-version'), null);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(await response.text(), etag);
    return fixture.requests.at(-1).headers['if-none-match'];
  };
  device('a');
  assert.equal(await load(), undefined);
  device('a', 'r'.repeat(22));
  assert.equal(await load(), '"build-a"');
  etag = '"rebuild-a"';
  assert.equal(await load(), '"build-a"');
  assert.equal(await load(), '"rebuild-a"');
  assert.equal(await load('/js/terminal.min.js?v=0123456789ac'), undefined);
  assert.equal(entries.size, 1);
  assert.equal(await load('/js/terminal.min.js', 'script'), undefined);
  assert.equal(await load('/js/terminal.min.js?v=0123456789ac', ''), undefined);
  assert.equal(await load('/api/sessions?v=0123456789ab'), undefined);
  assert.equal(await load('/css/app.css?v=0123456789ac', 'style'), undefined);
  assert.equal(await load('/css/app.css?v=0123456789ac', 'style'), '"rebuild-a"');
  device('b');
  cacheControl = 'private, no-store';
  assert.equal(await load(), undefined);
  assert.equal(await load(), undefined);
  assert.equal(entries.size, 2);
});

for (const preview of [false, true]) test(`${preview ? 'Isolated preview' : 'Workspace'} service worker preserves multipart boundary and all uploaded bytes`, async () => {
  const fixture = await workerUploadFixture(preview), bytes = Uint8Array.from({ length: 65539 }, (_, index) => index * 73 & 255);
  const form = new FormData(); form.append('caption', 'ä binary'); form.append('file', new File([bytes], 'fixture.png', { type: 'image/png' }));
  const request = new Request(fixture.origin + '/api/upload', { method: 'POST', body: form, headers: { authorization: 'must-not-cross', 'x-fixture': 'preserved' } });
  const expected = new Uint8Array(await request.clone().arrayBuffer()), response = await fixture.forward(request);
  assert.equal(response.status, 200); assert.equal(fixture.requests.length, 1);
  const sent = fixture.requests[0]; assert.equal(fixture.delays[0], (preview ? 80000 : 70000) + Math.ceil(expected.byteLength / 65536) * 1000); assert.deepEqual(sent.body, expected); assert.equal(sent.headers.authorization, undefined); assert.equal(sent.headers['x-fixture'], 'preserved');
  const received = await new Request('https://upstream.example/upload', { method: 'POST', headers: sent.headers, body: sent.body }).formData();
  assert.equal(received.get('caption'), 'ä binary'); assert.deepEqual(new Uint8Array(await received.get('file').arrayBuffer()), bytes);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), expected);
});

test('Preview fetch rejects a body over the existing20MiB transport limit before sending it', async () => {
  const fixture = await previewFetchFixture();
  try {
    const response = await fixture.fetch('https://preview.example/webpreview/fixture-route/upload', { method: 'POST', body: new Blob([new Uint8Array(20 * 1024 * 1024 + 1)]) });
    assert.equal(response.status, 413); assert.equal(fixture.requests.length, 0);
  } finally { fixture.close(); }
});

async function rtcClockFixture(compression = true) {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/rtc.js', import.meta.url), 'utf8');
  const timers = new Map(); let now = 0, nextTimer = 0;
  const schedule = (callback, delay, interval = false) => { const id = ++nextTimer; timers.set(id, { callback, delay, due: now + delay, interval }); return id; };
  class Channel extends EventTarget { readyState = 'open'; bufferedAmount = 0; frames = []; send(frame) { this.frames.push(new Uint8Array(frame).slice()); this.bufferedAmount += frame.byteLength; } close() { this.readyState = 'closed'; } }
  class Peer extends EventTarget { connectionState = 'connected'; iceConnectionState = 'connected'; channel = new Channel(); createDataChannel() { return this.channel; } async getStats() { return new Map(); } close() { this.connectionState = 'closed'; } }
  const context = { DecompressionStream: compression ? globalThis.DecompressionStream : undefined, ReadableStream: globalThis.ReadableStream, connectionTiming() {}, EventTarget, Event, CustomEvent, TextEncoder, TextDecoder, ArrayBuffer, DataView, Uint8Array, Map, Date: { now: () => now }, crypto, RTCPeerConnection: Peer, console: { warn() {} }, setTimeout: (callback, delay) => schedule(callback, delay), clearTimeout: id => timers.delete(id), setInterval: (callback, delay) => schedule(callback, delay, true), clearInterval: id => timers.delete(id) };
  vm.runInNewContext(source.replace(/^import[^\n]*\n/gm, '').replaceAll('export ', '') + '\nglobalThis.Connection = WorkspaceConnection;', context);
  return { Connection: context.Connection, timers,
    create() { const connection = new context.Connection(connectionId, [], false, { root: {} }); connection.authenticated = true; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } }; return connection; },
    advance(milliseconds) { now += milliseconds; for (const [id, timer] of [...timers]) if (timer.due <= now && timers.has(id)) { if (timer.interval) timer.due = now + timer.delay; else timers.delete(id); timer.callback(); } },
  };
}
function fragment(id, offset, total, bytes) {
  const frame = new Uint8Array(13 + bytes.length), view = new DataView(frame.buffer); frame[0] = 1; view.setUint32(1, id, true); view.setUint32(5, offset, true); view.setUint32(9, total, true); frame.set(bytes, 13); return frame.buffer;
}

test('The download channel is negotiated only by authenticated hosts that advertise it', async () => {
  const fixture = await rtcClockFixture();
  for (const advertised of [undefined, true]) {
    const connection = fixture.create(), channels = [];
    connection.peer.createDataChannel = (label, options) => {
      channels.push([label, options.ordered]);
      return Object.assign(new EventTarget(), { close() {} });
    };
    connection.authenticated = false; connection.authState = 'proofSent'; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } };
    const bytes = new TextEncoder().encode(JSON.stringify({ type: 'authOk', bulkHttp: advertised }));
    try {
      await assert.rejects(connection.receive(fragment(1, 0, bytes.length, bytes), true), /Schlüsselnachweises/);
      assert.equal(channels.length, 0);
      await connection.receive(fragment(1, 0, bytes.length, bytes));
      assert.deepEqual(channels, advertised ? [['tlbx-bulk', true]] : []);
    } finally { connection.close(); }
  }
});

test('A failed optional channel reconnects without negotiating it again in the current tab', async () => {
  const fixture = await rtcClockFixture(), created = [];
  const bytes = new TextEncoder().encode(JSON.stringify({ type: 'authOk', bulkHttp: true }));
  async function authenticate() {
    const connection = fixture.create();
    connection.authenticated = false; connection.authState = 'proofSent'; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } };
    connection.peer.createDataChannel = () => {
      const channel = Object.assign(new EventTarget(), { close() {} });
      created.push(channel);
      return channel;
    };
    await connection.receive(fragment(1, 0, bytes.length, bytes));
    return connection;
  }
  const first = await authenticate();
  created[0].dispatchEvent(new Event('close'));
  assert.equal(first.closed, true);
  const replacement = await authenticate();
  try { assert.equal(created.length, 1); }
  finally { replacement.close(); }
});

test('A download may reassemble concurrently with terminal traffic, and cannot inject socket data or mix channels', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create();
  const encode = value => new TextEncoder().encode(JSON.stringify(value));
  const terminal = encode({ type: 'ws-data', id: 'terminal', data: 'echo' });
  const response = { type: 'http-result', id: 'download', body: 'fixture'.repeat(40) };
  const bytes = encode(response), order = [];
  connection.addEventListener('message', event => order.push(event.detail.data));
  connection.pending.set('download', { resolve(message) { order.push(message.body); }, reject() {} });
  try {
    await connection.receive(fragment(1, 0, bytes.length, bytes.slice(0, 20)), true);
    await connection.receive(fragment(2, 0, terminal.length, terminal));
    assert.deepEqual(order, ['echo']);
    await assert.rejects(connection.receive(fragment(1, 20, bytes.length, bytes.slice(20))), /Transportreihenfolge/);
    await assert.rejects(connection.receive(fragment(3, 0, terminal.length, terminal), true), /Download-Datenkanal/);
    await connection.receive(fragment(1, 20, bytes.length, bytes.slice(20)), true);
    assert.deepEqual(order, ['echo', response.body]);
  } finally { connection.close(); }
});

test('Continuously progressing receive assemblies survive the old60s deadline but true idle still closes them', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create(), data = new TextEncoder().encode(JSON.stringify({ type: 'ws-data', id: 'fixture', data: 'x'.repeat(300) }));
  try {
    await connection.receive(fragment(1, 0, data.length, data.slice(0, 50)));
    fixture.advance(40000); await connection.receive(fragment(1, 50, data.length, data.slice(50, 100)));
    fixture.advance(25000); assert.equal(connection.closed, false); assert.equal(connection.partial.size, 1);
    fixture.advance(36000); assert.equal(connection.closed, true); assert.equal(connection.partial.size, 0);
  } finally { connection.close(); }
});

test('Send backpressure follows real drain progress beyond15s and fails actual no-progress waits', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create();
  try {
    connection.authenticated = false;
    connection.channel.bufferedAmount = 200000; let settled = false, drainFailure;
    const draining = connection.drain(100000).then(() => { settled = true; }, error => { settled = true; drainFailure = error; });
    for (let index = 0; index < 20; index++) { connection.channel.bufferedAmount -= 1000; fixture.advance(1000); await Promise.resolve(); }
    assert.equal(settled, false); assert.equal(connection.closed, false);
    connection.channel.bufferedAmount = 0; connection.channel.dispatchEvent(new Event('bufferedamountlow')); await draining; assert.equal(drainFailure, undefined);
    connection.channel.bufferedAmount = 200000;
    const stalled = connection.drain(100000); fixture.advance(16000); await assert.rejects(stalled, /keine Daten/);
    assert.equal(connection.pending.size, 0);
  } finally { connection.close(); }
});

test('HTTP and control fragments interleave with exact bytes, unique IDs and preserved WS ordering', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create();
  try {
    const upload = { type: 'http', id: 'upload', body: 'a'.repeat(400000) };
    const sending = connection.send(upload, 100000); await Promise.resolve();
    const first = connection.send({ type: 'ws-data', id: 'mux', data: 'first' }, 100000);
    const ping = connection.send({ type: 'http', id: 'ping', method: 'GET', path: '/api/version' }, 100000);
    const second = connection.send({ type: 'ws-data', id: 'mux', data: 'second' }, 100000);
    for (let index = 0; index < 40; index++) { connection.channel.bufferedAmount = 0; connection.channel.dispatchEvent(new Event('bufferedamountlow')); await Promise.resolve(); await Promise.resolve(); }
    await Promise.all([sending, first, ping, second]);
    const assemblies = new Map(), completed = []; let maximum = 0;
    for (const frame of connection.channel.frames) {
      const view = new DataView(frame.buffer), id = view.getUint32(1, true), offset = view.getUint32(5, true), total = view.getUint32(9, true);
      if (!assemblies.has(id)) assemblies.set(id, { bytes: new Uint8Array(total), offset: 0 }); maximum = Math.max(maximum, assemblies.size);
      const partial = assemblies.get(id); assert.equal(offset, partial.offset); partial.bytes.set(frame.slice(13), offset); partial.offset += frame.length - 13;
      if (partial.offset === total) { completed.push(JSON.parse(new TextDecoder().decode(partial.bytes))); assemblies.delete(id); }
    }
    assert.ok(completed.findIndex(message => message.type === 'ws-data') < completed.findIndex(message => message.id === 'upload'));
    assert.deepEqual(completed.filter(message => message.type === 'ws-data').map(message => message.data), ['first', 'second']);
    assert.ok(completed.findIndex(message => message.id === 'ping') < completed.findIndex(message => message.id === 'upload'));
    assert.deepEqual(completed.find(message => message.id === 'upload'), upload); assert.ok(maximum <= 2); assert.equal(assemblies.size, 0);
  } finally { connection.close(); }
});

test('HTTP upload gets its size budget but response waiting begins only after the send completes', async () => {
  const fixture = await rtcClockFixture(); let completeSend;
  const connection = { authenticated: true, pending: new Map(), send: () => new Promise(resolve => { completeSend = resolve; }) };
  let expired = false; const request = fixture.Connection.prototype.request.call(connection, { method: 'POST', body: 'fixture' }, 380000).catch(error => { expired = true; return error; });
  fixture.advance(70000); assert.equal(expired, false); completeSend(); await Promise.resolve(); await Promise.resolve();
  fixture.advance(59000); await Promise.resolve(); assert.equal(expired, false);
  fixture.advance(1000); await Promise.resolve(); assert.equal(expired, true); await request; assert.equal(connection.pending.size, 0);
});

test('Enqueueing bytes alone is not a health proof; observed transport drain is', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create();
  try {
    connection.authenticated = false; fixture.advance(6000); connection.authenticated = true;
    await connection.sendMessage({ type: 'ws-data', id: 'mux', data: 'fixture' }, 20000);
    assert.equal(connection.lastActivityAt, 0); assert.equal(connection.hasRecentActivity(), false);
    fixture.advance(100); connection.channel.bufferedAmount = 0;
    assert.equal(connection.hasRecentActivity(), true); assert.equal(connection.lastActivityAt, 6100);
  } finally { connection.close(); }
});

test('Reload accelerators reload only the inner preview document, leaving parent and unrelated keys untouched', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/preview-bridge.js', import.meta.url), 'utf8');
  const listeners = new Map(); let broker, reloads = 0;
  const window = { parent: { postMessage(_message, _origin, ports) { broker = ports[0]; }, location: { reload() { throw new Error('Parent reload forbidden'); } } }, location: { reload() { reloads++; } }, addEventListener: (type, callback) => listeners.set(type, callback), __tlbxSocketBridgeFactory: () => ({ WebSocket: class {}, receive() {}, closeAll() {} }) };
  const location = { href: `https://preview.example/p/${connectionId}/fixture-route/webpreview/fixture-route/page`, host: 'preview.example', origin: 'https://preview.example' };
  try {
    vm.runInNewContext(source, { window, document: { currentScript: { dataset: { connection: connectionId, route: 'fixture-route' } } }, navigator: {}, location, URL, MessageChannel });
    const keys = [{ key: 'F5' }, { key: 'r', ctrlKey: true }, { key: 'R', metaKey: true }, { key: 'F5', shiftKey: true }, { key: 'r' }, { key: 'r', ctrlKey: true, altKey: true }];
    for (const [index, modifiers] of keys.entries()) {
      const event = { ...modifiers, prevented: false, stopped: false, preventDefault() { this.prevented = true; }, stopPropagation() { this.stopped = true; } };
      listeners.get('keydown')(event); assert.equal(event.prevented, index < 4); assert.equal(event.stopped, index < 4);
    }
    assert.equal(reloads, 4);
  } finally { listeners.get('pagehide')?.(); broker?.close(); }
});

test('Isolated preview rehosting replaces only the exact native opaque-origin sandbox and preserves upstream constraints', async () => {
  const nativePolicies = ['sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads', 'sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads allow-top-navigation-by-user-activation'];
  for (const native of nativePolicies) for (const retainUpstream of [false, true]) {
    const policy = retainUpstream ? `sandbox allow-forms; ${native}; connect-src https://upstream.example` : native;
    const fixture = await workerUploadFixture(true, { documentPolicy: policy });
    const request = new Request(`${fixture.origin}/p/${connectionId}/fixture-route/webpreview/fixture-route/page`); Object.defineProperty(request, 'mode', { value: 'navigate' });
    const response = await fixture.forward(request), restored = response.headers.get('content-security-policy');
    assert.equal(response.status, 200); assert.ok(!restored.includes(native)); assert.match(restored, /frame-ancestors 'self' https:\/\/portal\.example https:\/\/workspace\.example/);
    if (retainUpstream) { assert.match(restored, /sandbox allow-forms/); assert.match(restored, /connect-src https:\/\/upstream\.example/); }
  }
  const wrongOrigin = await workerUploadFixture(true, { documentPolicy: nativePolicies[0], previewOrigin: 'https://other.example' });
  const request = new Request(`${wrongOrigin.origin}/p/${connectionId}/fixture-route/webpreview/fixture-route/page`); Object.defineProperty(request, 'mode', { value: 'navigate' });
  await assert.rejects(wrongOrigin.forward(request), /Invalid preview origin/);
});

test('Preview rehosting does not invent script or eval restrictions and retains real upstream restrictions', async () => {
  const sandbox = 'sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads';
  const policies = [
    { source: sandbox, restricted: false, wasmAllowed: false },
    { source: `${sandbox}; connect-src https://upstream.example`, restricted: false, wasmAllowed: false },
    { source: `${sandbox}; default-src 'self'`, restricted: true, wasmAllowed: false },
    { source: `${sandbox}; script-src 'self'`, restricted: true, wasmAllowed: false },
    { source: `${sandbox}; script-src 'self' 'wasm-unsafe-eval'`, restricted: true, wasmAllowed: true },
  ];
  for (const policy of policies) {
    const fixture = await workerUploadFixture(true, { documentPolicy: policy.source });
    const request = new Request(`${fixture.origin}/p/${connectionId}/fixture-route/webpreview/fixture-route/page`); Object.defineProperty(request, 'mode', { value: 'navigate' });
    const response = await fixture.forward(request), restored = response.headers.get('content-security-policy');
    assert.equal(response.status, 200); assert.equal(/(?:^|;)\s*script-src\s/.test(restored), policy.restricted);
    assert.equal(restored.includes("'wasm-unsafe-eval'"), policy.wasmAllowed); assert.ok(!restored.includes("'unsafe-eval'"));
    if (policy.restricted) { assert.match(restored, /script-src 'self'[^;]*'nonce-/); }
    if (policy.source.includes('default-src')) assert.match(restored, /default-src 'self'/);
    if (policy.source.includes('connect-src')) assert.match(restored, /connect-src https:\/\/upstream\.example/);
  }
});

test('A transient disconnected ICE state recovers without closing the data channel', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create();
  connection.request = async () => ({ status: 200 });
  try {
    connection.peer.connectionState = 'disconnected'; connection.peer.dispatchEvent(new Event('connectionstatechange'));
    fixture.advance(2000); assert.equal(connection.closed, false);
    connection.peer.connectionState = 'connected'; connection.peer.dispatchEvent(new Event('connectionstatechange'));
    fixture.advance(15000); await Promise.resolve(); assert.equal(connection.closed, false);
    connection.channel.dispatchEvent(new Event('close')); assert.equal(connection.closed, true);
  } finally { connection.close(); }
});

test('Delayed health HTTP cannot close a tunnel receiving terminal traffic; concurrent probes share one request', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create(); let rejectProbe, requests = 0;
  connection.request = () => { requests++; return new Promise((_resolve,reject) => { rejectProbe = reject; }); };
  try {
    fixture.advance(6000); const probe = connection.probeHealth();
    assert.equal(probe, connection.probeHealth()); assert.equal(requests, 1);
    fixture.advance(12000);
    const data = new TextEncoder().encode(JSON.stringify({ type: 'ws-data', id: 'mux', data: 'terminal' }));
    await connection.receive(fragment(12,0,data.length,data));
    rejectProbe(new Error('Delayed HTTP')); await probe;
    assert.equal(connection.closed, false); assert.equal(connection.healthFailures, 0);
  } finally { connection.close(); }
});

test('A genuinely silent data path closes after two unanswered probes, without replaying input', async () => {
  const fixture = await rtcClockFixture(), connection = fixture.create(); let rejectProbe;
  connection.request = () => new Promise((_resolve,reject) => { rejectProbe = reject; });
  try {
    fixture.advance(6000); let probe = connection.probeHealth();
    fixture.advance(15000); rejectProbe(new Error('No reply')); await probe;
    assert.equal(connection.closed, false); assert.equal(connection.healthFailures, 1);
    probe = connection.probeHealth(); fixture.advance(15000); rejectProbe(new Error('No reply')); await probe;
    assert.equal(connection.closed, true); assert.equal(connection.channel.frames.length, 0);
  } finally { connection.close(); }
});

test('Preview transport failures identify stage and asset without exposing route capability or query secrets', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/preview-sw.js', import.meta.url), 'utf8');
  const context = { self: { location: { origin: 'https://preview.example' }, addEventListener() {} }, URL, Response, Map, Set };
  vm.runInNewContext(source + '\nglobalThis.failure = previewFailure;', context);
  const response = context.failure(new Request('https://preview.example/webpreview/private-route/_access/private-id/private-token/js/app.js?secret=value'), new Error('Preview request timed out'));
  const body = await response.text();
  assert.equal(response.status, 502); assert.equal(response.headers.get('X-Tlbx-Failure-Stage'), 'link-preview-transport');
  assert.match(body, /GET \/js\/app.js/); assert.match(body, /Preview request timed out/);
  for (const secret of ['private-route','private-id','private-token','secret=value']) assert.ok(!body.includes(secret));
});

test('Returning to a tab preserves an in-flight handshake and probes the same established connection', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/app.js', import.meta.url), 'utf8');
  const start = source.indexOf('function wakeConnection('), end = source.indexOf('\nasync function connect(', start);
  let probes = 0, reconnects = 0;
  const connection = { authenticated: false, hasRecentActivity: () => false, probeHealth: () => { probes++; } };
  const context = { document: { hidden: false }, recoveryEnabled: true, reconnectAttempt: null, active: connection, scheduleReconnect() { reconnects++; } };
  vm.runInNewContext(source.slice(start,end) + '\nglobalThis.wake = wakeConnection;', context);
  context.wake(); assert.equal(probes, 0); assert.equal(reconnects, 0);
  connection.authenticated = true; context.wake(); assert.equal(probes, 1); assert.equal(reconnects, 0);
  context.reconnectAttempt = {}; context.wake(); assert.equal(probes, 1);
  context.reconnectAttempt = null; connection.closed = true; context.wake(); assert.equal(reconnects, 1);
});

test('Preview console reports the detailed failure once per cause without printing capability URLs', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/preview.js', import.meta.url), 'utf8');
  const start = source.indexOf('const reportedFailures ='), end = source.indexOf('function forwardHttp', start);
  const logged = [], context = { Headers, TextDecoder, console: { error: (...args) => logged.push(args) } };
  vm.runInNewContext(source.slice(start,end) + '\nglobalThis.report = reportPreviewFailure;', context);
  const message = { type: 'http-result', status: 502, headers: { 'X-Tlbx-Failure-Stage': 'host-to-application' }, body: new TextEncoder().encode('Cause: Socket: ConnectionRefused').buffer };
  const entry = { path: '/webpreview/secret-route/_access/secret-id/secret-token/js/app.js?token=secret' };
  context.report(message,entry); context.report(message,entry);
  assert.equal(logged.length, 1); assert.equal(logged[0][1].resource, '/js/app.js'); assert.match(logged[0][1].cause, /ConnectionRefused/);
  assert.ok(!JSON.stringify(logged).includes('secret'));
});


test('Negotiated gzip HTTP responses preserve binary bytes and legacy uncompressed responses', async () => {
  const original = Uint8Array.from({ length: 150001 }, (_, index) => index * 73 & 255);
  const compressed = gzipSync(original).toString('base64');
  assert.deepEqual(await decodeHttpBody(compressed, 'gzip'), original);
  assert.deepEqual(await decodeHttpBody(Buffer.from(original).toString('base64')), original);
  await assert.rejects(decodeHttpBody(compressed, 'unknown'), /Kompression/);
  await assert.rejects(decodeHttpBody('not-a-gzip-stream', 'gzip'));
});
test('HTTP decompression rejects a tiny payload expanding beyond the20MiB response limit', async () => {
  const compressed = gzipSync(new Uint8Array(20 * 1024 * 1024 + 1)).toString('base64');
  await assert.rejects(decodeHttpBody(compressed, 'gzip'), /zu groß/);
});

test('Gzip is enabled only when the authenticated host advertises it and the browser supports it', async () => {
  for (const [advertised, supported, expected] of [[undefined,true,undefined],['gzip',true,'gzip'],['gzip',false,undefined],['unknown',true,undefined]]) {
    const fixture = await rtcClockFixture(supported), connection = fixture.create();
    connection.authenticated = false; connection.authState = 'proofSent'; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } };
    const body = new TextEncoder().encode(JSON.stringify({type:'authOk',bodyEncoding:advertised}));
    await connection.receive(fragment(1,0,body.length,body));
    assert.equal(connection.bodyEncoding, expected);
    connection.close();
  }
});

test('Transport bias defaults to direct-first, persists in localStorage, and honors transport=relay override', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/app.js', import.meta.url), 'utf8');
  const start = source.indexOf('const TRANSPORT_BIAS_KEY ='), end = source.indexOf('trackWorkspaceViewport', start);
  const store = new Map();
  const context = {
    location: { search: '' },
    URLSearchParams,
    localStorage: {
      getItem: key => store.has(key) ? store.get(key) : null,
      setItem: (key, value) => { store.set(key, String(value)); },
    },
    $: () => null,
    text() {},
  };
  vm.runInNewContext(source.slice(start, end) + '\nglobalThis.api = { readTransportBias, saveTransportBias, effectiveTransportBias, DIRECT_FIRST_TIMEOUT_MS };', context);
  assert.equal(context.api.DIRECT_FIRST_TIMEOUT_MS, 6000);
  assert.equal(context.api.readTransportBias(), 'direct-first');
  assert.equal(context.api.effectiveTransportBias(), 'direct-first');
  context.api.saveTransportBias('balanced');
  assert.equal(context.api.readTransportBias(), 'balanced');
  assert.equal(context.api.effectiveTransportBias(), 'balanced');
  context.api.saveTransportBias('invalid-value');
  assert.equal(context.api.readTransportBias(), 'direct-first');
  context.api.saveTransportBias('relay-only');
  assert.equal(context.api.effectiveTransportBias(), 'relay-only');
  context.api.saveTransportBias('direct-first');
  context.location.search = '?transport=relay';
  assert.equal(context.api.effectiveTransportBias(), 'relay-only');
});

test('Direct-only WorkspaceConnection marks pre-auth ICE failures and timeouts for TURN fallback', async () => {
  const fixture = await rtcClockFixture(true);
  const connection = new fixture.Connection('id-direct-1', [{ urls: ['stun:stun.test:3478'] }], false, { root: {} }, { directOnly: true, directTimeoutMs: 12000 });
  const failures = [];
  connection.addEventListener('failure', event => failures.push(event.detail));
  connection.peer.iceConnectionState = 'failed';
  connection.peer.dispatchEvent(new Event('iceconnectionstatechange'));
  assert.equal(failures.length, 1);
  assert.equal(failures[0].directFallback, true);
  assert.equal(connection.closed, true);

  const authConn = new fixture.Connection('id-direct-2', [{ urls: ['stun:stun.test:3478'] }], false, { root: {} }, { directOnly: true, directTimeoutMs: 12000 });
  const authFailures = [];
  authConn.addEventListener('failure', event => authFailures.push(event.detail));
  await authConn.onSignal(JSON.stringify({ type: 'state', state: 'authentication-timeout' }));
  assert.equal(authFailures.length, 1);
  assert.notEqual(authFailures[0].directFallback, true);
});

test('ICE telemetry summarizes candidate types and pairs without leaking IP addresses', () => {
  assert.deepEqual(parseCandidateTelemetry('candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host'), { type: 'host', protocol: 'udp', family: 'ipv4' });
  assert.deepEqual(parseCandidateTelemetry('a=candidate:2 1 udp 1686052607 203.0.113.5 40000 typ srflx raddr 0.0.0.0 rport 0'), { type: 'srflx', protocol: 'udp', family: 'ipv4' });
  assert.deepEqual(parseCandidateTelemetry('candidate:3 1 udp 2122260223 abcdef.local 51000 typ host'), { type: 'host', protocol: 'udp', family: 'mdns' });
  assert.deepEqual(parseCandidateTelemetry('candidate:4 1 tcp 1518280447 2001:db8::1 9 typ host tcptype active'), { type: 'host', protocol: 'tcp', family: 'ipv6-global' });
  assert.deepEqual(parseCandidateTelemetry('candidate:5 1 udp 1686052607 fe80::1 40000 typ host'), { type: 'host', protocol: 'udp', family: 'ipv6-ll' });
  assert.deepEqual(parseCandidateTelemetry('candidate:6 1 udp 1686052607 fd12:3456::1 40000 typ host'), { type: 'host', protocol: 'udp', family: 'ipv6-ula' });
  assert.equal(prioritizeIpv6Candidate('candidate:2 1 udp 1686052607 2001:db8::1 40000 typ srflx raddr :: rport 0'), 'candidate:2 1 udp 2122260223 2001:db8::1 40000 typ srflx raddr :: rport 0');
  assert.equal(prioritizeIpv6Candidate('candidate:1 1 udp 1686052607 203.0.113.5 40000 typ srflx raddr 0.0.0.0 rport 0'), 'candidate:1 1 udp 1686052607 203.0.113.5 40000 typ srflx raddr 0.0.0.0 rport 0');
  const text = formatIceTelemetry([{
    mode: 'direct-only', outcome: 'direct-fallback', durationMs: 12000,
    local: { 'host:udp:mdns': 1 }, remote: { 'srflx:udp:ipv4': 1 },
    errors: [{ code: 701, scheme: 'stun', ms: 420 }],
    pairs: [{ local: 'host', remote: 'srflx', family: 'ipv4', proto: 'udp', relayProto: '', state: 'failed', sent: 5, recv: 0, reqRecv: 0, nom: false }],
  }]);
  assert.match(text, /P1\[direct-only\/direct-fallback 12000ms\]/);
  assert.match(text, /ERR\(701\(stun\)@420ms\)/);
  assert.match(text, /host->srflx\[ipv4\/udp:failed s=5 r=0 in=0\]/);
  assert.ok(!text.includes('192.168') && !text.includes('203.0.113'));
});

function binaryFrame(id, metadata, payload, offset = 0, total = null) {
  const metaBytes = new TextEncoder().encode(JSON.stringify(metadata));
  const packed = new Uint8Array(4 + metaBytes.length + payload.length);
  new DataView(packed.buffer).setUint32(0, metaBytes.length, true);
  packed.set(metaBytes, 4);
  packed.set(payload, 4 + metaBytes.length);
  const frame = new Uint8Array(13 + packed.length), view = new DataView(frame.buffer);
  frame[0] = 2; view.setUint32(1, id, true); view.setUint32(5, offset, true); view.setUint32(9, total ?? packed.length, true);
  frame.set(packed, 13);
  return frame.buffer;
}

test('Binary frames (v2) are negotiated on authOk, transfer raw HTTP/WS bytes without Base64, and use ping/pong health probes', async () => {
  const fixture = await rtcClockFixture(true);
  const connection = fixture.create();
  connection.authenticated = false; connection.authState = 'proofSent'; connection.ciphers = { send: { seal: async f => f }, receive: { open: async f => f }, bulk: { open: async f => f } };
  try {
    await assert.rejects(connection.receive(binaryFrame(1, { type: 'http-result', id: 'early' }, Uint8Array.of(1, 2))), /Transportgrenzen/);
    const authOk = new TextEncoder().encode(JSON.stringify({ type: 'authOk', bodyEncoding: 'gzip', binaryFrames: true }));
    await connection.receive(fragment(2, 0, authOk.length, authOk));
    assert.equal(connection.binaryFrames, true);
    assert.equal(connection.supportsPing, true);

    const upload = Uint8Array.of(0, 1, 254, 255, 42);
    await connection.send({ type: 'ws-data', id: 'mux', binary: true }, Date.now() + 5000, upload);
    const sent = connection.channel.frames.at(-1);
    assert.equal(sent[0], 2);
    const metaLen = new DataView(sent.buffer, sent.byteOffset + 13, 4).getUint32(0, true);
    const sentMeta = JSON.parse(new TextDecoder().decode(sent.subarray(17, 17 + metaLen)));
    assert.equal(sentMeta.type, 'ws-data');
    assert.equal(sentMeta.data, undefined);
    assert.deepEqual(sent.subarray(17 + metaLen), upload);

    const receivedWs = [];
    connection.addEventListener('message', event => receivedWs.push(event.detail));
    const terminalBytes = new TextEncoder().encode('hello binary terminal '.repeat(200));
    await connection.receive(binaryFrame(3, { type: 'ws-data', id: 'mux', binary: false, bodyEncoding: 'gzip' }, new Uint8Array(gzipSync(terminalBytes))));
    assert.equal(receivedWs.length, 1);
    assert.equal(receivedWs[0].data, undefined);
    assert.equal(receivedWs[0].bodyEncoding, undefined);
    assert.ok(receivedWs[0].rawData instanceof ArrayBuffer);
    assert.deepEqual(new Uint8Array(receivedWs[0].rawData), terminalBytes);

    let resolvedHttp = null;
    connection.pending.set('bin-http', { resolve(msg) { resolvedHttp = msg; }, reject() {}, timer: 0 });
    await connection.receive(binaryFrame(4, { type: 'http-result', id: 'bin-http', status: 200, headers: {} }, upload));
    assert.deepEqual(await decodeHttpBody(resolvedHttp.rawBody, resolvedHttp.bodyEncoding), upload);

    connection.request = () => { throw new Error('HTTP probe must not run when ping/pong is supported'); };
    fixture.advance(25000);
    const probe = connection.probeHealth();
    await connection.sendChain;
    const pingFrame = connection.channel.frames.at(-1);
    assert.equal(pingFrame[0], 1);
    const pingMsg = JSON.parse(new TextDecoder().decode(pingFrame.subarray(13)));
    assert.equal(pingMsg.type, 'ping');
    const pong = new TextEncoder().encode(JSON.stringify({ type: 'pong', id: pingMsg.id }));
    await connection.receive(fragment(5, 0, pong.length, pong));
    await probe;
    assert.equal(connection.closed, false);
  } finally { connection.close(); }
});

test('Direct-only WorkspaceConnection settles quickly after ICE gathering completes without connecting', async () => {
  const fixture = await rtcClockFixture(true);
  const connection = new fixture.Connection('id-gather-1', [{ urls: ['stun:stun.test:3478'] }], false, { root: {} }, { directOnly: true, directTimeoutMs: 6000 });
  const failures = [];
  connection.addEventListener('failure', event => failures.push(event.detail));
  try {
    connection.peer.connectionState = 'connecting';
    connection.peer.iceGatheringState = 'complete';
    connection.peer.dispatchEvent(new Event('icegatheringstatechange'));
    fixture.advance(2400);
    await Promise.resolve();
    assert.equal(failures.length, 0);
    fixture.advance(200);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(failures.length, 1);
    assert.equal(failures[0].directFallback, true);
  } finally { connection.close(); }
});

test('Workspace startup asset cache covers fingerprinted fonts, locales, and viewer scripts', async () => {
  const entries = new Map(), cache = {
    async match(key) { return entries.get(key)?.clone(); },
    async put(key, response) { entries.set(key, response); },
  };
  const fixture = await workerUploadFixture(false, {
    caches: { open: async () => cache },
    response(message) {
      if (message.headers['if-none-match'] === '"v1"') return { status: 304, headers: { etag: '"v1"' }, body: new ArrayBuffer(0) };
      const mime = message.path.startsWith('/fonts/') ? 'font/woff2' : message.path.startsWith('/locales/') ? 'application/json' : 'text/javascript';
      return { status: 200, headers: { etag: '"v1"', 'cache-control': 'public, max-age=0, must-revalidate', 'content-type': mime }, body: new TextEncoder().encode('ok').buffer };
    },
  });
  fixture.broker.url = `${fixture.origin}/workspace.html?connectionId=${connectionId}&deviceId=${'a'.repeat(32)}`;
  fixture.client.url = `${fixture.origin}/remote/${connectionId}/`;
  for (const [path, destination] of [
    ['/pdf/viewer.js?v=0123456789ab', 'script'],
    ['/fonts/inter.woff2?v=0123456789ab', 'font'],
    ['/locales/de.json?v=0123456789ab', ''],
  ]) {
    const first = new Request(fixture.origin + path); Object.defineProperty(first, 'destination', { value: destination });
    assert.equal((await fixture.forward(first)).status, 200);
    assert.equal(fixture.requests.at(-1).headers['if-none-match'], undefined);
    const second = new Request(fixture.origin + path); Object.defineProperty(second, 'destination', { value: destination });
    assert.equal((await fixture.forward(second)).status, 200);
    assert.equal(fixture.requests.at(-1).headers['if-none-match'], '"v1"');
  }
});

test('Background resume keeps the loaded session visible on transient disconnects, pauses retries while hidden, and shows the error overlay only on real errors', async () => {
  const source = await readFile(new URL('../src/Connect.Server/wwwroot/__connect/app.js', import.meta.url), 'utf8');
  const shown = new Map(), texts = new Map(), timers = [];
  let abortedCount = 0, probeFast = null, activeFailed = null;
  const context = {
    NON_RETRYABLE_ERROR_CODES: new Set(['invalid_signature', 'invalid_registration', 'device_not_found', 'device_not_in_family']),
    IMMEDIATE_ERROR_CODES: new Set(['invalid_signature', 'invalid_registration', 'device_not_found', 'device_not_in_family', 'device_offline', 'connection_limit']),
    HOST_RESTART_GRACE_MS: 180000,
    workspaceEpoch: 1, workspaceLoaded: true, recoveryEnabled: true, hostRestartUntil: 0, reconnectFailures: 0, reconnectTimer: null, reconnectAttempt: null,
    credential: { root: {} }, currentDevice: { id: 'dev-1', name: 'Brain' }, active: { closed: true },
    document: { hidden: false },
    $: selector => ({ selector }),
    text(element, value) { texts.set(element.selector, value); },
    show(selector, visible) { shown.set(selector, visible); },
    setTimeout(callback, delay) { const id = timers.length + 1; timers.push({ id, callback, delay, cleared: false }); return id; },
    clearTimeout(id) { const item = timers.find(entry => entry.id === id); if (item) item.cleared = true; },
    Math, Date, AbortController, AbortSignal,
    async authenticateAccess() {},
  };
  const snippet = source.slice(source.indexOf('function markHostRestarting('), source.indexOf('async function connect('));
  vm.runInNewContext(snippet + '\nglobalThis.fns = { markHostRestarting, noteHostRestartRequest, showWorkspaceError, scheduleReconnect, wakeConnection };', context);

  // Transient disconnect on loaded workspace stays silent.
  context.fns.showWorkspaceError(new Error('signal timed out'), { allowSilentRecovery: true });
  assert.equal(shown.get('#workspace-error'), false);
  assert.equal(shown.get('#workspace-loading'), false);

  // Explicit offline error shows the overlay immediately.
  const offline = Object.assign(new Error('Host offline'), { code: 'device_offline' });
  context.fns.showWorkspaceError(offline, { allowSilentRecovery: true });
  assert.equal(shown.get('#workspace-error'), true);

  // Persistent failure (>= 2 foreground failures) shows the overlay.
  context.reconnectFailures = 2;
  context.fns.showWorkspaceError(new Error('Network down'), { allowSilentRecovery: true });
  assert.equal(shown.get('#workspace-error'), true);

  // While hidden, scheduleReconnect does not arm a background retry timer.
  context.document.hidden = true;
  context.fns.scheduleReconnect(false);
  assert.equal(timers.length, 0);

  // Returning from background resets failures, hides stale error overlay, and reconnects immediately (delay 0).
  context.document.hidden = false;
  context.fns.wakeConnection({ fromBackground: true });
  assert.equal(context.reconnectFailures, 0);
  assert.equal(shown.get('#workspace-error'), false);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].delay, 0);

  // Returning from background aborts a stale backgrounded reconnectAttempt.
  context.reconnectAttempt = { backgrounded: true, controller: { abort() { abortedCount++; } } };
  context.fns.wakeConnection({ fromBackground: true });
  assert.equal(abortedCount, 1);

  // Returning from background triggers a fast health probe on an authenticated active connection.
  context.reconnectAttempt = null;
  context.active = { closed: false, authenticated: true, hasRecentActivity: () => true, probeHealth(opts) { probeFast = opts?.fast; return Promise.resolve(); } };
  context.fns.wakeConnection({ fromBackground: true });
  assert.equal(probeFast, true);

  // Returning from background fails a stale backgrounded unauthenticated handshake immediately.
  context.active = { closed: false, authenticated: false, backgrounded: true, fail(error) { activeFailed = error.message; } };
  context.fns.wakeConnection({ fromBackground: true });
  assert.match(activeFailed, /Hintergrundpause/);

  // During a tlbx update/restart, device_offline and repeated reconnect failures stay silent so the tlbx update overlay remains visible.
  context.active = { closed: true };
  context.reconnectAttempt = null;
  context.reconnectTimer = null;
  context.reconnectFailures = 5;
  context.fns.noteHostRestartRequest('POST', '/api/update/apply?source=dev');
  context.fns.showWorkspaceError(offline, { allowSilentRecovery: true });
  assert.equal(shown.get('#workspace-error'), false);
  const beforeTimers = timers.length;
  context.fns.scheduleReconnect(false);
  assert.equal(timers.length, beforeTimers + 1);
  assert.ok(timers[timers.length - 1].delay <= 2200, `Expected capped update reconnect delay <= 2200ms, got ${timers[timers.length - 1].delay}`);

  // Non-retryable errors still surface immediately even during an update window.
  const invalidSig = Object.assign(new Error('Invalid proof'), { code: 'invalid_signature' });
  context.fns.showWorkspaceError(invalidSig, { allowSilentRecovery: true });
  assert.equal(shown.get('#workspace-error'), true);
});

test('Fast wake probe fails immediately on closed channel/socket and quickly on disconnected peer', async () => {
  const fixture = await rtcClockFixture(true);
  const dead = new fixture.Connection('id-fast-dead', [], false, { root: {} });
  const deadFailures = [];
  dead.addEventListener('failure', event => deadFailures.push(event.detail));
  try {
    dead.authenticated = true;
    dead.channel.readyState = 'closed';
    await dead.probeHealth({ fast: true });
    assert.equal(deadFailures.length, 1);
  } finally { dead.close(); }

  const stale = fixture.create();
  const staleFailures = [];
  stale.addEventListener('failure', event => staleFailures.push(event.detail));
  try {
    stale.authenticated = true;
    stale.supportsPing = true;
    stale.channel.readyState = 'open';
    stale.peer.connectionState = 'disconnected';
    fixture.advance(30000);
    const probe = stale.probeHealth({ fast: true });
    await Promise.resolve();
    fixture.advance(2600);
    await probe;
    assert.equal(staleFailures.length, 1);
  } finally { stale.close(); }
});

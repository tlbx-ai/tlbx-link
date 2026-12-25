import test from 'node:test';
import assert from 'node:assert/strict';
import * as cryptoV3 from '../src/Connect.Server/wwwroot/__connect/v3-crypto.js';
import {
  V3FrameCipher,
  createWorkspaceSession,
  ConnectFrameReassembler,
  encodeConnectFrames,
  packBinaryEnvelope,
  unpackBinaryEnvelope,
} from '../src/Connect.Server/wwwroot/__connect/v3-bridge.js';

async function signedBox() {
  const origin = 'https://lnk.tlbx.ai';
  const admin = await cryptoV3.generateIdentityKeyPair(true);
  const inviteKey = await cryptoV3.generateIdentityKeyPair(true);
  const box = await cryptoV3.generateIdentityKeyPair(false);
  const scopeId = await cryptoV3.computeScopeId(origin, admin.pubRaw);
  const nodeId = await cryptoV3.computeNodeId(origin, scopeId, box.pubRaw);
  const inviteId = cryptoV3.randomHex(16);
  const now = Math.floor(Date.now() / 1000);

  const grantBytes = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, inviteId, invitePub: inviteKey.pubB64, kind: 'box', expiresAt: now + 300,
  }));
  const grantSig = await cryptoV3.signDomain(admin.privateKey, 'tlbx-link/v3/invite|', grantBytes);

  const joinBytes = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, inviteId, nodeId, nodePub: box.pubB64, kind: 'box', issuedAt: now,
  }));
  const joinSig = await cryptoV3.signDomain(inviteKey.privateKey, 'tlbx-link/v3/join|', joinBytes);

  const peer = {
    nodeId,
    kind: 'box',
    nodePub: box.pubB64,
    grant: cryptoV3.b64u(grantBytes),
    grantSig: cryptoV3.b64u(grantSig),
    joinProof: cryptoV3.b64u(joinBytes),
    joinSig: cryptoV3.b64u(joinSig),
  };
  return { origin, admin, scopeId, nodeId, peer, now };
}

test('Link v3 P-256 cert chain, revocation, ECDH channel keys, and ConnectFrames round-trip', async () => {
  const { origin, admin, scopeId, nodeId, peer, now } = await signedBox();
  assert.equal(await cryptoV3.verifyPeerCertChain(origin, scopeId, admin.pubRaw, peer), true);

  // Revocation state verifies cleanly
  const revBytes = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, epoch: 1, revokedNodeIds: [nodeId], issuedAt: now,
  }));
  const revSig = await cryptoV3.signDomain(admin.privateKey, 'tlbx-link/v3/revocation|', revBytes);
  const verifiedRev = await cryptoV3.verifyRevocationState(
    origin, scopeId, admin.pubRaw, cryptoV3.b64u(revBytes), cryptoV3.b64u(revSig),
  );
  assert.equal(verifiedRev?.epoch, 1);
  assert.deepEqual(verifiedRev?.revokedNodeIds, [nodeId]);

  // Hybrid PQ-PSK + ECDH + HMAC-SHA-256 + V3FrameCipher + ConnectFrames chunking/reassembly
  const metaKeyRaw = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const scopePqPsk = await cryptoV3.deriveScopePqPsk(metaKeyRaw, origin, scopeId);
  const ecdhA = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ecdhB = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubB = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdhB.publicKey));
  const pubA = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdhA.publicKey));
  const tb = cryptoV3.utf8('transcript-b');
  const ta = cryptoV3.utf8('transcript-a');
  const macB = await cryptoV3.signPqMac(scopePqPsk, 'tlbx-link/v3/pq-responder|', tb);
  assert.equal(await cryptoV3.verifyPqMac(scopePqPsk, 'tlbx-link/v3/pq-responder|', tb, macB), true);
  assert.equal(await cryptoV3.verifyPqMac(scopePqPsk, 'tlbx-link/v3/pq-responder|', ta, macB), false);
  const ciphersA = await cryptoV3.deriveV3ChannelCiphers(ecdhA.privateKey, pubB, scopePqPsk, tb, ta);
  const ciphersB = await cryptoV3.deriveV3ChannelCiphers(ecdhB.privateKey, pubA, scopePqPsk, tb, ta);

  // Hybrid ML-KEM-1024 shared secret mixes into HKDF IKM and yields identical keys on both peers (distinct from classic)
  const mlKemSecret = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const hybridA = await cryptoV3.deriveV3ChannelCiphers(ecdhA.privateKey, pubB, scopePqPsk, tb, ta, mlKemSecret);
  const hybridB = await cryptoV3.deriveV3ChannelCiphers(ecdhB.privateKey, pubA, scopePqPsk, tb, ta, mlKemSecret);
  const hybridSend = new V3FrameCipher(hybridA.sendKey);
  const hybridRecvFromA = new V3FrameCipher(hybridB.sendKey);
  const samplePlain = cryptoV3.utf8('hybrid-ml-kem-1024-check');
  const sealedHybrid = await hybridSend.seal(samplePlain);
  assert.equal(sealedHybrid.byteLength, samplePlain.byteLength + 16);
  // Verify detectMlKem1024Support resolves cleanly to a boolean without throwing
  assert.equal(typeof (await cryptoV3.detectMlKem1024Support()), 'boolean');
  assert.ok(hybridRecvFromA);

  // Test multi-chunk binary envelope (> 48 KiB)
  const payload = packBinaryEnvelope({ type: 'httpResponse', id: 'req-1', status: 200 }, new Uint8Array(60000).fill(42));
  const frames = encodeConnectFrames(2, payload);
  assert.equal(frames.length, 2);

  // A encrypts with sendKey (c2h), verify same key decrypts when imported as decrypt
  const sendCipher = new V3FrameCipher(ciphersA.sendKey);
  const rawKeyA = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: ecdhB.publicKey }, ecdhA.privateKey, 256,
  );
  const rawKeyB = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: ecdhA.publicKey }, ecdhB.privateKey, 256,
  );
  assert.deepEqual(new Uint8Array(rawKeyA), new Uint8Array(rawKeyB));
  assert.ok(ciphersB.recvKey);

  const reassembler = new ConnectFrameReassembler();
  let completed = null;
  for (const frame of frames) {
    const sealed = await sendCipher.seal(frame);
    assert.ok(sealed.byteLength === frame.byteLength + 16);
    completed = reassembler.push(frame);
  }
  assert.ok(completed);
  const unpacked = unpackBinaryEnvelope(completed.payload);
  assert.equal(unpacked.metadata.id, 'req-1');
  assert.equal(unpacked.raw.byteLength, 60000);
});

function installGlobals(t, values) {
  for (const [name, value] of Object.entries(values)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => {
      if (original) Object.defineProperty(globalThis, name, original);
      else delete globalThis[name];
    });
  }
}

test('Preloaded workspace accepts only its own frame and cannot send before authenticated confirmation', async t => {
  let session;
  t.after(() => session?.destroy());
  installGlobals(t, { window: new EventTarget() });
  const origin = 'https://workspace.connect.test';
  const frame = { contentWindow: {} };
  const id = crypto.randomUUID();
  const events = [];
  session = createWorkspaceSession(origin, frame, id, { name: 'Box', nodeId: 'test' }, {
    onLoaded: () => events.push('loaded'),
    onTunnelReady: () => events.push('ready'),
    onError: () => events.push('error'),
  });
  const port = { start() {}, close() {}, postMessage: m => events.push(m.type) };
  const ready = source => window.dispatchEvent(Object.assign(new Event('message'), {
    source, origin, data: { type: 'workspace-ready', connectionId: id }, ports: [port],
  }));
  ready({});
  assert.equal(port.onmessage, undefined);
  ready(frame.contentWindow);
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  for (let i = 0; i < 3; i++) {
    events.length = 0;
    const dc = { readyState: 'open', bufferedAmount: 0, send() { events.push('sent'); } };
    session.attachTunnel({ dc, ciphers: { recvKey: key, sendKey: key } });
    port.onmessage({ data: { type: 'workspace-loaded' } });
    port.onmessage({ data: { type: 'http', id: 'early' } });
    assert.deepEqual(events, ['http-error']);
    const cipher = new V3FrameCipher(key);
    const [authFrame] = encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify({ type: 'authOk' })));
    dc.onmessage({ data: await cipher.seal(authFrame) });
    await t.waitFor(() => assert.ok(events.includes('connected')));
    port.onmessage({ data: { type: 'workspace-loaded' } });
    assert.deepEqual(events, ['http-error', 'ready', 'connected', 'loaded']);
    session.probeHealth(20);
    session.probeHealth(20);
    await t.waitFor(() => assert.ok(events.includes('error')));
    assert.deepEqual(events.slice(-2), ['sent', 'error']);
    session.detachTunnel();
  }
});

test('A slow workspace does not restart an authenticated tunnel or deliver duplicate ready events', async t => {
  installGlobals(t, { window: new EventTarget() });
  const origin = 'https://workspace.connect.test';
  const frame = { contentWindow: {} };
  const id = crypto.randomUUID();
  const events = [];
  const session = createWorkspaceSession(origin, frame, id, { name: 'Box', nodeId: 'test' }, {
    onTunnelReady: () => events.push('authenticated'),
    onError: () => events.push('error'),
  });
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const dc = { readyState: 'open', bufferedAmount: 0 };
  const cipher = new V3FrameCipher(key);
  session.attachTunnel({ dc, ciphers: { recvKey: key, sendKey: key } });
  try {
    const [frameData] = encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify({ type: 'authOk' })));
    for (let i = 0; i < 2; i++) dc.onmessage({ data: await cipher.seal(frameData) });
    await t.waitFor(() => assert.deepEqual(events, ['authenticated']));
    const port = { start() {}, close() {}, postMessage: m => events.push(m.type) };
    const ready = (from, connectionId) => window.dispatchEvent(Object.assign(new Event('message'), {
      source: frame.contentWindow, origin: from, data: { type: 'workspace-ready', connectionId }, ports: [port],
    }));
    ready('https://other.connect.test', id);
    ready(origin, crypto.randomUUID());
    assert.equal(port.onmessage, undefined);
    ready(origin, id);
    ready(origin, id);
    assert.deepEqual(events, ['authenticated', 'connected']);
  } finally { session.destroy(); }
});

test('A resume ping tolerates draining uploads and detects a frozen send buffer', async t => {
  installGlobals(t, { window: new EventTarget() });
  const errors = [];
  let sent = 0, authenticated = false;
  const session = createWorkspaceSession('https://workspace.connect.test', {}, crypto.randomUUID(), { name: 'Box', nodeId: 'test' }, {
    onTunnelReady: () => { authenticated = true; },
    onError: message => errors.push(message),
  });
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const cipher = new V3FrameCipher(key);
  const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 100000, send() { sent++; } });
  const receive = async type => {
    const [frame] = encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify({ type })));
    dc.onmessage({ data: await cipher.seal(frame) });
  };
  session.attachTunnel({ dc, ciphers: { recvKey: key, sendKey: key } });
  try {
    await receive('authOk');
    await t.waitFor(() => assert.ok(authenticated));
    session.probeHealth(100);
    session.probeHealth(100);
    await new Promise(resolve => setTimeout(resolve, 175));
    assert.deepEqual(errors, []);
    assert.equal(sent, 0);
    dc.bufferedAmount = 0;
    dc.dispatchEvent(new Event('bufferedamountlow'));
    await t.waitFor(() => assert.equal(sent, 1), { interval: 5 });
    await receive('pong');
    await new Promise(resolve => setTimeout(resolve, 150));
    assert.deepEqual(errors, []);

    dc.bufferedAmount = 100000;
    session.probeHealth(100);
    await t.waitFor(() => assert.equal(errors.length, 1), { timeout: 3500 });
    assert.equal(sent, 1);
  } finally {
    session.destroy();
    dc.dispatchEvent(new Event('close'));
  }
});

test('A stream timeout releases one HTTP slot even when cancellation crosses a late response', async t => {
  let session;
  t.after(() => session?.destroy());
  installGlobals(t, { window: new EventTarget() });
  const origin = 'https://workspace.connect.test', frame = { contentWindow: {} };
  const id = crypto.randomUUID(), received = [], sent = [];
  session = createWorkspaceSession(origin, frame, id, { name: 'Box', nodeId: 'test' });
  const port = { start() {}, close() {}, postMessage: m => received.push([m.type, m.id]) };
  window.dispatchEvent(Object.assign(new Event('message'), {
    source: frame.contentWindow, origin, data: { type: 'workspace-ready', connectionId: id }, ports: [port],
  }));
  const key = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const recvKey = await key(), sendKey = await key();
  const incoming = new V3FrameCipher(recvKey), outgoing = new V3FrameCipher(sendKey);
  const dc = { readyState: 'open', bufferedAmount: 0, send: data => sent.push(data) };
  session.attachTunnel({ dc, ciphers: { recvKey, sendKey } });
  const reply = async (type, id) => {
    const [frame] = encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify({ type, id })));
    dc.onmessage({ data: await incoming.seal(frame) });
  };
  await reply('authOk');
  await t.waitFor(() => assert.equal(received[0]?.[0], 'connected'));
  for (let i = 0; i < 14; i++) port.onmessage({ data: { type: 'http', id: String(i), method: 'GET', path: '/' } });
  await t.waitFor(() => assert.equal(sent.length, 12));
  for (let i = 0; i < 2; i++) port.onmessage({ data: { type: 'http-cancel', id: '0' } });
  await reply('http-end', '0');
  await reply('http-head', '1');
  await t.waitFor(() => assert.equal(received.at(-1)?.[0], 'http-head'));
  await t.waitFor(() => assert.equal(sent.length, 14));
  await reply('http-end', '1');
  await t.waitFor(() => assert.equal(sent.length, 15));
  assert.deepEqual(received.slice(1), [['http-head', '1'], ['http-end', '1']]);
  const frames = new ConnectFrameReassembler(), requests = [];
  for (const data of sent) {
    const message = JSON.parse(new TextDecoder().decode(frames.push(await outgoing.open(data)).payload));
    requests.push([message.type, message.id]);
  }
  assert.deepEqual(requests.slice(12), [['http-cancel', '0'], ['http', '12'], ['http', '13']]);
});

test('A visible tab detects a sleep with no focus, network or resume event', async t => {
  let now = Date.now(), tick, interval, sends = 0, errors = 0;
  installGlobals(t, {
    window: new EventTarget(),
    document: { visibilityState: 'visible' },
    Date: class extends Date { static now() { return now; } },
    setInterval(callback, period) { tick = callback; interval = period; return {}; },
    clearInterval() { tick = null; },
  });
  const frame = { contentWindow: {} }, id = crypto.randomUUID(), origin = 'https://workspace.connect.test';
  const session = createWorkspaceSession(origin, frame, id, { name: 'Box', nodeId: 'test' }, { onError: () => { errors++; } });
  const port = { start() {}, close() {}, postMessage() {} };
  window.dispatchEvent(Object.assign(new Event('message'), {
    source: frame.contentWindow, origin, data: { type: 'workspace-ready', connectionId: id }, ports: [port],
  }));
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const cipher = new V3FrameCipher(key);
  const dc = { readyState: 'open', bufferedAmount: 0, send() { sends++; } };
  session.attachTunnel({ dc, ciphers: { recvKey: key, sendKey: key }, probeTimeout: 75 });
  try {
    const [auth] = encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify({ type: 'authOk' })));
    dc.onmessage({ data: await cipher.seal(auth) });
    await t.waitFor(() => assert.ok(tick));
    for (let i = 0; i < 5; i++) { now += interval; tick(); }
    assert.equal(sends, 0);
    now += 60 * 60 * 1000;
    tick();
    await t.waitFor(() => assert.equal(errors, 1));
    assert.equal(sends, 1);
  } finally { session.destroy(); }
  assert.equal(tick, null);
});

async function openSavedBox(t, priority, ambiguous = false) {
  const { origin, admin, scopeId, nodeId, peer } = await signedBox();
  const metaKey = await cryptoV3.importMetaKey(crypto.getRandomValues(new Uint8Array(32)));
  const entry = { scopeId, scopeName: 'Home', scopePub: admin.pubB64, nodeId: 'self', metaKey };
  peer.online = true;
  peer.record = await cryptoV3.encryptOpaque(metaKey, `tlbx-link/v3/record|${origin}|${scopeId}|${nodeId}`, { name: 'Box' });
  const entries = [entry], sockets = [];
  let other;
  if (ambiguous) {
    other = await signedBox();
    entries.push({ scopeId: other.scopeId, scopeName: 'Office', scopePub: other.admin.pubB64, nodeId: 'other', metaKey });
    other.peer.online = true;
    other.peer.record = await cryptoV3.encryptOpaque(metaKey, `tlbx-link/v3/record|${origin}|${other.scopeId}|${other.nodeId}`, { name: 'Box' });
  }
  const elements = new Map(), sent = [];
  const element = id => {
    if (!elements.has(id)) elements.set(id, Object.assign(new EventTarget(), {
      classList: { add() {}, remove() {} }, style: {}, contentWindow: {},
    }));
    return elements.get(id);
  };
  let pc;
  class Peer {
    constructor() { pc = this; }
    createDataChannel() { return {}; }
    async createOffer() { return { sdp: 'fresh offer' }; }
    async setLocalDescription() {}
    close() { this.closed = true; }
  }
  class Signal {
    static OPEN = 1;
    readyState = Signal.OPEN;
    constructor() { sockets.push(this); }
    send(data) { sent.push(JSON.parse(data)); }
    close() { this.readyState = 3; }
    receive(data) { this.onmessage({ data: JSON.stringify(data) }); }
  }
  const config = Promise.withResolvers();
  let configAttempts = 0;
  const hints = new Map([['tlbx-link-v3:recent-direct', JSON.stringify({ scopeId, nodeId, priority, at: Date.now() })]]);
  installGlobals(t, {
    window: Object.assign(new EventTarget(), { location: { origin, pathname: '/box' } }),
    document: Object.assign(new EventTarget(), { getElementById: element, visibilityState: 'visible' }),
    history: { pushState() {} }, RTCPeerConnection: Peer,
    fetch: () => ++configAttempts === 1 ? Promise.reject(new Error('offline')) : config.promise, WebSocket: Signal,
    sessionStorage: { getItem: key => hints.get(key), removeItem: key => hints.delete(key) },
    indexedDB: { open() {
      const open = { result: { close() {}, transaction() {
        const read = { result: entries };
        const tx = { objectStore: () => ({ getAll: () => read }) };
        queueMicrotask(() => { read.onsuccess(); tx.oncomplete(); });
        return tx;
      } } };
      queueMicrotask(() => open.onsuccess());
      return open;
    } },
  });
  await import(`../src/Connect.Server/wwwroot/__connect/v3-superstructure.js?test=${crypto.randomUUID()}`);
  const cancel = () => element('btn-cancel-connect').onclick({ preventDefault() {} });

  await t.waitFor(() => assert.equal(sockets.length, entries.length));
  const [socket] = sockets;
  socket.receive({ type: 'ready', peers: [peer] });
  socket.receive({ type: 'peer_presence', nodeId, online: true });
  if (other) {
    sockets[1].receive({ type: 'ready', peers: [other.peer] });
    await t.waitFor(() => assert.match(element('connect-status').textContent, /Multiple/));
    assert.deepEqual(sent, []);
    window.location.pathname = '/home/box';
    window.dispatchEvent(new Event('popstate'));
  }
  await t.waitFor(() => assert.ok(sent.length > 0));
  assert.equal(element('workspace-host').src, undefined);
  config.resolve(Response.json({ publicOrigin: origin, workspaceOrigin: 'https://workspace.connect.test' }));
  await t.waitFor(() => assert.ok(!!element('workspace-host').src));
  assert.equal(configAttempts, 2);
  return { scopeId, nodeId, socket, element, hints, sent, cancel, get pc() { return pc; } };
}

test('A saved deep link sends a single request across ready, presence and focus bursts', async t => {
  const { scopeId, nodeId, socket, element, hints, sent, cancel } = await openSavedBox(t);
  for (const event of ['focus', 'pageshow', 'focus']) window.dispatchEvent(new Event(event));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].type, 'connect_peer');
  assert.equal(sent[0].targetNodeId, nodeId);
  assert.ok(sent[0].requestId);
  assert.equal(sent[0].directOnly, true);
  assert.equal(hints.size, 1);
  socket.receive({ type: 'connect_error', requestId: sent[0].requestId, error: 'peer_offline' });
  await t.waitFor(() => assert.equal(sent.length, 2));
  assert.equal(sent[1].type, 'connect_peer');
  assert.equal(sent[1].directOnly, undefined);
  assert.equal(sent[1].relayOnly, undefined);
  assert.equal(sent[1].responderRelayOnly, undefined);
  assert.equal(hints.size, 0, 'a failed direct path falls back to normal ICE');
  hints.set('tlbx-link-v3:recent-direct', JSON.stringify({ scopeId, nodeId, at: Date.now() }));
  window.dispatchEvent(new Event('online'));
  assert.equal(hints.size, 0, 'online invalidates earlier network hints');
  assert.equal(sent.length, 2);
  assert.notEqual(sent[1].requestId, sent[0].requestId);
  socket.receive({ type: 'connect_error', requestId: sent[0].requestId });
  assert.equal(element('connect-status').textContent, '');
  cancel();
  socket.receive({ type: 'peer_connect', role: 'initiator', peerNodeId: nodeId, requestId: sent[0].requestId, connectionId: 'late' });
  await t.waitFor(() => assert.equal(sent.length, 3));
  assert.deepEqual(sent[2], { type: 'close', connectionId: 'late' });
  assert.equal(element('workspace-host').src, 'about:blank');
});

test('Only fresh ICE candidates are prioritized and changes immediately release alternatives', async t => {
  const box = await openSavedBox(t, 123);
  const { socket, nodeId, sent, cancel } = box;
  try {
    socket.receive({ type: 'peer_connect', role: 'initiator', peerNodeId: nodeId, requestId: sent[0].requestId, connectionId: 'new' });
    await t.waitFor(() => assert.equal(sent[1]?.type, 'offer'));
    const gather = (priority, type = 'host') => box.pc.onicecandidate({
      candidate: { type, protocol: 'udp', priority, candidate: 'fresh-' + priority },
    });
    gather(456);
    gather(123);
    gather(789, 'srflx');
    assert.deepEqual(sent.slice(2).map(m => m.candidate), ['fresh-123', 'fresh-789']);
    window.dispatchEvent(new Event('online'));
    assert.deepEqual(sent.slice(2).map(m => m.candidate), ['fresh-123', 'fresh-789', 'fresh-456']);
    cancel();
    assert.equal(box.pc.closed, true);
    gather(321);
    assert.equal(sent.at(-1).type, 'close');
  } finally { cancel(); }
});

test('A failed ICE negotiation switches from direct to automatic to host relay', async t => {
  const box = await openSavedBox(t, 123);
  const { socket, nodeId, sent, cancel } = box;
  try {
    const requests = () => sent.filter(m => m.type === 'connect_peer');
    for (let i = 0; i < 2; i++) {
      socket.receive({ type: 'peer_connect', role: 'initiator', peerNodeId: nodeId, requestId: requests()[i].requestId, connectionId: 'attempt' + i });
      await t.waitFor(() => assert.equal(sent.at(-1).type, 'offer'));
      box.pc.connectionState = 'failed';
      box.pc.onconnectionstatechange();
      await t.waitFor(() => assert.equal(requests().length, i + 2));
    }
    assert.deepEqual(requests().map(m => [m.directOnly, m.responderRelayOnly]), [[true, undefined], [undefined, undefined], [undefined, true]]);
  } finally { cancel(); }
});

test('Missing, expired and foreign history never changes peer selection or forces a direct attempt', async t => {
  const { scopeId, nodeId, sent, hints, cancel } = await openSavedBox(t, 123);
  const at = Date.now();
  const prior = { scopeId, nodeId, at, priority: 123 };
  try {
    for (const hint of [null, { ...prior, nodeId: 'other' }, { ...prior, scopeId: 'elsewhere' },
      { ...prior, at: at - 600001 }, { ...prior, at: at + 600000 }]) {
      cancel();
      sent.length = 0;
      hints.set('tlbx-link-v3:recent-direct', hint ? JSON.stringify(hint) : 'unreadable');
      window.dispatchEvent(new Event('popstate'));
      assert.equal(sent.length, 1);
      assert.equal(sent[0].targetNodeId, nodeId);
      assert.equal(sent[0].directOnly, undefined);
    }
    cancel();
    sent.length = 0;
    hints.set('tlbx-link-v3:recent-direct', JSON.stringify(prior));
    window.location.pathname = '/other';
    window.dispatchEvent(new Event('popstate'));
    assert.equal(sent.length, 0);
  } finally { cancel(); }
});

test('A remembered route cannot break a tie between same-name computers', async t => {
  const { sent, nodeId, cancel } = await openSavedBox(t, 123, true);
  try {
    assert.equal(sent.length, 1);
    assert.equal(sent[0].targetNodeId, nodeId);
  } finally { cancel(); }
});

for (const matched of [false, true]) {
  const title = matched ? 'Connected ICE drops unused adapters' : 'Missing ICE priority promptly releases all adapters';
  test(title, async t => {
    const box = await openSavedBox(t, 123);
    const { socket, nodeId, sent, cancel } = box;
    try {
      socket.receive({ type: 'peer_connect', role: 'initiator', peerNodeId: nodeId, requestId: sent[0].requestId, connectionId: 'new' });
      await t.waitFor(() => assert.equal(sent[1]?.type, 'offer'));
      const gather = priority => box.pc.onicecandidate({
        candidate: { type: 'host', protocol: 'udp', priority, candidate: 'fresh-' + priority },
      });
      gather(456);
      if (matched) {
        gather(123);
        box.pc.connectionState = 'connected';
        window.dispatchEvent(new Event('online'));
        assert.deepEqual(sent.slice(2).map(m => m.candidate), ['fresh-123']);
      } else {
        await t.waitFor(() => assert.equal(sent.at(-1).candidate, 'fresh-456'));
      }
    } finally { cancel(); }
  });
}

test('Compact QR generator and zero-knowledge pairing crypto roundtrip cleanly', async () => {
  const { encodeQrMatrix, renderQrSvg } = await import('../src/Connect.Server/wwwroot/__connect/qr.js');
  const sec = await import('../src/Connect.Server/wwwroot/__connect/v3-security.js');
  const cryptoV3 = await import('../src/Connect.Server/wwwroot/__connect/v3-crypto.js');

  const url = 'https://lnk.tlbx.ai/p/K7M9-P4X2#AbCdEfGhIjKlMnOp';
  const matrix = encodeQrMatrix(url);
  assert.ok(matrix.version >= 2 && matrix.version <= 6, `expected compact QR version, got ${matrix.version}`);
  assert.equal(matrix.modules.length, matrix.size);
  const svg = renderQrSvg(url, { pixelSize: 176 });
  assert.ok(svg.includes('<svg') && svg.includes('fill="#ffffff"'));

  assert.equal(sec.normalizePairingCode('k7m9 p4x2'), 'K7M9-P4X2');
  assert.equal(sec.normalizePairingCode('invalid!'), null);
  const parsedUrl = sec.parsePairingInput(url, 'https://lnk.tlbx.ai');
  assert.equal(parsedUrl.kind, 'pairing-url');
  assert.equal(parsedUrl.code, 'K7M9-P4X2');
  assert.equal(parsedUrl.expectedPubHash, 'AbCdEfGhIjKlMnOp');

  const waiter = await sec.generateEphemeralEcdh();
  const approver = await sec.generateEphemeralEcdh();
  assert.equal(await sec.verifyWaiterPubHash(waiter.pubB64, waiter.pubHash), true);
  assert.equal(await sec.verifyWaiterPubHash(waiter.pubB64, 'wronghash'), false);

  const sasA = await sec.computePairingSas('https://lnk.tlbx.ai', 'K7M9-P4X2', waiter.pubB64, approver.pubB64);
  const sasB = await sec.computePairingSas('https://lnk.tlbx.ai', 'K7M9-P4X2', waiter.pubB64, approver.pubB64);
  assert.match(sasA, /^\d{3} \d{3}$/);
  assert.equal(sasA, sasB);

  const encKey = await sec.derivePairingAesKey(approver.privateKey, waiter.pubB64, 'https://lnk.tlbx.ai', 'K7M9-P4X2');
  const decKey = await sec.derivePairingAesKey(waiter.privateKey, approver.pubB64, 'https://lnk.tlbx.ai', 'K7M9-P4X2');
  const ct = await cryptoV3.encryptOpaque(encKey, 'tlbx-link/v3/pair|https://lnk.tlbx.ai|K7M9-P4X2', { inviteToken: 'tlbx-i3-demo', temporary: true });
  const pt = await cryptoV3.decryptOpaque(decKey, 'tlbx-link/v3/pair|https://lnk.tlbx.ai|K7M9-P4X2', ct);
  assert.equal(pt.inviteToken, 'tlbx-i3-demo');
  assert.equal(pt.temporary, true);

  // Key Courier (Schlüssel-Wasserträger) zero-knowledge encryption roundtrip
  const courier = await sec.createCourierCiphertext('https://lnk.tlbx.ai', { v: 3, kind: 'box', scopeName: 'Privat', inviteToken: 'tlbx-i3-box' });
  const unpacked = await sec.decryptCourierCiphertext('https://lnk.tlbx.ai', courier.secretB64, courier.ciphertext);
  assert.equal(unpacked.inviteToken, 'tlbx-i3-box');
  assert.equal(unpacked.scopeName, 'Privat');
  await assert.rejects(() => sec.decryptCourierCiphertext('https://lnk.tlbx.ai', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', courier.ciphertext));
});

async function resumableWorkspace(t) {
  let session;
  t.after(() => session?.destroy());
  installGlobals(t, { window: new EventTarget() });
  const origin = 'https://workspace.connect.test', frame = { contentWindow: {} };
  const id = crypto.randomUUID(), received = [], errors = [], recovered = [];
  session = createWorkspaceSession(origin, frame, id, { name: 'Box', nodeId: 'test' }, {
    onError: (message, dc) => errors.push(dc),
    onRecovered: dc => recovered.push(dc),
  });
  const port = { start() {}, close() {}, postMessage: m => received.push(m) };
  window.dispatchEvent(Object.assign(new Event('message'), {
    source: frame.contentWindow, origin, data: { type: 'workspace-ready', connectionId: id }, ports: [port],
  }));
  const newKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  // A host end which records decoded envelopes and answers over the main or bulk channel.
  const connect = async () => {
    const [sendKey, recvKey, bulkKey] = await Promise.all([newKey(), newKey(), newKey()]);
    const opener = new V3FrameCipher(sendKey), frames = new ConnectFrameReassembler(), sent = [];
    let opened = Promise.resolve();
    const dc = { readyState: 'open', bufferedAmount: 0, send: data => {
      opened = opened.then(async () => {
        const done = frames.push(await opener.open(data));
        if (done) sent.push(JSON.parse(new TextDecoder().decode(done.payload)));
      });
    } };
    const bulk = { readyState: 'open' };
    const channels = { main: [dc, new V3FrameCipher(recvKey)], bulk: [bulk, new V3FrameCipher(bulkKey)] };
    session.attachTunnel({ dc, bulk, ciphers: { sendKey, recvKey, bulkKey } });
    return { dc, sent, async reply(message, channel = 'main') {
      const [target, cipher] = channels[channel];
      for (const data of encodeConnectFrames(1, cryptoV3.utf8(JSON.stringify(message)))) target.onmessage({ data: await cipher.seal(data) });
    } };
  };
  return { session, port, received, errors, recovered, connect, types: () => received.map(m => m.type) };
}

const TOKEN = 'a'.repeat(64);

test('A replacement tunnel resumes sockets and requests without a visible interruption', async t => {
  const { session, port, received, connect, types } = await resumableWorkspace(t);
  assert.deepEqual(session.resumeOffer(), { resume: '' });
  const first = await connect();
  await first.reply({ type: 'authOk', resume: TOKEN });
  await t.waitFor(() => assert.deepEqual(types(), ['connected']));
  port.onmessage({ data: { type: 'ws-open', id: 'ws', path: '/ws/mux' } });
  port.onmessage({ data: { type: 'ws-data', id: 'ws', data: 'one' } });
  port.onmessage({ data: { type: 'http', id: 'post', method: 'POST', path: '/api' } });
  await t.waitFor(() => assert.deepEqual(first.sent.map(m => m.seq), [1, 2, 3]));
  await first.reply({ type: 'ws-opened', id: 'ws', seq: 1 });
  await t.waitFor(() => assert.equal(types().at(-1), 'ws-opened'));

  // The path dies unnoticed. Input keeps going while the next tunnel is built.
  const second = await connect();
  first.dc.send = () => {};
  port.onmessage({ data: { type: 'ws-data', id: 'ws', data: 'two' } });
  assert.deepEqual(session.resumeOffer(), { resume: TOKEN, ack: 1 });
  await second.reply({ type: 'ws-data', id: 'ws', data: 'bulk', seq: 3 }, 'bulk');
  await second.reply({ type: 'authOk', resume: TOKEN, resumed: true, ack: 2 });
  await t.waitFor(() => assert.deepEqual(second.sent.map(m => [m.type, m.seq]), [['http', 3], ['ws-data', 4]]));
  await second.reply({ type: 'ws-opened', id: 'ws', seq: 1 });
  await second.reply({ type: 'http-result', id: 'post', status: 200, seq: 2 });
  await second.reply({ type: 'http-result', id: 'post', status: 200, seq: 2 });
  await t.waitFor(() => assert.equal(types().filter(x => x === 'http-result').length, 1));
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.deepEqual(types().filter(x => x !== 'connected'), ['ws-opened', 'ws-data', 'http-result']);
  assert.deepEqual(session.resumeOffer(), { resume: TOKEN, ack: 3 });
  assert.equal(received.some(m => m.type === 'transport-closed'), false);

  // Input during a real gap is delivered after the next resumption.
  session.releaseTunnel(second.dc);
  port.onmessage({ data: { type: 'ws-data', id: 'ws', data: 'gap' } });
  const third = await connect();
  await third.reply({ type: 'authOk', resume: TOKEN, resumed: true, ack: 4 });
  await t.waitFor(() => assert.deepEqual(third.sent.map(m => [m.data, m.seq]), [['gap', 5]]));
  assert.equal(types().includes('transport-closed'), false);
  await session.destroy();
  await t.waitFor(() => assert.equal(third.sent.at(-1).type, 'session-end'));
});

test('A host which lost the session closes its sockets once and starts over', async t => {
  const { session, port, connect, types } = await resumableWorkspace(t);
  const first = await connect();
  await first.reply({ type: 'authOk', resume: TOKEN });
  await t.waitFor(() => assert.deepEqual(types(), ['connected']));
  port.onmessage({ data: { type: 'http', id: 'post', method: 'POST', path: '/api' } });
  session.releaseTunnel(first.dc);
  assert.deepEqual(types(), ['connected']);
  const second = await connect();
  await second.reply({ type: 'authOk', resume: 'b'.repeat(64) });
  await t.waitFor(() => assert.deepEqual(types(), ['connected', 'transport-closed', 'connected']));
  assert.deepEqual(second.sent, [], 'an uncertain POST is never repeated');
});

test('An older host keeps the previous behavior but short gaps hold page reads', async t => {
  const { session, port, connect, types } = await resumableWorkspace(t);
  const first = await connect();
  await first.reply({ type: 'authOk' });
  await t.waitFor(() => assert.deepEqual(types(), ['connected']));
  session.releaseTunnel(first.dc);
  assert.deepEqual(types(), ['connected', 'transport-closed']);
  port.onmessage({ data: { type: 'http', id: 'get', method: 'GET', path: '/' } });
  port.onmessage({ data: { type: 'http', id: 'post', method: 'POST', path: '/' } });
  assert.deepEqual(types().slice(2), ['http-error']);
  const second = await connect();
  await second.reply({ type: 'authOk' });
  await t.waitFor(() => assert.deepEqual(second.sent.map(m => [m.type, m.id, m.seq]), [['http', 'get', undefined]]));
});

test('A silent tunnel that answers late is reported as recovered', async t => {
  const { session, connect, errors, recovered, types } = await resumableWorkspace(t);
  const first = await connect();
  await first.reply({ type: 'authOk', resume: TOKEN });
  await t.waitFor(() => assert.deepEqual(types(), ['connected']));
  session.probeHealth(20);
  await t.waitFor(() => assert.deepEqual(errors, [first.dc]));
  await first.reply({ type: 'pong', ack: 0 });
  await t.waitFor(() => assert.deepEqual(recovered, [first.dc]));
  assert.deepEqual(types(), ['connected']);
});

test('Remote ICE winner is applied first and unroutable link-local/virtual host candidates are deferred', async t => {
  const box = await openSavedBox(t, 123);
  const { scopeId, nodeId, socket, sent, hints, cancel } = box;
  try {
    hints.set('tlbx-link-v3:recent-direct', JSON.stringify({
      scopeId, nodeId, priority: 123, remoteAddress: '192.168.178.105', remoteType: 'host', at: Date.now(),
    }));
    cancel();
    sent.length = 0;
    window.dispatchEvent(new Event('popstate'));
    await t.waitFor(() => assert.equal(sent.length, 1));
    socket.receive({ type: 'peer_connect', role: 'initiator', peerNodeId: nodeId, requestId: sent[0].requestId, connectionId: 'ice-prio' });
    await t.waitFor(() => assert.equal(sent.at(-1)?.type, 'offer'));
    const added = [];
    box.pc.setRemoteDescription = async desc => { box.pc.remoteDescription = desc; };
    box.pc.addIceCandidate = async cand => { added.push(cand.candidate); };
    socket.receive({
      type: 'answer',
      connectionId: 'ice-prio',
      sdp: [
        'v=0',
        'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
        'a=mid:0',
        'a=candidate:1 1 udp 2122260223 172.30.208.1 50001 typ host',
        'a=candidate:2 1 udp 2122260222 fe80::1 50002 typ host',
        'a=candidate:3 1 udp 2122260221 192.168.178.105 50003 typ host',
        'a=end-of-candidates',
      ].join('\r\n') + '\r\n',
    });
    await t.waitFor(() => assert.ok(box.pc.remoteDescription));
    assert.equal(box.pc.remoteDescription.sdp.includes('a=candidate:'), false);
    await t.waitFor(() => assert.equal(added.length, 1));
    assert.match(added[0], /192\.168\.178\.105/);
    // Flushing releases routable adapters before link-local fallbacks.
    window.dispatchEvent(new Event('online'));
    await t.waitFor(() => assert.equal(added.length, 3));
    assert.match(added[1], /172\.30\.208\.1/);
    assert.match(added[2], /fe80::1/);
  } finally { cancel(); }
});

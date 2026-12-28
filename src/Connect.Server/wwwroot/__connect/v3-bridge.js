// Link v3 AES-256-GCM counter frame cipher + 13-byte ConnectFrames codec + workspace.html MessagePort bridge.
const CHUNK = 48 * 1024;
const JSON_FRAME_VERSION = 1;
const BINARY_ENVELOPE_VERSION = 2;
const HEADER_SIZE = 13;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function counterIv(counter) {
  const iv = new Uint8Array(12);
  const view = new DataView(iv.buffer);
  view.setUint32(0, 0, false);
  view.setBigUint64(4, BigInt(counter), false);
  return iv;
}

function fromBase64(text) {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function gunzipBytes(bytes) {
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
  const out = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(out);
}

const supportsGzip = typeof DecompressionStream === 'function';

export class V3FrameCipher {
  constructor(key) {
    this.key = key;
    this.counter = 0;
  }
  async seal(plainBytes) {
    const iv = counterIv(this.counter++);
    const ct = await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.key, plainBytes);
    return new Uint8Array(ct);
  }
  async open(cipherBytes) {
    const iv = counterIv(this.counter++);
    const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, this.key, cipherBytes);
    return new Uint8Array(pt);
  }
}

export class ConnectFrameReassembler {
  constructor() {
    this.pending = new Map();
  }
  push(frameBytes) {
    if (frameBytes.length < HEADER_SIZE) throw new Error('Truncated Connect frame.');
    const view = new DataView(frameBytes.buffer, frameBytes.byteOffset, frameBytes.byteLength);
    const version = frameBytes[0];
    const id = view.getUint32(1, true);
    const offset = view.getUint32(5, true);
    const total = view.getUint32(9, true);
    const payload = frameBytes.subarray(HEADER_SIZE);
    if (total === 0 || offset + payload.length > total || payload.length === 0) {
      throw new Error('Invalid Connect frame bounds.');
    }
    if (!this.pending.has(id) && offset === 0 && payload.length === total) {
      return { version, payload };
    }
    let entry = this.pending.get(id);
    if (!entry) {
      if (offset !== 0) throw new Error('Unexpected Connect frame offset.');
      entry = { version, total, offset: 0, data: new Uint8Array(total) };
      this.pending.set(id, entry);
    }
    if (entry.version !== version || entry.total !== total || entry.offset !== offset) {
      throw new Error('Invalid Connect frame sequence.');
    }
    entry.data.set(payload, offset);
    entry.offset += payload.length;
    if (entry.offset < entry.total) return null;
    this.pending.delete(id);
    return { version: entry.version, payload: entry.data };
  }
}

let nextFrameId = 1;

export function encodeConnectFrames(version, payloadBytes) {
  const id = (nextFrameId++) >>> 0;
  const total = payloadBytes.length;
  const frames = [];
  for (let offset = 0; offset < total; offset += CHUNK) {
    const slice = payloadBytes.subarray(offset, Math.min(total, offset + CHUNK));
    const frame = new Uint8Array(HEADER_SIZE + slice.length);
    const view = new DataView(frame.buffer);
    frame[0] = version;
    view.setUint32(1, id, true);
    view.setUint32(5, offset, true);
    view.setUint32(9, total, true);
    frame.set(slice, HEADER_SIZE);
    frames.push(frame);
  }
  return frames;
}

export function packBinaryEnvelope(metadataObj, rawBytes) {
  const metaBytes = encoder.encode(JSON.stringify(metadataObj));
  const out = new Uint8Array(4 + metaBytes.length + (rawBytes?.byteLength || 0));
  new DataView(out.buffer).setUint32(0, metaBytes.length, true);
  out.set(metaBytes, 4);
  if (rawBytes?.byteLength) out.set(new Uint8Array(rawBytes), 4 + metaBytes.length);
  return out;
}

export function unpackBinaryEnvelope(payload) {
  const metaLen = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, true);
  const metadata = JSON.parse(decoder.decode(payload.subarray(4, 4 + metaLen)));
  const raw = payload.subarray(4 + metaLen);
  return { metadata, raw };
}

const MAX_CONCURRENT_HTTP = 12;
// The host keeps a detached session for 90 seconds. Give up slightly earlier.
const RESUME_GRACE_MS = 75000;
const HELD_REQUEST_MS = 15000;

function httpPriority(path) {
  if (typeof path !== 'string') return 1;
  if (path.startsWith('/api/sessions') || path.startsWith('/api/bootstrap') ||
      path.includes('/agent-control/') || path.startsWith('/api/settings') ||
      path.startsWith('/locales/')) return 0;
  if (path.startsWith('/api/cloud/') || path.startsWith('/api/system-health') ||
      path.startsWith('/api/webpreview/') || path.startsWith('/api/browser/') ||
      path.startsWith('/api/mods/') || path.startsWith('/api/ai/recordings') ||
      path.startsWith('/api/connect/v3/diagnostics')) return 2;
  return 1;
}
const MAX_UNACKED_BYTES = 64 * 1024 * 1024;
const ACK_MESSAGES = 32;
const ACK_BYTES = 64 * 1024;

const encodeJson = value => encoder.encode(JSON.stringify(value));

// Application state which outlives one WebRTC tunnel. Hosts that support resumption issue a
// token; envelopes are then numbered, kept until acknowledged and replayed after a change.
// Duplicates are dropped by number, so a request never reaches the host application twice.
function createStream(token) {
  return {
    token, sent: 0, unacked: [], unackedBytes: 0,
    received: 0, ahead: new Set(), freshMessages: 0, freshBytes: 0,
    httpPendingQueue: [], inFlightHttp: new Set(),
    delivery: Promise.resolve(), announced: false, broken: false,
  };
}

function acknowledge(stream, sequence) {
  if (!Number.isSafeInteger(sequence)) return;
  let count = 0;
  while (count < stream.unacked.length && stream.unacked[count].sequence <= sequence) {
    stream.unackedBytes -= stream.unacked[count++].bytes.byteLength;
  }
  if (count) stream.unacked.splice(0, count);
}

function acceptSequence(stream, sequence, size) {
  if (!Number.isSafeInteger(sequence) || sequence <= 0) throw new Error('Invalid Connect sequence number.');
  if (sequence <= stream.received || stream.ahead.has(sequence)) return false;
  stream.ahead.add(sequence);
  while (stream.ahead.delete(stream.received + 1)) stream.received++;
  stream.freshMessages++;
  stream.freshBytes += size;
  return true;
}

/**
 * Persistent workspace.html session that survives underlying WebRTC tunnel drops/restarts
 * (e.g. during tlbx updates or flaky internet) by hot-swapping encrypted Link v3 tunnels
 * without reloading the workspace iframe or kicking tlbx out of the DOM.
 * A replacement tunnel authenticates beside the current one and takes over in one step.
 */
export function createWorkspaceSession(workspaceOrigin, workspaceFrame, initialConnectionId, peer, callbacks = {}) {
  let port = null;
  let destroyed = false;
  let active = null;
  let pending = null;
  let stream = null;
  let graceTimer = null;
  let premounted = false;
  let earlyLoaded = false;
  const held = new Map();
  const heldSockets = new Map();

  const resumable = () => !!stream?.token && !stream.broken;
  const post = (message, transfer = []) => { try { port?.postMessage(message, transfer); } catch {} };

  const stopTimers = link => {
    clearInterval(link.pingTimer);
    clearTimeout(link.probeTimer);
  };
  const closeLink = link => {
    if (!link) return;
    link.closed = true;
    stopTimers(link);
    if (active === link) active = null;
    if (pending === link) pending = null;
  };

  const resetStream = (reason = 'Reconnecting…') => {
    clearTimeout(graceTimer);
    graceTimer = null;
    const wasAnnounced = !!stream?.announced;
    stream = null;
    if (!destroyed && wasAnnounced) post({ type: 'transport-closed', reason });
  };

  const releaseActive = () => {
    if (!active) return;
    closeLink(active);
    if (!stream) return;
    if (!resumable()) resetStream();
    else graceTimer ??= setTimeout(resetStream, RESUME_GRACE_MS);
  };

  const sendPing = link => enqueueSend(link, JSON_FRAME_VERSION, encodeJson({
    type: 'ping', id: crypto.randomUUID(), ...(resumable() ? { ack: stream.received } : {}),
  }));

  const notifyConnected = link => {
    if (!link || link.closed || active !== link || !port || link.connectedPosted) return;
    link.connectedPosted = true;
    stream.announced = true;
    post({
      type: 'connected',
      workspace: {
        name: peer.name,
        path: link.tunnel.path ?? 'unknown',
        detailsAvailable: true,
        details: { verified: true, signaling: 'v3', kem: link.tunnel.kem ?? 'P-256', ...(link.tunnel.details || {}) },
      },
    });
    // Some desktop sleeps leave the document visible and emit no resume event.
    // Check the wall clock on the existing keepalive timer, without sending
    // extra traffic on each tick.
    let lastTick = Date.now();
    let nextPing = lastTick + 15000;
    link.pingTimer = setInterval(() => {
      if (link.closed || active !== link || link.tunnel.dc.readyState !== 'open') return;
      const now = Date.now();
      const missed = now - lastTick > 3500;
      lastTick = now;
      // Input without any answer is the earliest sign of a dead path. A resumable
      // tunnel survives a wrong guess, so it may be suspected sooner.
      const unanswered = link.lastSentAt > link.lastReceivedAt && now - link.lastReceivedAt > 1500;
      if (now < nextPing && !missed && !unanswered) return;
      nextPing = now + 15000;
      if (globalThis.document?.visibilityState === 'hidden') sendPing(link);
      else if (now - link.lastReceivedAt > 1500) probeHealth(missed ? link.tunnel.probeTimeout ?? 700 : unanswered && resumable() ? 1500 : 3000);
    }, 1500);
    for (const { message, timer } of held.values()) {
      clearTimeout(timer);
      enqueueHttp(message);
    }
    held.clear();
    for (const entry of heldSockets.values()) {
      clearTimeout(entry.timer);
      const m = entry.open;
      const surface = {
        ...(m.surface ? { surface: m.surface } : {}),
        ...(m.previewRouteKey ? { previewRouteKey: m.previewRouteKey } : {}),
      };
      sendEnvelope({
        type: 'ws-open', id: m.id, path: m.path, protocols: m.protocols, ...surface,
        ...(supportsGzip ? { acceptBodyEncoding: 'gzip' } : {}),
      });
      for (const queued of entry.messages) {
        const qMeta = { type: 'ws-data', id: queued.id, binary: queued.binary === true, ...surface };
        if (queued.rawData instanceof ArrayBuffer) sendEnvelope(qMeta, queued.rawData);
        else sendEnvelope({ ...qMeta, data: queued.data });
      }
    }
    heldSockets.clear();
    pumpHttpQueue();
    if (earlyLoaded) {
      earlyLoaded = false;
      callbacks.onLoaded?.();
    }
  };

  const waitDrain = link => new Promise((resolve, reject) => {
    const dc = link.tunnel.dc;
    if (link.closed || dc.readyState !== 'open') { reject(new Error('Data channel closed.')); return; }
    if (dc.bufferedAmount < CHUNK) { resolve(); return; }
    let timer;
    const done = err => {
      clearTimeout(timer);
      dc.removeEventListener('bufferedamountlow', onLow);
      dc.removeEventListener('close', onClose);
      err ? reject(err) : resolve();
    };
    const onLow = () => done();
    const onClose = () => done(new Error('Data channel closed.'));
    dc.addEventListener('bufferedamountlow', onLow, { once: true });
    dc.addEventListener('close', onClose, { once: true });
    timer = setTimeout(() => {
      if (dc.bufferedAmount < CHUNK) done();
      else done(new Error('Data channel backpressure timeout.'));
    }, 15000);
  });

  const failLink = (link, message, err) => {
    if (link.closed) return;
    console.error(`[v3-bridge] ${message}:`, err);
    if (active === link) releaseActive(); else closeLink(link);
    callbacks.onError?.(`${message}: ${err?.message || err}`, link.tunnel.dc);
  };

  const enqueueSend = (link, version, payloadBytes) => {
    if (!link || link.closed) return;
    link.sendQueue = link.sendQueue.then(async () => {
      for (const f of encodeConnectFrames(version, payloadBytes)) {
        if (link.closed || link.tunnel.dc.readyState !== 'open') return;
        if (link.tunnel.dc.bufferedAmount >= CHUNK) await waitDrain(link);
        if (link.closed || link.tunnel.dc.readyState !== 'open') return;
        const sealed = await link.sendCipher.seal(f);
        if (link.closed) return;
        link.tunnel.dc.send(sealed);
        link.sentFrames++;
      }
    }).catch(err => failLink(link, 'Tunnel send error', err));
  };

  const sendEnvelope = (meta, raw) => {
    if (!stream) return;
    if (stream.token) meta.seq = ++stream.sent;
    const version = raw ? BINARY_ENVELOPE_VERSION : JSON_FRAME_VERSION;
    const bytes = raw ? packBinaryEnvelope(meta, raw) : encodeJson(meta);
    if (resumable()) {
      stream.unacked.push({ sequence: meta.seq, version, bytes });
      stream.unackedBytes += bytes.byteLength;
      if (stream.unackedBytes > MAX_UNACKED_BYTES) {
        // The live tunnel can still finish. Only a later resumption is impossible.
        stream.broken = true;
        stream.unacked.length = 0;
        if (!active) { resetStream(); return; }
      }
    }
    if (active) active.lastSentAt = Date.now();
    enqueueSend(active, version, bytes);
  };

  const enqueueHttp = m => {
    const prio = httpPriority(m.path);
    if (prio < 2 && stream.httpPendingQueue.length > 0) {
      let insertAt = stream.httpPendingQueue.length;
      while (insertAt > 0 && httpPriority(stream.httpPendingQueue[insertAt - 1].path) > prio) insertAt--;
      stream.httpPendingQueue.splice(insertAt, 0, m);
    } else {
      stream.httpPendingQueue.push(m);
    }
  };

  const pumpHttpQueue = () => {
    while (stream && stream.inFlightHttp.size < MAX_CONCURRENT_HTTP && stream.httpPendingQueue.length > 0) {
      const m = stream.httpPendingQueue.shift();
      stream.inFlightHttp.add(m.id);
      sendEnvelope({
        type: 'http', id: m.id, method: m.method, path: m.path, headers: m.headers,
        ...(m.surface ? { surface: m.surface } : {}),
        ...(m.previewRouteKey ? { previewRouteKey: m.previewRouteKey } : {}),
        ...(supportsGzip ? { acceptBodyEncoding: 'gzip' } : {}),
        ...(m.acceptStream === true ? { acceptStream: true } : {}),
      }, m.body instanceof ArrayBuffer && m.body.byteLength > 0 ? m.body : null);
    }
  };

  const activate = (link, msg) => {
    if (link.authOkReceived) return;
    link.authOkReceived = true;
    const resumed = resumable() && msg.resumed === true && msg.resume === stream.token;
    if (active && active !== link) closeLink(active);
    if (pending === link) pending = null;
    active = link;
    clearTimeout(graceTimer);
    graceTimer = null;
    if (resumed) {
      acknowledge(stream, msg.ack);
      for (const entry of stream.unacked) enqueueSend(link, entry.version, entry.bytes);
    } else {
      if (stream?.announced) resetStream();
      stream = createStream(typeof msg.resume === 'string' && msg.resume ? msg.resume : null);
    }
    link.markReady();
    // The frame can still be installing its worker. Stop the ICE deadline
    // now and leave frame readiness to the workspace timeout.
    callbacks.onTunnelReady?.(link.tunnel.dc);
    notifyConnected(link);
  };

  const deliver = async (owner, msg, raw) => {
    if (stream !== owner) return;
    // A terminal response can cross a timeout/cancel in flight. Only the
    // first completion of a live request can release its concurrency slot.
    if (msg.type === 'http-end' || msg.type === 'http-result' || msg.type === 'http-error') {
      if (!stream.inFlightHttp.delete(msg.id)) return;
      pumpHttpQueue();
    } else if ((msg.type === 'http-head' || msg.type === 'http-chunk') && !stream.inFlightHttp.has(msg.id)) return;
    let bytes = raw?.byteLength > 0 ? raw : null;
    if (!bytes && msg.type.startsWith('http-') && typeof msg.body === 'string' && msg.body.length > 0) bytes = fromBase64(msg.body);
    if (bytes && msg.bodyEncoding === 'gzip' && msg.type !== 'http-chunk') bytes = await gunzipBytes(bytes);
    if (stream !== owner) return;
    const data = bytes ? bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) : undefined;
    const transfer = data ? [data] : [];
    switch (msg.type) {
      case 'http-head': post({ type: 'http-head', id: msg.id, status: msg.status, headers: msg.headers }); return;
      case 'http-chunk': if (data) post({ type: 'http-chunk', id: msg.id, chunk: data }, transfer); return;
      case 'http-end': post({ type: 'http-end', id: msg.id }); return;
      case 'http-result': post({ type: 'http-result', id: msg.id, status: msg.status, headers: msg.headers, body: data }, transfer); return;
      case 'http-error': post({ type: 'http-error', id: msg.id, message: msg.message || msg.reason || 'Host error' }); return;
      case 'ws-opened': post({ type: 'ws-opened', id: msg.id, protocol: msg.protocol }); return;
      case 'ws-data': post({ type: 'ws-data', id: msg.id, data: msg.data, binary: msg.binary === true, rawData: data }, transfer); return;
      case 'ws-close': post({ type: 'ws-close', id: msg.id, code: msg.code, reason: msg.reason }); return;
      case 'ws-error': post({ type: 'ws-error', id: msg.id, message: msg.message });
    }
  };

  const handleDecoded = (link, version, payload) => {
    let msg, raw;
    if (version === BINARY_ENVELOPE_VERSION) ({ metadata: msg, raw } = unpackBinaryEnvelope(payload));
    else msg = JSON.parse(decoder.decode(payload));
    if (msg.type === 'authOk') { activate(link, msg); return; }
    if (active !== link || !stream) return;
    if (msg.ack !== undefined) acknowledge(stream, msg.ack);
    if (msg.type === 'pong' || msg.type === 'ack' || !port || !link.connectedPosted) return;
    if (stream.token) {
      if (!acceptSequence(stream, msg.seq, payload.byteLength)) return;
      if (stream.freshMessages >= ACK_MESSAGES || stream.freshBytes >= ACK_BYTES) {
        stream.freshMessages = stream.freshBytes = 0;
        enqueueSend(link, JSON_FRAME_VERSION, encodeJson({ type: 'ack', ack: stream.received }));
      }
    }
    // Decompression is asynchronous and both tunnels can deliver during a change.
    const owner = stream;
    owner.delivery = owner.delivery.then(() => deliver(owner, msg, raw)).catch(err => {
      owner.broken = true;
      if (stream === owner && active) failLink(active, 'Tunnel receive error', err);
    });
  };

  const probeHealth = (timeoutMs = 3000) => {
    const link = active;
    if (!link || link.tunnel.dc.readyState !== 'open') {
      callbacks.onError?.('Tunnel closed while backgrounded.', link?.tunnel.dc);
      return;
    }
    if (link.probePending || link.probeTimer) return;
    link.probePending = true;
    sendPing(link);
    const expired = () => {
      link.probeTimer = null;
      if (link.closed || active !== link) return;
      link.probePending = false;
      link.suspect = true;
      callbacks.onError?.('Tunnel unresponsive after background resume.', link.tunnel.dc);
    };
    // A live upload may queue the ping. A frozen send buffer must not hide a
    // dead connection behind the ordinary 15-second backpressure timeout.
    const drainBudget = Math.max(1500, timeoutMs * 3);
    const watchDrain = () => {
      const sent = link.sentFrames, buffered = link.tunnel.dc.bufferedAmount;
      link.probeTimer = setTimeout(() => {
        if (link.closed || active !== link || !link.probePending) return;
        if (link.sentFrames !== sent || link.tunnel.dc.bufferedAmount < buffered) watchDrain();
        else expired();
      }, drainBudget);
    };
    watchDrain();
    link.sendQueue.then(() => {
      if (link.closed || active !== link || !link.probePending) return;
      link.probePending = false;
      clearTimeout(link.probeTimer);
      link.probeTimer = setTimeout(expired, timeoutMs);
    });
  };

  const receiveFrom = (link, channel, key, ready) => {
    const cipher = new V3FrameCipher(key), reassembler = new ConnectFrameReassembler();
    let queue = ready;
    channel.onmessage = evt => {
      if (link.closed || typeof evt.data === 'string') return;
      const data = new Uint8Array(evt.data);
      queue = queue.then(async () => {
        if (link.closed) return;
        const plain = await cipher.open(data);
        if (link.closed) return;
        // Every authenticated chunk demonstrates liveness, even mid-transfer.
        link.lastReceivedAt = Date.now();
        link.probePending = false;
        clearTimeout(link.probeTimer);
        link.probeTimer = null;
        if (link.suspect) { link.suspect = false; callbacks.onRecovered?.(link.tunnel.dc); }
        const done = reassembler.push(plain);
        if (done) handleDecoded(link, done.version, done.payload);
      }).catch(err => failLink(link, 'Tunnel receive error', err));
    };
  };

  const attachTunnel = tunnel => {
    if (destroyed) return;
    closeLink(pending);
    // Without resumption the previous tunnel has no value once a new one starts.
    if (!resumable()) releaseActive();
    tunnel.dc.bufferedAmountLowThreshold = CHUNK / 4;
    let markReady;
    const ready = new Promise(resolve => { markReady = resolve; });
    const link = pending = {
      tunnel, sendCipher: new V3FrameCipher(tunnel.ciphers.sendKey), sendQueue: Promise.resolve(),
      sentFrames: 0, lastReceivedAt: 0, lastSentAt: 0, markReady,
      authOkReceived: false, connectedPosted: false,
      pingTimer: null, probeTimer: null, probePending: false, suspect: false, closed: false,
    };
    receiveFrom(link, tunnel.dc, tunnel.ciphers.recvKey, Promise.resolve());
    // Bulk frames can overtake authOk on the main channel.
    if (tunnel.bulk) receiveFrom(link, tunnel.bulk, tunnel.ciphers.bulkKey, ready);
  };

  const holdRequest = message => {
    const timer = setTimeout(() => {
      held.delete(message.id);
      post({ type: 'http-error', id: message.id, message: 'Reconnecting to host…' });
    }, HELD_REQUEST_MS);
    held.set(message.id, { message, timer });
  };

  const holdSocket = message => {
    const timer = setTimeout(() => {
      heldSockets.delete(message.id);
      post({ type: 'ws-close', id: message.id, code: 1006, reason: 'Reconnecting to host…' });
    }, HELD_REQUEST_MS);
    heldSockets.set(message.id, { open: message, messages: [], timer });
  };

  const onPortMessage = m => {
    if (m.type === 'workspace-loaded') {
      if (active?.connectedPosted) callbacks.onLoaded?.();
      else if (premounted) {
        earlyLoaded = true;
        callbacks.onPremountLoaded?.();
      }
      return;
    }
    if (m.type === 'workspace-switch' || m.type === 'disconnect' || m.type === 'overview') {
      callbacks.onReturnOverview?.();
      return;
    }
    if (m.type === 'http-cancel' && held.has(m.id)) {
      clearTimeout(held.get(m.id).timer);
      held.delete(m.id);
      return;
    }
    if (!stream?.announced || !(active || resumable())) {
      if (m.type === 'http' && ['GET', 'HEAD'].includes(m.method) && held.size < 128) holdRequest(m);
      else if (m.type === 'http') post({ type: 'http-error', id: m.id, message: 'Reconnecting to host…' });
      else if (m.type === 'ws-open' && heldSockets.size < 32) holdSocket(m);
      else if ((m.type === 'ws-data' || m.type === 'ws-send') && heldSockets.has(m.id)) heldSockets.get(m.id).messages.push(m);
      else if (m.type === 'ws-close' && heldSockets.has(m.id)) { clearTimeout(heldSockets.get(m.id).timer); heldSockets.delete(m.id); }
      else if (m.type === 'ws-open') post({ type: 'ws-close', id: m.id, code: 1006, reason: 'Reconnecting to host…' });
      return;
    }
    const surface = {
      ...(m.surface ? { surface: m.surface } : {}),
      ...(m.previewRouteKey ? { previewRouteKey: m.previewRouteKey } : {}),
    };
    if (m.type === 'http') {
      enqueueHttp(m);
      pumpHttpQueue();
    } else if (m.type === 'http-cancel') {
      const queuedIdx = stream.httpPendingQueue.findIndex(item => item.id === m.id);
      if (queuedIdx >= 0) {
        stream.httpPendingQueue.splice(queuedIdx, 1);
      } else if (stream.inFlightHttp.delete(m.id)) {
        sendEnvelope({ type: 'http-cancel', id: m.id });
        pumpHttpQueue();
      }
    } else if (m.type === 'ws-open') {
      sendEnvelope({
        type: 'ws-open', id: m.id, path: m.path, protocols: m.protocols, ...surface,
        ...(supportsGzip ? { acceptBodyEncoding: 'gzip' } : {}),
      });
    } else if (m.type === 'ws-data' || m.type === 'ws-send') {
      const meta = { type: 'ws-data', id: m.id, binary: m.binary === true, ...surface };
      if (m.rawData instanceof ArrayBuffer) sendEnvelope(meta, m.rawData);
      else sendEnvelope({ ...meta, data: m.data });
    } else if (m.type === 'ws-close') {
      sendEnvelope({ type: 'ws-close', id: m.id, code: m.code, reason: m.reason, ...surface });
    }
  };

  const onWindowMessage = evt => {
    if (destroyed || evt.origin !== workspaceOrigin || evt.source !== workspaceFrame.contentWindow) return;
    if (evt.data?.type === 'workspace-failed' && evt.data.connectionId === initialConnectionId) {
      callbacks.onFailed?.();
      return;
    }
    if (port || evt.data?.type !== 'workspace-ready' || evt.data.connectionId !== initialConnectionId || evt.ports.length !== 1) return;
    port = evt.ports[0];
    port.onmessage = msgEvt => onPortMessage(msgEvt.data);
    port.start();
    if (premounted && !active?.connectedPosted) post({ type: 'premount' });
    notifyConnected(active);
  };
  window.addEventListener('message', onWindowMessage);

  workspaceFrame.src = `${workspaceOrigin}/workspace.html?connectionId=${encodeURIComponent(initialConnectionId)}&deviceId=${encodeURIComponent(peer.nodeId)}`;

  return {
    attachTunnel,
    premount() {
      premounted = true;
      if (port && !active?.connectedPosted) post({ type: 'premount' });
    },
    probeHealth,
    /** Fields for the next authProof. An empty token asks the host for a new resumable session. */
    resumeOffer: () => resumable() ? { resume: stream.token, ack: stream.received } : { resume: '' },
    /** The transport is gone. A resumable session keeps its sockets and requests for the next one. */
    releaseTunnel(dc) {
      if (pending?.tunnel.dc === dc) closeLink(pending);
      if (active?.tunnel.dc === dc) releaseActive();
    },
    detachTunnel(reason) {
      closeLink(pending);
      closeLink(active);
      resetStream(reason);
    },
    /** Resolves once the host was told to end the session, or immediately if it cannot be told. */
    async destroy() {
      if (destroyed) return;
      destroyed = true;
      const link = active, ending = resumable();
      closeLink(pending);
      clearTimeout(graceTimer);
      for (const { timer } of held.values()) clearTimeout(timer);
      held.clear();
      for (const { timer } of heldSockets.values()) clearTimeout(timer);
      heldSockets.clear();
      stream = null;
      post({ type: 'transport-closed', reason: 'Disconnected' });
      window.removeEventListener('message', onWindowMessage);
      if (port) { try { port.close(); } catch {} port = null; }
      workspaceFrame.src = 'about:blank';
      if (!link) return;
      stopTimers(link);
      if (ending && link.tunnel.dc.readyState === 'open') {
        enqueueSend(link, JSON_FRAME_VERSION, encodeJson({ type: 'session-end' }));
        await Promise.race([link.sendQueue, new Promise(resolve => setTimeout(resolve, 300))]);
      }
      closeLink(link);
    },
  };
}

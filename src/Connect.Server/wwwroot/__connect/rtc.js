import { connectionTiming } from './timings.js?v=44';
import { provePeer } from './keys.js?v=44';
const MAX_MESSAGE = 32 * 1024 * 1024;
const MAX_BINARY_METADATA = 64 * 1024;
const CHUNK = 48 * 1024;
const MAX_AUTH_MESSAGE = 16 * 1024;
const IDLE_PROBE_INTERVAL_MS = 15000;
const IDLE_PROBE_THRESHOLD_MS = 20000;
const PATH_POLL_INTERVAL_MS = 15000;
const DIRECT_GATHER_SETTLE_MS = 2500;
let allowBulkHttp = true;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
export function toBase64(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  if (typeof bytes.toBase64 === 'function') return bytes.toBase64();
  let text = '';
  for (let offset = 0; offset < bytes.length; offset += 16384) text += String.fromCharCode(...bytes.subarray(offset, offset + 16384));
  return btoa(text);
}
export function fromBase64(text = '') {
  if (typeof Uint8Array.fromBase64 === 'function') return Uint8Array.fromBase64(text);
  const raw = atob(text), bytes = new Uint8Array(raw.length);
  for (let index = 0; index < bytes.length; index++) bytes[index] = raw.charCodeAt(index);
  return bytes;
}

// A nominated pair is a compatibility fallback only when it is unambiguous.
// Missing candidate stats never constitute evidence of a direct path.
function selectedPair(stats) {
  if (!stats) return {};
  const selected = new Set();
  for (const value of stats.values()) if (value.type === 'transport' && value.selectedCandidatePairId) selected.add(value.selectedCandidatePairId);
  let pair;
  if (selected.size === 1) pair = stats.get([...selected][0]);
  else if (selected.size === 0) {
    const nominated = [...stats.values()].filter(value => value.type === 'candidate-pair' && value.state === 'succeeded' && value.nominated);
    if (nominated.length === 1) pair = nominated[0];
  }
  if (pair?.type !== 'candidate-pair' || pair.state !== 'succeeded') return {};
  const transports = [...stats.values()].filter(value => value.type === 'transport' && (
    typeof value.selectedCandidatePairId === 'string' && stats.get(value.selectedCandidatePairId) === pair
    || typeof pair.transportId === 'string' && value.id === pair.transportId
  ));
  return { pair, transport: transports.length === 1 ? transports[0] : undefined };
}
export function selectedPath(stats, relayOnly = false) {
  const { pair } = selectedPair(stats);
  if (!pair) return { type: 'unknown', relay: null };
  const known = new Set(['host', 'srflx', 'prflx', 'relay']);
  const localType = stats.get(pair.localCandidateId)?.candidateType, remoteType = stats.get(pair.remoteCandidateId)?.candidateType;
  if (!known.has(localType) || !known.has(remoteType)) return { type: 'unknown', relay: null };
  // A peer-reflexive address discovered under relay-only policy uses a relayed ICE base.
  const relay = localType === 'relay' || remoteType === 'relay' || (relayOnly && localType === 'prflx');
  if (relayOnly && !relay) return { type: 'unknown', relay: null };
  return { type: relay ? 'relay' : 'direct', relay, localType, remoteType };
}

const detailText = (value, maximum = 253) => typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, maximum) : '';
export function classifyAddressFamily(address) {
  if (typeof address !== 'string' || !address) return 'unknown';
  const lower = address.toLowerCase();
  if (lower.endsWith('.local')) return 'mdns';
  if (!lower.includes(':')) return 'ipv4';
  if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return 'ipv6-ll';
  if (lower.startsWith('fc') || lower.startsWith('fd')) return 'ipv6-ula';
  if (lower === '::1') return 'ipv6-lo';
  return 'ipv6-global';
}
export function parseCandidateTelemetry(line) {
  if (typeof line !== 'string' || !line.trim()) return null;
  const parts = line.trim().replace(/^a=/, '').replace(/^candidate:/, '').split(/\s+/);
  if (parts.length < 8 || parts[6] !== 'typ') return null;
  const protocol = parts[2].toLowerCase() === 'tcp' ? 'tcp' : 'udp';
  const address = parts[4], type = parts[7].toLowerCase();
  const family = classifyAddressFamily(address);
  return { type: ['host', 'srflx', 'prflx', 'relay'].includes(type) ? type : 'other', protocol, family };
}
export function prioritizeIpv6Candidate(line) {
  if (typeof line !== 'string' || !line.trim()) return line;
  const parsed = parseCandidateTelemetry(line);
  if (!parsed || parsed.family !== 'ipv6-global' || parsed.protocol !== 'udp' || parsed.type === 'relay') return line;
  const prefix = line.startsWith('a=') ? 'a=' : '';
  const body = prefix ? line.slice(2) : line;
  const parts = body.trim().split(/\s+/);
  if (parts.length < 8 || !/^\d+$/.test(parts[3])) return line;
  const boosted = parsed.type === 'host' ? '2130706431' : '2122260223';
  if (Number(parts[3]) >= Number(boosted)) return line;
  parts[3] = boosted;
  return prefix + parts.join(' ');
}
export function summarizeIceStats(stats) {
  if (!stats) return [];
  const pairs = [];
  for (const value of stats.values()) {
    if (value.type !== 'candidate-pair') continue;
    const local = stats.get(value.localCandidateId), remote = stats.get(value.remoteCandidateId);
    const sent = value.requestsSent || 0, recv = value.responsesReceived || 0, reqRecv = value.requestsReceived || 0;
    if (sent === 0 && recv === 0 && reqRecv === 0 && value.state !== 'succeeded' && !value.nominated) continue;
    const family = classifyAddressFamily(remote?.address || local?.address);
    pairs.push({
      local: detailText(local?.candidateType, 12) || 'unknown',
      remote: detailText(remote?.candidateType, 12) || 'unknown',
      family: family.startsWith('ipv6') ? 'ipv6' : family === 'ipv4' ? 'ipv4' : family,
      proto: detailText(local?.protocol || remote?.protocol, 8) || '',
      relayProto: detailText(local?.relayProtocol, 8) || '',
      state: detailText(value.state, 16) || 'unknown',
      sent, recv, reqRecv,
      nom: value.nominated === true,
      ...(typeof value.currentRoundTripTime === 'number' ? { rttMs: Math.round(value.currentRoundTripTime * 1000) } : {}),
    });
  }
  pairs.sort((a, b) => (b.nom - a.nom) || ((b.state === 'succeeded') - (a.state === 'succeeded')) || ((b.sent + b.recv + b.reqRecv) - (a.sent + a.recv + a.reqRecv)));
  return pairs.slice(0, 12);
}
export function formatIceTelemetry(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return '';
  return entries.map((entry, index) => {
    const counts = map => Object.entries(map || {}).map(([k, v]) => `${k}=${v}`).join(',') || 'none';
    const errs = (entry.errors || []).map(e => `${e.code}${e.scheme ? '(' + e.scheme + ')' : ''}@${e.ms}ms`).join(',');
    const pairs = (entry.pairs || []).slice(0, 6).map(p => `${p.local}->${p.remote}[${p.family ? p.family + '/' : ''}${p.proto}${p.relayProto ? '/' + p.relayProto : ''}:${p.state}${p.nom ? '*' : ''} s=${p.sent} r=${p.recv} in=${p.reqRecv}${p.rttMs !== undefined ? ' ' + p.rttMs + 'ms' : ''}]`).join('; ');
    return `P${index + 1}[${entry.mode}/${entry.outcome} ${entry.durationMs ?? 0}ms] L(${counts(entry.local)}) R(${counts(entry.remote)})${errs ? ' ERR(' + errs + ')' : ''}${pairs ? ' PAIRS(' + pairs + ')' : ''}`;
  }).join(' | ');
}
function endpoint(candidate) {
  const address = detailText(candidate?.address), port = candidate?.port;
  if (!address) return '';
  const host = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address;
  return host + (Number.isInteger(port) && port > 0 && port <= 65535 ? `:${port}` : '');
}
export function connectionDetails(stats, peer, verified) {
  if (peer.connectionState !== 'connected') return { dtlsState: peer.connectionState, verified: false };
  const { pair, transport } = selectedPair(stats);
  const local = pair && stats.get(pair.localCandidateId), remote = pair && stats.get(pair.remoteCandidateId);
  const dtlsState = transport?.dtlsState || peer.sctp?.transport?.state || 'unknown';
  const protocol = local?.protocol === remote?.protocol && ['udp', 'tcp'].includes(local?.protocol) ? local.protocol : '';
  return {
    source: endpoint(local), target: endpoint(remote), sourceType: detailText(local?.candidateType, 16), targetType: detailText(remote?.candidateType, 16),
    protocol, relayProtocol: ['udp', 'tcp', 'tls'].includes(local?.relayProtocol) ? local.relayProtocol : '',
    dtlsState, verified: verified === true,
    tlsVersion: dtlsState === 'connected' ? detailText(transport?.tlsVersion, 8) : '',
    cipher: dtlsState === 'connected' ? detailText(transport?.dtlsCipher, 128) : '',
  };
}

export class WorkspaceConnection extends EventTarget {
  constructor(id, iceServers, relayOnly = false, credential, options = {}) {
    super();
    if (!credential?.root) throw new Error('Bitte den Link-Schlüssel erneut einfügen.');
    this.id = id; this.credential = credential; this.authenticated = false; this.authState = 'waiting'; this.receiveChain = Promise.resolve();
    this.relayOnly = relayOnly === true; this.directOnly = options.directOnly === true;
    this.directTimeoutMs = Number.isFinite(options.directTimeoutMs) && options.directTimeoutMs > 0 ? options.directTimeoutMs : 0;
    this.startedAt = Date.now();
    this.telemetry = { mode: this.directOnly ? 'direct-only' : this.relayOnly ? 'relay-only' : 'balanced', local: {}, remote: {}, errors: [], firstMs: {}, pairs: [], outcome: 'new' };
    this.pending = new Map(); this.pendingPings = new Map(); this.partial = new Map(); this.candidates = [];
    this.binaryFrames = false; this.supportsPing = false; this.ciphers = null; this.outbound = Promise.resolve();
    this.nextId = 1; this.sendChain = Promise.resolve(); this.httpSendChain = Promise.resolve(); this.closed = false; this.localCandidates = []; this.offerSent = false; this.lastReceivedAt = Date.now(); this.lastActivityAt = this.lastReceivedAt;
    this.path = { type: 'unknown', relay: null };
    this.peer = new RTCPeerConnection({ iceServers, iceTransportPolicy: relayOnly ? 'relay' : 'all', ...(this.directOnly ? { iceCandidatePoolSize: 2 } : {}) });
    this.channel = this.peer.createDataChannel('tlbx', { ordered: true });
    this.channel.binaryType = 'arraybuffer'; this.channel.bufferedAmountLowThreshold = CHUNK / 4;
    this.channel.addEventListener('message', event => this.queueFrame(event.data, false));
    this.channel.addEventListener('open', () => {
      clearTimeout(this.directTimer);
      connectionTiming('channel-open');
      this.progress('authentication', 'Der Schlüsselnachweis wird geprüft …');
      if (!this.authenticated) this.authTimer = setTimeout(() => this.fail(new Error('Der Zielrechner hat den Schlüsselnachweis nicht bestätigt.')), 15000);
    });
    this.channel.addEventListener('close', () => { if (!this.closed) this.fail(new Error('Der Datenkanal wurde geschlossen.')); });
    this.peer.addEventListener('icecandidate', event => {
      if (!event.candidate || this.closed) return;
      this.recordCandidate('local', event.candidate.candidate);
      const raw = this.directOnly ? prioritizeIpv6Candidate(event.candidate.candidate) : event.candidate.candidate;
      const candidate = { type: 'candidate', candidate: raw, sdpMid: event.candidate.sdpMid, sdpMLineIndex: event.candidate.sdpMLineIndex };
      if (this.offerSent) this.signal(candidate);
      else if (this.localCandidates.length < 128) this.localCandidates.push(candidate);
      else this.fail(new Error('Zu viele lokale Verbindungskandidaten.'));
    });
    this.peer.addEventListener('icecandidateerror', event => {
      if (this.closed || this.telemetry.errors.length >= 12) return;
      const scheme = typeof event.url === 'string' ? detailText(event.url.split(':')[0], 8) : '';
      this.telemetry.errors.push({ code: Number(event.errorCode) || 0, scheme, ms: Date.now() - this.startedAt });
    });
    this.peer.addEventListener('iceconnectionstatechange', () => {
      if (this.directOnly && !this.authenticated && this.peer.iceConnectionState === 'failed') {
        const error = new Error('Keine direkte Verbindung möglich.');
        error.directFallback = true;
        this.fail(error);
      }
    });
    this.peer.addEventListener('icegatheringstatechange', () => {
      if (!this.directOnly || this.closed || this.authenticated || this.peer.iceGatheringState !== 'complete') return;
      if (this.directGatherTimer || this.peer.connectionState === 'connected') return;
      this.directGatherTimer = setTimeout(() => {
        if (this.closed || this.authenticated || this.peer.connectionState === 'connected') return;
        void this.sampleTelemetry().finally(() => {
          if (this.closed || this.authenticated || this.peer.connectionState === 'connected') return;
          const error = new Error('Direktverbindung nicht erreichbar.');
          error.directFallback = true;
          this.fail(error);
        });
      }, DIRECT_GATHER_SETTLE_MS);
    });
    this.peer.addEventListener('connectionstatechange', () => {
      const state = this.peer.connectionState;
      if (state === 'failed' || state === 'closed') {
        const error = new Error('Die Verbindung zum Rechner ist abgebrochen.');
        if (this.directOnly && !this.authenticated) error.directFallback = true;
        this.fail(error);
      }
      if (state === 'connected') { clearTimeout(this.directTimer); clearTimeout(this.directGatherTimer); if (!this.authenticated) this.progress('channel', 'Der verschlüsselte Datenkanal wird geöffnet …'); void this.reportPath(); }
      else this.setPath({ type: 'unknown', relay: null, details: connectionDetails(null, this.peer, this.authenticated) });
      clearTimeout(this.disconnectTimer);
      // ICE disconnected is transient. Probe the authenticated data path before retiring it.
      if (state === 'disconnected') this.disconnectTimer = setTimeout(() => { if (this.peer.connectionState === 'disconnected') void this.probeHealth(); }, 15000);
    });
    this.partialTimer = setInterval(() => {
      for (const part of this.partial.values()) if (Date.now() - part.lastProgress > 60000) this.fail(new Error('Unvollständige Transportnachricht.'));
    }, 10000);
    this.pathTimer = setInterval(() => { void this.reportPath(); }, PATH_POLL_INTERVAL_MS);
    this.healthTimer = setInterval(() => {
      this.observeTransportProgress();
      if (Date.now() - this.lastReceivedAt >= IDLE_PROBE_THRESHOLD_MS) void this.probeHealth();
    }, IDLE_PROBE_INTERVAL_MS);
  }
  async start() {
    this.progress('signaling', 'Der Vermittlungsdienst wird verbunden …');
    this.connectTimer = setTimeout(() => this.fail(new Error('Der Verbindungsaufbau hat zu lange gedauert. Es konnte kein bestätigter Datenkanal aufgebaut werden. Prüfe die Netzwerk- und TURN-Erreichbarkeit.')), 45000);
    if (this.directOnly && this.directTimeoutMs > 0) {
      this.telemetryTimer = setInterval(() => { void this.sampleTelemetry(); }, 2000);
      this.directTimer = setTimeout(() => {
        if (this.closed || this.authenticated || this.peer.connectionState === 'connected') return;
        void this.sampleTelemetry().finally(() => {
          if (this.closed || this.authenticated || this.peer.connectionState === 'connected') return;
          const error = new Error('Direktverbindung hat das Zeitlimit erreicht.');
          error.directFallback = true;
          this.fail(error);
        });
      }, this.directTimeoutMs);
    }
    const url = new URL(`/ws/browser/${encodeURIComponent(this.id)}`, location.origin);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    this.socket = new WebSocket(url);
    let signaling = Promise.resolve();
    this.socket.addEventListener('message', event => {
      signaling = signaling.then(() => { if (!this.closed) return this.onSignal(event.data); }).catch(error => this.fail(error));
    });
    this.socket.addEventListener('close', () => { if (!this.closed) this.fail(new Error('Die Vermittlungsverbindung wurde getrennt.')); });
    this.socket.addEventListener('error', () => this.fail(new Error('Der Vermittlungsdienst ist nicht erreichbar.')));
    // Prepare ICE while WSS is opening; trickled candidates stay queued until the offer is sent.
    const offerReady = (async () => { const offer = await this.peer.createOffer(); if (this.closed) return null; await this.peer.setLocalDescription(offer); return offer; })();
    const [, offer] = await Promise.all([new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Vermittlungsdienst antwortet nicht.')), 15000);
      this.socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      this.socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Verbindung zum Vermittlungsdienst fehlgeschlagen.')); }, { once: true });
      this.socket.addEventListener('close', () => { clearTimeout(timer); reject(new Error('Vermittlungsverbindung geschlossen.')); }, { once: true });
    }), offerReady]);
    if (this.closed || !offer) return;
    connectionTiming('signaling-open');
    this.progress('ice', this.directOnly ? 'Direktverbindung wird gesucht (STUN) …' : this.relayOnly ? 'Verbindung über TURN-Relay wird aufgebaut …' : 'Eine direkte Verbindung oder ein TURN-Relay wird gesucht …');
    this.signal({ type: 'offer', sdp: offer.sdp }); this.offerSent = true;
    const queued = this.localCandidates.splice(0);
    if (this.directOnly) queued.sort((a, b) => (parseCandidateTelemetry(b.candidate)?.family === 'ipv6-global') - (parseCandidateTelemetry(a.candidate)?.family === 'ipv6-global'));
    for (const candidate of queued) this.signal(candidate);
  }
  signal(message) { if (this.socket?.readyState === WebSocket.OPEN) this.socket.send(JSON.stringify(message)); }
  async onSignal(raw) {
    if (typeof raw !== 'string' || raw.length > 163840) throw new Error('Ungültige Vermittlungsnachricht.');
    const message = JSON.parse(raw);
    if (message.type === 'answer') {
      if (this.peer.remoteDescription) throw new Error('Unerwartete zweite Verbindungsantwort.');
      if (this.telemetry && this.telemetry.firstMs.answer === undefined) this.telemetry.firstMs.answer = Date.now() - this.startedAt;
      await this.peer.setRemoteDescription({ type: 'answer', sdp: message.sdp });
      connectionTiming('answer-received');
      for (const candidate of this.candidates.splice(0)) await this.peer.addIceCandidate(candidate);
    } else if (message.type === 'candidate' && typeof message.candidate === 'string') {
      this.recordCandidate?.('remote', message.candidate);
      const line = this.directOnly ? prioritizeIpv6Candidate(message.candidate) : message.candidate;
      const candidate = { candidate: line, sdpMid: message.sdpMid ?? '0', sdpMLineIndex: message.sdpMLineIndex ?? 0 };
      if (this.peer.remoteDescription) await this.peer.addIceCandidate(candidate);
      else { if (this.candidates.length >= 128) throw new Error('Zu viele Verbindungskandidaten.'); this.candidates.push(candidate); }
    } else if (message.type === 'state' && ['failed', 'closed', 'authentication-timeout'].includes(message.state)) {
      const error = new Error(message.state === 'authentication-timeout'
        ? 'Der Zielrechner hat den Verbindungsaufbau wegen Zeitüberschreitung beendet. Der Datenkanal oder der Schlüsselnachweis konnte nicht abgeschlossen werden.'
        : 'Der Zielrechner konnte den Datenkanal nicht aufbauen oder hat ihn geschlossen. Prüfe die Netzwerk- und TURN-Erreichbarkeit.');
      if (this.directOnly && !this.authenticated && message.state !== 'authentication-timeout') error.directFallback = true;
      this.fail(error);
    } else if (message.type === 'close' || message.type === 'error') {
      const error = new Error(message.message || message.reason || 'Der Zielrechner hat die Verbindung geschlossen.');
      if (this.directOnly && !this.authenticated) error.directFallback = true;
      this.fail(error);
    }
  }
  recordCandidate(side, line) {
    if (!this.telemetry) return;
    const parsed = parseCandidateTelemetry(line);
    if (!parsed) return;
    const key = `${parsed.type}:${parsed.protocol}:${parsed.family}`;
    this.telemetry[side][key] = (this.telemetry[side][key] || 0) + 1;
    const mark = `${side}:${parsed.type}`;
    if (this.telemetry.firstMs[mark] === undefined) this.telemetry.firstMs[mark] = Date.now() - this.startedAt;
  }
  async sampleTelemetry() {
    if (this.closed || !this.telemetry) return;
    try { this.telemetry.pairs = summarizeIceStats(await this.peer.getStats()); } catch {}
  }
  telemetrySnapshot(outcome) {
    if (!this.telemetry) return null;
    return {
      mode: this.telemetry.mode,
      outcome: outcome || this.telemetry.outcome,
      durationMs: Date.now() - this.startedAt,
      local: { ...this.telemetry.local },
      remote: { ...this.telemetry.remote },
      firstMs: { ...this.telemetry.firstMs },
      errors: this.telemetry.errors.slice(),
      pairs: this.telemetry.pairs.slice(),
    };
  }
  progress(phase, message) { if (this.closed) return; this.phase = phase; this.dispatchEvent(new CustomEvent('progress', { detail: message })); }
  async reportPath() {
    if (this.closed || !this.authenticated || this.reportingPath) return;
    this.reportingPath = true;
    try {
      const stats = await this.peer.getStats();
      if (this.telemetry) this.telemetry.pairs = summarizeIceStats(stats);
      if (!this.closed) this.setPath({ ...(this.peer.connectionState === 'connected' ? selectedPath(stats, this.peer.getConfiguration?.()?.iceTransportPolicy === 'relay') : { type: 'unknown', relay: null }), details: connectionDetails(stats, this.peer, this.authenticated) });
    } catch { if (!this.closed) this.setPath({ type: 'unknown', relay: null, details: connectionDetails(null, this.peer, this.authenticated) }); }
    finally { this.reportingPath = false; }
  }
  setPath(path) { if (JSON.stringify(path) === JSON.stringify(this.path)) return; this.path = path; this.dispatchEvent(new CustomEvent('path', { detail: path })); }
  observeTransportProgress() {
    const now = Date.now(), amount = this.channel.bufferedAmount;
    if (this.bufferedSampleAt !== undefined && now - this.bufferedSampleAt <= 10000 && amount < this.bufferedSampleAmount) this.lastActivityAt = now;
    this.bufferedSampleAt = now; this.bufferedSampleAmount = amount;
  }
  probeHealth({ fast = false } = {}) {
    if (this.closed || !this.authenticated) return Promise.resolve();
    if (fast && (
      this.channel.readyState !== 'open'
      || ['failed', 'closed'].includes(this.peer.connectionState)
      || ['failed', 'closed'].includes(this.peer.iceConnectionState)
      || (this.socket && this.socket.readyState !== WebSocket.OPEN)
    )) {
      this.fail(new Error('Die Verbindung wurde im Hintergrund unterbrochen.'));
      return Promise.resolve();
    }
    if (this.healthProbe && (!fast || this.healthProbeFast)) return this.healthProbe;
    const receivedAt = this.lastReceivedAt;
    const timeout = fast ? (this.supportsPing ? 2500 : 4000) : 15000;
    const confirmTimeout = this.supportsPing ? 2000 : 4000;
    // A delayed HTTP response must not tear down a tunnel carrying terminal data.
    // Require two independent unanswered probes, with no intervening inbound traffic.
    const runCheck = limit => this.supportsPing ? this.sendPing(limit) : this.request({ method: 'GET', path: '/api/version', headers: {} }, limit);
    const probe = runCheck(timeout)
      .then(() => { this.healthFailures = 0; })
      .catch(error => {
        if (this.closed) return;
        if (this.lastReceivedAt !== receivedAt || Date.now() - this.lastReceivedAt < timeout) { this.healthFailures = 0; return; }
        if (fast) {
          if (this.peer.connectionState === 'disconnected' || this.peer.iceConnectionState === 'disconnected') {
            this.fail(error);
            return;
          }
          return runCheck(confirmTimeout)
            .then(() => { this.healthFailures = 0; })
            .catch(confirmError => {
              if (this.closed) return;
              if (this.lastReceivedAt !== receivedAt || Date.now() - this.lastReceivedAt < confirmTimeout) { this.healthFailures = 0; return; }
              this.fail(confirmError);
            });
        }
        this.healthFailures = (this.healthFailures || 0) + 1;
        if (this.healthFailures >= 2) this.fail(error);
      }).finally(() => { if (this.healthProbe === probe) { this.healthProbe = null; this.healthProbeFast = false; } });
    this.healthProbe = probe;
    this.healthProbeFast = fast;
    return probe;
  }
  sendPing(timeout = 15000) {
    if (!this.authenticated) return Promise.reject(new Error('Der Schlüsselnachweis ist noch nicht abgeschlossen.'));
    const id = crypto.randomUUID(), deadline = Date.now() + timeout;
    return new Promise((resolve, reject) => {
      const expired = () => { if (this.pendingPings.get(id) !== entry) return; this.pendingPings.delete(id); reject(new Error('Der Zielrechner antwortet nicht.')); };
      const entry = { resolve, reject, timer: setTimeout(expired, timeout) }; this.pendingPings.set(id, entry);
      void this.send({ type: 'ping', id }, deadline).catch(error => { clearTimeout(entry.timer); if (this.pendingPings.get(id) !== entry) return; this.pendingPings.delete(id); reject(error); });
    });
  }
  hasRecentActivity() {
    this.observeTransportProgress();
    return !this.closed && this.authenticated && this.peer.connectionState === 'connected' && Date.now() - this.lastActivityAt < 1000;
  }
  send(message, deadline, binaryPayload = null) {
    const hasBody = binaryPayload !== null || Boolean(message.body);
    const queue = message.type === 'http' && (hasBody || !['GET', 'HEAD'].includes(message.method)) ? 'httpSendChain' : 'sendChain';
    const task = this[queue].then(() => this.sendMessage(message, deadline, binaryPayload));
    this[queue] = task.catch(() => {});
    return task;
  }
  async sendMessage(message, deadline, binaryPayload = null) {
    if (!this.authenticated && message.type !== 'authProof') throw new Error('Der Schlüsselnachweis ist noch nicht abgeschlossen.');
    if (this.closed || this.channel.readyState !== 'open') throw new Error('Der Arbeitsplatz ist nicht verbunden.');
    const useBinary = this.binaryFrames && binaryPayload !== null;
    let data, version = 1;
    if (useBinary) {
      const payload = binaryPayload instanceof Uint8Array ? binaryPayload : new Uint8Array(binaryPayload);
      const metaBytes = encoder.encode(JSON.stringify(message));
      if (metaBytes.length === 0 || metaBytes.length > MAX_BINARY_METADATA) throw new Error('Ungültige Transportmetadaten.');
      if (4 + metaBytes.length + payload.byteLength > MAX_MESSAGE) throw new Error('Die Übertragung überschreitet die maximale Nachrichtengröße.');
      data = new Uint8Array(4 + metaBytes.length + payload.byteLength);
      new DataView(data.buffer).setUint32(0, metaBytes.length, true);
      data.set(metaBytes, 4);
      data.set(payload, 4 + metaBytes.length);
      version = 2;
    } else {
      data = encoder.encode(JSON.stringify(message));
      if (data.length > MAX_MESSAGE) throw new Error('Die Übertragung überschreitet die maximale Nachrichtengröße.');
    }
    const expires = deadline ?? Date.now() + 60000 + Math.ceil(data.length / 65536) * 1000;
    const messageId = this.nextId++ >>> 0;
    for (let offset = 0; offset < data.length; offset += CHUNK) {
      if (this.channel.bufferedAmount >= CHUNK) await this.drain(expires);
      if (Date.now() >= expires) throw new Error('Die Übertragung hat ihr Zeitlimit erreicht.');
      if (this.closed) throw new Error('Verbindung geschlossen.');
      const count = Math.min(CHUNK, data.length - offset), frame = new Uint8Array(13 + count), view = new DataView(frame.buffer);
      frame[0] = version; view.setUint32(1, messageId, true); view.setUint32(5, offset, true); view.setUint32(9, data.length, true); frame.set(data.subarray(offset, offset + count), 13);
      await this.writeFrame(frame); this.bufferedSampleAt = Date.now(); this.bufferedSampleAmount = this.channel.bufferedAmount;
    }
  }
  // After the key proof every frame is sealed. Counters are assigned in call order and
  // ciphertexts are sent through one ordered chain, so concurrent queues cannot reorder them.
  writeFrame(frame) {
    if (!this.ciphers) { this.channel.send(frame); return Promise.resolve(); }
    const sealed = this.ciphers.send.seal(frame);
    const task = this.outbound.then(() => sealed).then(data => {
      if (this.closed || this.channel.readyState !== 'open') throw new Error('Verbindung geschlossen.');
      this.channel.send(data);
    });
    this.outbound = task.catch(error => { if (!this.closed) this.fail(error); });
    return task;
  }
  drain(deadline = Date.now() + 60000) {
    return new Promise((resolve, reject) => {
      let timer, done = false, amount = this.channel.bufferedAmount, lastProgress = Date.now();
      const finish = error => { if (done) return; done = true; clearTimeout(timer); this.channel.removeEventListener('bufferedamountlow', low); this.channel.removeEventListener('close', close); error ? reject(error) : resolve(); };
      const low = () => { this.observeTransportProgress(); finish(); }, close = () => finish(new Error('Datenkanal geschlossen.'));
      const check = () => {
        const now = Date.now(), current = this.channel.bufferedAmount;
        if (current < amount) { lastProgress = now; this.lastActivityAt = now; } amount = current;
        if (this.closed || this.channel.readyState !== 'open') { close(); return; }
        if (current <= this.channel.bufferedAmountLowThreshold) { low(); return; }
        if (now - lastProgress >= 15000 || now >= deadline) { finish(new Error('Der Zielrechner nimmt keine Daten an.')); return; }
        timer = setTimeout(check, Math.min(1000, deadline - now));
      };
      this.channel.addEventListener('bufferedamountlow', low, { once: true }); this.channel.addEventListener('close', close, { once: true });
      check();
    });
  }

  queueFrame(data, bulk) {
    this.receiveChain = this.receiveChain.then(() => this.receive(data, bulk)).catch(error => this.fail(error));
  }
  openBulkChannel() {
    let channel;
    try { channel = this.peer.createDataChannel('tlbx-bulk', { ordered: true }); }
    catch { return; } // The main channel remains available if a browser cannot open another.
    this.bulkChannel = channel;
    channel.binaryType = 'arraybuffer';
    channel.addEventListener('message', event => this.queueFrame(event.data, true));
    const unavailable = () => {
      if (this.closed) return;
      // Repair with the original transport if the optional channel fails.
      allowBulkHttp = false;
      this.fail(new Error('Der Download-Datenkanal wurde geschlossen.'));
    };
    channel.addEventListener('close', unavailable);
    channel.addEventListener('error', unavailable);
  }
  async receive(buffer, bulk = false) {
    if (this.closed) return;
    if (bulk && !this.authenticated) throw new Error('Download-Daten vor Abschluss des Schlüsselnachweises.');
    if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 13 || buffer.byteLength > 65536) throw new Error('Ungültiger Transportframe.');
    if (this.ciphers) {
      buffer = (await (bulk ? this.ciphers.bulk : this.ciphers.receive).open(new Uint8Array(buffer))).buffer;
      if (this.closed) return;
      if (buffer.byteLength < 13) throw new Error('Ungültiger Transportframe.');
    } else if (bulk) throw new Error('Unverschlüsselte Download-Daten.');
    this.lastReceivedAt = Date.now(); this.lastActivityAt = this.lastReceivedAt; this.healthFailures = 0;
    const view = new DataView(buffer), bytes = new Uint8Array(buffer), version = bytes[0], id = view.getUint32(1, true), offset = view.getUint32(5, true), total = view.getUint32(9, true), length = buffer.byteLength - 13;
    const limit = this.authenticated ? MAX_MESSAGE : MAX_AUTH_MESSAGE;
    if ((version !== 1 && version !== 2) || (version !== 1 && !this.authenticated) || total === 0 || total > limit || offset + length > total || length === 0) throw new Error('Ungültige Transportgrenzen.');
    let partial = this.partial.get(id);
    if (!partial && offset === 0 && length === total) {
      await this.receiveMessage(bytes.subarray(13), bulk, version);
      return;
    }
    if (!partial) {
      let allocated = 0; for (const entry of this.partial.values()) allocated += entry.total;
      if (offset !== 0 || this.partial.size >= 8 || allocated + total > 64 * 1024 * 1024) throw new Error('Zu viele unvollständige Nachrichten.');
      partial = { version, total, bulk, offset: 0, data: new Uint8Array(total), lastProgress: Date.now() }; this.partial.set(id, partial);
    }
    if (partial.version !== version || partial.bulk !== bulk || partial.total !== total || partial.offset !== offset) throw new Error('Ungültige Transportreihenfolge.');
    partial.data.set(bytes.subarray(13), offset); partial.offset += length; partial.lastProgress = Date.now();
    if (partial.offset === total) {
      this.partial.delete(id);
      await this.receiveMessage(partial.data, bulk, version);
    }
  }
  async receiveMessage(data, bulk = false, version = 1) {
    let message, rawPayload = null;
    if (version === 2) {
      if (data.byteLength < 4) throw new Error('Ungültige Binärnachricht.');
      const metaLength = new DataView(data.buffer, data.byteOffset, 4).getUint32(0, true);
      if (metaLength === 0 || metaLength > MAX_BINARY_METADATA || 4 + metaLength > data.byteLength) throw new Error('Ungültige Binärmetadaten.');
      message = JSON.parse(decoder.decode(data.subarray(4, 4 + metaLength)));
      rawPayload = data.slice(4 + metaLength);
    } else {
      message = JSON.parse(decoder.decode(data));
    }
    if (bulk && message.type !== 'http-result') throw new Error('Unerwartete Nachricht im Download-Datenkanal.');
    if (message.type === 'authChallenge') {
      if (this.authState !== 'waiting') throw new Error('Der Zielrechner hat den Schlüsselnachweis wiederholt.');
      this.authState = 'proving';
      let result;
      try { result = await provePeer(this.credential, message, this.peer, this.id); }
      catch (error) { if (['InvalidAccessError', 'DataError'].includes(error.name)) error.retryable = false; throw error; }
      if (this.closed) return;
      this.authState = 'proofSent';
      await this.send(result.proof);
      // The proof is the last plaintext frame; the host's authOk is already sealed.
      this.ciphers = result.ciphers;
    } else if (message.type === 'authOk') {
      if (this.authState !== 'proofSent' || !this.ciphers) throw new Error('Unerwartete Schlüsselbestätigung.');
      this.bodyEncoding = message.bodyEncoding === 'gzip' && typeof DecompressionStream === 'function' ? 'gzip' : undefined;
      this.binaryFrames = message.binaryFrames === true;
      this.supportsPing = this.binaryFrames;
      this.authState = 'authenticated'; this.authenticated = true; clearTimeout(this.authTimer); clearTimeout(this.connectTimer);
      if (allowBulkHttp && message.bulkHttp === true) this.openBulkChannel();
      connectionTiming('peer-authenticated');
      this.progress('workspace', 'Die Verbindung ist bestätigt. Der Arbeitsplatz wird geladen …');
      this.dispatchEvent(new Event('ready')); void this.reportPath();
    } else {
      if (!this.authenticated) throw new Error('Daten vor Abschluss des Schlüsselnachweises.');
      if (message.type === 'pong') {
        const pending = this.pendingPings.get(message.id);
        if (!pending) return;
        this.pendingPings.delete(message.id);
        clearTimeout(pending.timer);
        pending.resolve();
      } else if (message.type === 'http-result') {
        if (rawPayload !== null) message.rawBody = rawPayload;
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        clearTimeout(pending.timer);
        pending.resolve(message);
      } else if (message.type === 'ws-data') {
        if (rawPayload !== null || message.bodyEncoding) {
          const decoded = await decodeHttpBody(rawPayload !== null ? rawPayload : (message.data || ''), message.bodyEncoding);
          const owned = decoded.byteOffset === 0 && decoded.byteLength === decoded.buffer.byteLength
            ? decoded.buffer : decoded.slice().buffer;
          delete message.data;
          delete message.bodyEncoding;
          message.rawData = owned;
        }
        this.dispatchEvent(new CustomEvent('message', { detail: message }));
      } else this.dispatchEvent(new CustomEvent('message', { detail: message }));
    }
  }
  request(message, timeout = 60000, binaryPayload = null) {
    if (!this.authenticated) return Promise.reject(new Error('Der Schlüsselnachweis ist noch nicht abgeschlossen.'));
    if (this.pending.size >= 128) return Promise.reject(new Error('Zu viele gleichzeitige Anfragen.'));
    const id = crypto.randomUUID(), deadline = Date.now() + timeout;
    return new Promise((resolve, reject) => {
      const expired = () => { if (this.pending.get(id) !== entry) return; this.pending.delete(id); reject(new Error('Der Zielrechner antwortet nicht.')); };
      const entry = { resolve, reject, timer: setTimeout(expired, timeout) }; this.pending.set(id, entry);
      void this.send({ ...message, type: 'http', id }, deadline, binaryPayload).then(() => {
        if (this.pending.get(id) !== entry) return;
        clearTimeout(entry.timer); entry.timer = setTimeout(expired, Math.min(60000, Math.max(0, deadline - Date.now())));
      }).catch(error => { clearTimeout(entry.timer); if (this.pending.get(id) !== entry) return; this.pending.delete(id); reject(error); });
    });
  }
  fail(error) {
    if (this.closed) return;
    console.warn('[tlbx Link] Verbindungsfehler', { phase: this.phase || 'startup', peer: this.peer.connectionState, ice: this.peer.iceConnectionState, channel: this.channel.readyState, reason: error.message, receiveIdleMs: Date.now() - this.lastReceivedAt, pendingRequests: this.pending.size });
    this.close(); this.dispatchEvent(new CustomEvent('failure', { detail: error }));
  }
  close() {
    if (this.closed) return; this.closed = true;
    clearTimeout(this.authTimer); this.credential = null; this.ciphers = null;
    clearTimeout(this.connectTimer); clearTimeout(this.directTimer); clearTimeout(this.directGatherTimer); clearInterval(this.telemetryTimer); clearTimeout(this.disconnectTimer); clearInterval(this.partialTimer); clearInterval(this.pathTimer); clearInterval(this.healthTimer);
    for (const value of this.pending.values()) { clearTimeout(value.timer); value.reject(new Error('Verbindung geschlossen.')); }
    for (const value of this.pendingPings.values()) { clearTimeout(value.timer); value.reject(new Error('Verbindung geschlossen.')); }
    this.pending.clear(); this.pendingPings.clear(); this.partial.clear(); this.localCandidates.length = 0; this.socket?.close(); this.bulkChannel?.close(); this.channel.close(); this.peer.close();
  }
}

// Compression is negotiated by the authenticated host. Never decompress beyond
// the same body limit enforced by the native HTTP tunnel.
export async function decodeHttpBody(body, encoding) {
  const bytes = body instanceof Uint8Array ? body : body instanceof ArrayBuffer ? new Uint8Array(body) : fromBase64(body || ''), limit = 20 * 1024 * 1024;
  if (!encoding) {
    if (bytes.byteLength > limit) throw new Error('Die HTTP-Antwort ist zu groß.');
    return bytes;
  }
  if (encoding !== 'gzip' || typeof DecompressionStream !== 'function') throw new Error('Unbekannte HTTP-Kompression.');
  const reader = new ReadableStream({ start(controller) { controller.enqueue(bytes); controller.close(); } })
    .pipeThrough(new DecompressionStream('gzip')).getReader();
  const chunks = []; let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read(); if (done) break;
      if (length > limit - value.byteLength) throw new Error('Die HTTP-Antwort ist zu groß.');
      length += value.byteLength; chunks.push(value);
    }
  } catch (error) { await reader.cancel().catch(() => {}); throw error; }
  finally { reader.releaseLock(); }
  const decoded = new Uint8Array(length); let offset = 0;
  for (const chunk of chunks) { decoded.set(chunk, offset); offset += chunk.byteLength; }
  return decoded;
}

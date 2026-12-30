// Link v3 Launcher & Scope Overview.
// Overview handles scope provisioning, QR/code pairing, device visibility, and picking a computer.
// Clicking an online computer transitions immediately to full-viewport tlbx workspace.html.
import { connectionTiming } from './timings.js?v=2';
import * as cryptoV3 from './v3-crypto.js?v=2';
import * as store from './v3-store.js?v=1';
import { renderQrSvg } from './qr.js?v=1';
import * as securityV3 from './v3-security.js?v=47';
import {
  createWorkspaceSession,
  ConnectFrameReassembler,
  encodeConnectFrames,
} from './v3-bridge.js?v=53';

const origin = window.location.origin;
const hostLabel = window.location.host || 'this Link server';
const defaultPageTitle = 'tlbx Link';
const secOriginHostEl = document.getElementById('sec-origin-host');
if (secOriginHostEl) secOriginHostEl.textContent = hostLabel;
let browserSupportsMlKem1024 = null;
function updateSecurityBadge() {
  if (typeof globalThis.document === 'undefined') return;
  const btn = globalThis.document.getElementById?.('btn-sec-info');
  const label = globalThis.document.getElementById?.('sec-btn-label');
  const statusEl = globalThis.document.getElementById?.('sec-popover-status');
  if (!btn || !label) return;
  btn.classList?.remove?.('pq', 'classic');
  statusEl?.classList?.remove?.('pq', 'classic');
  if (browserSupportsMlKem1024 === true) {
    btn.classList?.add?.('pq');
    label.textContent = 'PQ · ML-KEM-1024 ⓘ';
    btn.title = 'This browser supports native WebCrypto ML-KEM-1024 hybrid key agreement.';
    if (statusEl) {
      statusEl.classList?.add?.('pq');
      statusEl.innerHTML = '<strong>Hybrid PQ ready (green):</strong> This browser natively supports WebCrypto <code>ML-KEM-1024</code>. Hosts with OS-native <code>ML-KEM-1024</code> negotiate hybrid <code>ML-KEM-1024 + P-256</code> automatically; older hosts fall back to classic <code>P-256</code> (yellow).';
    }
  } else if (browserSupportsMlKem1024 === false) {
    btn.classList?.add?.('classic');
    label.textContent = 'Classic · P-256 ⓘ';
    btn.title = 'This browser does not yet support WebCrypto ML-KEM-1024 (use Chrome/Edge 155+ for hybrid PQ).';
    if (statusEl) {
      statusEl.classList?.add?.('classic');
      statusEl.innerHTML = '<strong>Classic fallback (yellow):</strong> This browser does not yet expose WebCrypto <code>ML-KEM-1024</code> (e.g. Safari/Firefox). Tunnels use <code>P-256 ECDH + 256-bit PSK</code> and upgrade automatically once your browser adds ML-KEM-1024.';
    }
  }
}
void cryptoV3.detectMlKem1024Support().then(supported => {
  browserSupportsMlKem1024 = supported;
  if (typeof globalThis.document === 'undefined') return;
  updateSecurityBadge();
  const overview = globalThis.document.getElementById?.('overview-view');
  if (overview && typeof overview.classList?.contains === 'function' && !overview.classList.contains('hidden')) {
    renderOverview();
  }
});
function setPageTitle(label) {
  const clean = String(label ?? '').trim();
  document.title = clean || defaultPageTitle;
}
const decoder = new TextDecoder('utf-8', { fatal: true });
const wsOriginCacheKey = 'tlbx-link-v3:ws-origin';
const deepLinkHintKey = 'tlbx-link-v3:deeplink-hints';
function preconnectOrigin(targetOrigin) {
  try {
    if (!targetOrigin || !globalThis.document?.head || targetOrigin === origin) return;
    const link = document.createElement('link');
    link.rel = 'preconnect';
    link.href = targetOrigin;
    link.crossOrigin = 'anonymous';
    document.head.appendChild(link);
  } catch {}
}
async function fetchWorkspaceOrigin() {
  let cached = null;
  try {
    const raw = JSON.parse(localStorage.getItem(wsOriginCacheKey) || 'null');
    if (raw && raw.publicOrigin === origin && typeof raw.workspaceOrigin === 'string') {
      cached = raw.workspaceOrigin;
      preconnectOrigin(cached);
    }
  } catch {}
  const live = (async () => {
    try {
      const response = await fetch('/api/config', { signal: AbortSignal.timeout(10000) });
      if (!response.ok) return null;
      const cfg = await response.json();
      const versionEl = document.getElementById('app-version');
      if (versionEl && typeof cfg.version === 'string' && cfg.version.trim()) {
        versionEl.textContent = `v${cfg.version.trim().replace(/^v/i, '')}`;
      }
      if (new URL(cfg.publicOrigin).origin !== origin) return null;
      const wsOrig = new URL(cfg.workspaceOrigin).origin;
      try { localStorage.setItem(wsOriginCacheKey, JSON.stringify({ publicOrigin: origin, workspaceOrigin: wsOrig })); } catch {}
      return wsOrig;
    } catch { return null; }
  })();
  if (cached) { void live; return cached; }
  return live;
}

let workspaceOrigin = fetchWorkspaceOrigin();
let activeSession = null;
let hiddenAt = 0;

function syncWorkspaceViewport() {
  const view = $('workspace-view');
  if (!view) return;
  const vv = window.visualViewport;
  if (!vv) {
    view.style.top = '0px';
    view.style.height = '100%';
    view.style.bottom = '0px';
    return;
  }
  view.style.top = `${Math.max(0, Math.round(vv.offsetTop))}px`;
  view.style.height = `${Math.max(100, Math.round(vv.height))}px`;
  view.style.bottom = 'auto';
}

function clearSessionTimers(session) {
  if (!session) return;
  if (session.loadTimer) { clearTimeout(session.loadTimer); session.loadTimer = null; }
  if (session.retryTimer) { clearTimeout(session.retryTimer); session.retryTimer = null; }
  if (session.connectWatchdog) { clearTimeout(session.connectWatchdog); session.connectWatchdog = null; }
  if (session.webrtcDelayTimer) { clearTimeout(session.webrtcDelayTimer); session.webrtcDelayTimer = null; }
  if (session.stableTimer) { clearTimeout(session.stableTimer); session.stableTimer = null; }
}

function cancelLocalProbe(session) {
  const probe = session?.localProbe;
  if (!probe) return;
  session.localProbe = null;
  clearTimeout(probe.connectTimer);
  try { probe.ws?.close(); } catch {}
}
let deepLinkTarget = null;
let deepLinkConnecting = false;
let pendingPairingLink = null;
let pendingCourierLink = null;
const scopeRuntimes = new Map();
const pendingRecoveryByScope = new Map(); // RAM-only until user confirms backup; never persisted to IndexedDB.
const scopeFingerprints = new Map();
let emptyPairingState = null;
let idleController = null;
const recentDirect = 'tlbx-link-v3:recent-direct';

// Routing hints persisted in localStorage. Never used to skip peer cert,
// revocation, or E2EE verification; only to avoid cold TURN allocations
// and 1 extra signaling RTT on repeat connects.
function safeLocalStorage() {
  try { return globalThis.localStorage; } catch { return null; }
}

function recentDirectPath(session) {
  let raw = null;
  let maxAge = 600000;
  try { raw = sessionStorage.getItem(recentDirect); } catch {}
  if (!raw) {
    try {
      raw = safeLocalStorage()?.getItem(recentDirect) ?? null;
      maxAge = 86400000;
    } catch {}
  }
  try {
    const hint = JSON.parse(raw);
    const age = Date.now() - hint?.at;
    if (age >= 0 && age < maxAge && hint.scopeId === session.scopeId && hint.nodeId === session.peerNodeId) return hint;
  } catch { /* No usable hint. */ }
  return null;
}

function rememberPath(session) {
  if (session?.signal?.hostPair) {
    const value = JSON.stringify({
      scopeId: session.scopeId,
      nodeId: session.peerNodeId,
      priority: session.signal.localPriority,
      remoteAddress: session.signal.remoteAddress || undefined,
      remoteType: session.signal.remoteType || undefined,
      at: Date.now(),
    });
    try { sessionStorage.setItem(recentDirect, value); } catch {}
    try { safeLocalStorage()?.setItem(recentDirect, value); } catch {}
  } else {
    try { sessionStorage.removeItem(recentDirect); } catch {}
    try { safeLocalStorage()?.removeItem(recentDirect); } catch {}
  }
}

function normalizeIceAddress(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return trimmed || null;
}

function parseIceCandidateInfo(candidateLine) {
  if (typeof candidateLine !== 'string') return null;
  const parts = candidateLine.trim().split(/\s+/);
  if (parts.length < 8) return null;
  const protocol = (parts[2] || '').toLowerCase();
  const ip = normalizeIceAddress(parts[4]);
  const typIdx = parts.indexOf('typ');
  const type = typIdx >= 0 && parts[typIdx + 1] ? parts[typIdx + 1].toLowerCase() : null;
  return { ip, type, protocol };
}

function isUnroutableHostIp(ip) {
  if (!ip) return false;
  return /^fe[89ab][0-9a-f]:/i.test(ip) || /^169\.254\./.test(ip) || /^127\./.test(ip) || ip === '::1';
}

function splitSdpCandidates(sdp) {
  if (typeof sdp !== 'string' || !sdp.includes('a=candidate:')) {
    return { sdp, candidates: [] };
  }
  const kept = [];
  const candidates = [];
  let currentMid = '0';
  let mLineIndex = -1;
  for (const rawLine of sdp.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('m=')) {
      mLineIndex++;
      currentMid = String(mLineIndex);
      kept.push(line);
    } else if (line.startsWith('a=mid:')) {
      currentMid = line.slice(6).trim();
      kept.push(line);
    } else if (line.startsWith('a=candidate:')) {
      candidates.push({
        candidate: line.slice(2),
        sdpMid: currentMid,
        sdpMLineIndex: Math.max(0, mLineIndex),
      });
    } else if (line === 'a=end-of-candidates') {
      // Omit so prioritized/deferred candidates can be trickled cleanly.
    } else {
      kept.push(line);
    }
  }
  return { sdp: kept.join('\r\n') + '\r\n', candidates };
}

function deepLinkCacheKey(target) {
  if (!target) return null;
  return target.scopeSlug ? `${target.scopeSlug}/${target.boxSlug}` : target.boxSlug;
}

function getDeepLinkHint(target) {
  const key = deepLinkCacheKey(target);
  if (!key) return null;
  try {
    const map = JSON.parse(safeLocalStorage()?.getItem(deepLinkHintKey) || '{}');
    const hint = map?.[key];
    if (hint && typeof hint.scopeId === 'string' && typeof hint.nodeId === 'string') return hint;
  } catch {}
  return null;
}

function rememberDeepLinkHint(rt, peer) {
  try {
    const ls = safeLocalStorage();
    if (!ls) return;
    const path = getBoxDeepLinkPath(rt, peer);
    const parsed = path ? parseDeepLink(path) : null;
    const key = deepLinkCacheKey(parsed);
    if (!key) return;
    const map = JSON.parse(ls.getItem(deepLinkHintKey) || '{}');
    map[key] = { scopeId: rt.entry.scopeId, nodeId: peer.nodeId, name: peer.name };
    const slugKey = slugifyName(peer.name);
    if (slugKey && slugKey !== key) map[slugKey] = map[key];
    ls.setItem(deepLinkHintKey, JSON.stringify(map));
  } catch {}
}

const $ = id => document.getElementById(id);
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

function slugifyName(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function parseDeepLink(pathname) {
  const parts = String(pathname || '')
    .replace(/^\/+|\/+$/g, '')
    .split('/')
    .filter(Boolean);
  if (parts.length === 0) return null;
  if (parts[0] === 'index.html' || parts[0] === 'workspace.html' || parts[0] === '__connect' || parts[0] === 'api' || parts[0] === 'ws' || parts[0] === 'p' || parts[0] === 'c') return null;
  if (parts.length === 1) {
    const raw = decodeURIComponent(parts[0]);
    const boxSlug = slugifyName(raw);
    return boxSlug ? { scopeSlug: null, boxSlug, raw } : null;
  }
  const scopeSlug = slugifyName(decodeURIComponent(parts[0]));
  const raw = decodeURIComponent(parts[1]);
  const boxSlug = slugifyName(raw);
  return scopeSlug && boxSlug ? { scopeSlug, boxSlug, raw } : null;
}

function getBoxSlugCounts() {
  const counts = new Map();
  for (const rt of scopeRuntimes.values()) {
    for (const p of rt.peers.values()) {
      if (p.kind !== 'box') continue;
      const slug = slugifyName(p.name);
      if (slug) counts.set(slug, (counts.get(slug) || 0) + 1);
    }
  }
  return counts;
}

function getBoxDeepLinkPath(rt, box, counts = getBoxSlugCounts()) {
  const slug = slugifyName(box.name);
  if (!slug) return null;
  if ((counts.get(slug) || 0) > 1) {
    const scopeSlug = slugifyName(rt.entry.scopeName);
    return scopeSlug ? `/${encodeURIComponent(scopeSlug)}/${encodeURIComponent(slug)}` : null;
  }
  return `/${encodeURIComponent(slug)}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function hideReconnectBadge() {
  $('reconnect-badge').classList.add('hidden');
}

function showOverview({ updateHistory = true } = {}) {
  deepLinkTarget = null;
  deepLinkConnecting = false;
  if (activeSession) {
    endSession(activeSession);
    activeSession = null;
  }
  setPageTitle();
  hideReconnectBadge();
  $('workspace-view').classList.add('hidden');
  renderOverview();
  $('overview-view').classList.remove('hidden');
  if (updateHistory && window.location.pathname !== '/') {
    try { history.pushState({}, '', '/'); } catch {}
  }
}

function showConnecting() {
  $('overview-view').classList.add('hidden');
  $('workspace-view').classList.remove('hidden');
  if (activeSession?.loaded) {
    $('connect-overlay').classList.add('hidden');
    $('reconnect-badge').classList.remove('hidden');
  } else {
    hideReconnectBadge();
    $('connect-overlay').classList.remove('hidden');
    $('connect-status').textContent = '';
  }
}

// --- Modal Engine ---
function openModal(title, bodyHtml, footHtml) {
  $('modal-title').textContent = title;
  $('modal-body').innerHTML = bodyHtml;
  $('modal-foot').innerHTML = footHtml;
  $('modal').classList.remove('hidden');
  const firstInput = $('modal-body').querySelector('input');
  if (firstInput) firstInput.focus();
}

function closeModal() {
  $('modal').classList.add('hidden');
  $('modal-body').innerHTML = '';
  $('modal-foot').innerHTML = '';
}

function setModalError(msg) {
  let err = $('modal-error');
  if (!err) {
    err = document.createElement('p');
    err.id = 'modal-error';
    err.className = 'error';
    $('modal-body').appendChild(err);
  }
  err.textContent = msg;
}

function parsePairingDeepLink(pathname, hash) {
  const parts = String(pathname || '').replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  if (parts.length !== 2 || parts[0] !== 'p') return null;
  const code = securityV3.normalizePairingCode(decodeURIComponent(parts[1]));
  if (!code) return null;
  const expectedPubHash = hash ? String(hash).replace(/^#/, '').trim() || null : null;
  return { code, expectedPubHash };
}

function parseCourierDeepLink(pathname, hash) {
  const parts = String(pathname || '').replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  if (parts.length !== 2 || parts[0] !== 'c') return null;
  const code = securityV3.normalizePairingCode(decodeURIComponent(parts[1]));
  const secretB64 = hash ? String(hash).replace(/^#/, '').trim() : '';
  if (!code || !secretB64) return null;
  return { code, secretB64 };
}

function formatRelativeTime(unixSec) {
  if (!unixSec) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 30 * 86400) return `${Math.floor(diff / 86400)}d ago`;
  return new Date(unixSec * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function formatRemainingTime(expiresAtSec) {
  if (!expiresAtSec) return '';
  const mins = Math.max(1, Math.ceil((expiresAtSec - Math.floor(Date.now() / 1000)) / 60));
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    const rem = mins % 60;
    return rem ? `${hrs}h ${rem}m` : `${hrs}h`;
  }
  return `${mins}m`;
}

function stopEmptyPairingSession() {
  if (!emptyPairingState) return;
  if (emptyPairingState.pollTimer) clearInterval(emptyPairingState.pollTimer);
  if (emptyPairingState.tickTimer) clearInterval(emptyPairingState.tickTimer);
  emptyPairingState.aborted = true;
  emptyPairingState = null;
}

function hasAnyTemporaryScope() {
  for (const rt of scopeRuntimes.values()) {
    if (rt.entry.temporary) return true;
  }
  return false;
}

async function ensureScopeFingerprint(entry) {
  if (scopeFingerprints.has(entry.scopeId)) return scopeFingerprints.get(entry.scopeId);
  try {
    const fp = await securityV3.computeShortFingerprint(entry.scopePub);
    scopeFingerprints.set(entry.scopeId, fp);
    return fp;
  } catch {
    return entry.scopeId.slice(0, 12).toUpperCase();
  }
}

async function runKeyCeremony(title, steps, work, { fingerprintHint = null } = {}) {
  openModal(
    title,
    `<div style="display:flex;flex-direction:column;gap:8px;">
      ${steps.map((s, i) => `<div id="m-step-${i}" class="hint" style="display:flex;align-items:center;gap:8px;"><span>○</span><span>${escapeHtml(s)}</span></div>`).join('')}
     </div>
     <div id="m-ceremony-artifact" class="ceremony-card hidden"></div>
     <details class="tech-details">
       <summary>Inspect trust boundary &amp; cryptography</summary>
       <p style="margin:6px 0 0;line-height:1.45;">Private keys are created with non-extractable WebCrypto (<code>P-256</code>) plus a scope-local <code>256-bit PSK</code>. Only public key proofs and AES-256-GCM ciphertext cross the wire — <strong>0 bytes private key transmitted</strong>.</p>
     </details>`,
    `<span class="pill ok">0 bytes private key transmitted</span>`,
  );
  const workPromise = work();
  for (let i = 0; i < steps.length; i++) {
    const row = $(`m-step-${i}`);
    if (row) { row.style.color = 'var(--text)'; row.firstChild.textContent = '◐'; }
    await wait(340);
    if (i === steps.length - 1) {
      const result = await workPromise;
      const fp = result?.fingerprint || fingerprintHint;
      const idSeed = result?.scopeId || fp;
      const box = $('m-ceremony-artifact');
      if (box && fp) {
        box.innerHTML = `${securityV3.renderIdenticonSvg(idSeed, 36)}
          <div>
            <div style="font-size:11px;color:var(--muted);">Local key fingerprint</div>
            <div class="scope-fp" style="color:var(--text);font-size:12.5px;">${escapeHtml(fp)}</div>
          </div>`;
        box.classList.remove('hidden');
      }
    }
    if (row) { row.style.color = '#86efac'; row.firstChild.textContent = '✓'; }
  }
  await wait(320);
  return workPromise;
}

function openCreateScopeModal() {
  openModal(
    'Create Scope',
    `<div class="field">
       <label for="m-scope-name">Scope name</label>
       <input id="m-scope-name" type="text" placeholder="e.g. Personal or Work" />
     </div>
     <p class="hint">Your scope admin key and shared scope secret are generated locally in this browser. Only the public fingerprint is registered on <code>${escapeHtml(hostLabel)}</code>.</p>`,
    `<button id="m-cancel" class="secondary" type="button">Cancel</button>
     <button id="m-submit" class="primary" type="button">Create Scope</button>`,
  );
  $('m-cancel').onclick = closeModal;
  const submit = async () => {
    const name = $('m-scope-name').value.trim();
    if (!name) { setModalError('Enter a scope name.'); return; }
    if ([...scopeRuntimes.values()].some(r => r.entry.scopeName.toLowerCase() === name.toLowerCase())) {
      setModalError(`Scope "${name}" already exists on this device.`);
      return;
    }
    try {
      const created = await runKeyCeremony(
        `Forging local keys for "${name}"`,
        [
          'Generating P-256 identity & 256-bit scope key material locally in this browser…',
          'Signing scope proof & computing local fingerprint…',
          `Registering public key fingerprint only on ${hostLabel}…`,
        ],
        () => createScopeFlow(name),
      );
      pendingRecoveryByScope.set(created.scopeId, {
        scopeName: name,
        recoveryKey: created.recoveryKey,
        fingerprint: created.fingerprint,
      });
      renderOverview();
      // Strongly recommend saving the Recovery Kit right away with clear Admin-leverage and ranked storage options.
      openRecoveryKitModal(created.scopeId, { fromCreation: true });
    } catch (e) {
      openCreateScopeModal();
      setModalError(e.message || 'Could not create scope.');
    }
  };
  $('m-submit').onclick = submit;
  $('m-scope-name').onkeydown = e => { if (e.key === 'Enter') void submit(); };
}

function openRecoveryKitModal(scopeId, { fromCreation = false } = {}) {
  const kit = pendingRecoveryByScope.get(scopeId);
  if (!kit) return;
  let qrMarkup = '';
  try {
    qrMarkup = `<div class="qr-frame" style="margin:0 auto 12px;width:fit-content;">${renderQrSvg(kit.recoveryKey, { pixelSize: 170, label: 'Recovery Kit QR' })}</div>`;
  } catch { /* Too long for compact QR -> text fallback */ }
  openModal(
    fromCreation ? `Save Your Recovery Kit · ${kit.scopeName}` : `Recovery Kit · ${kit.scopeName}`,
    `<div class="banner banner-temp" style="margin-bottom:12px;">
       <span><strong>Strongly recommended:</strong> Without this Recovery Kit, you <strong>cannot perform Admin actions</strong> (pairing new computers/devices or revoking access) in other browsers or after clearing browser data.</span>
     </div>
     ${qrMarkup}
     <div class="ceremony-card" style="margin-bottom:10px;">
       ${securityV3.renderIdenticonSvg(scopeId, 32)}
       <div>
         <div style="font-size:11px;color:var(--muted);">Scope fingerprint</div>
         <div class="scope-fp" style="color:var(--text);">${escapeHtml(kit.fingerprint)}</div>
       </div>
     </div>
     <pre class="keybox">${escapeHtml(kit.recoveryKey)}</pre>
     <div style="background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:8px;">
       <div style="font-size:11.5px;font-weight:600;margin-bottom:6px;">Where to store it safely (best → fallback):</div>
       <ol style="margin:0;padding-left:18px;font-size:11.5px;color:var(--muted);display:flex;flex-direction:column;gap:3px;">
         <li><strong style="color:var(--text);">Password manager</strong> — 1Password, Bitwarden, KeePass (best)</li>
         <li><strong style="color:var(--text);">Local file</strong> — Download Kit below into an encrypted folder / USB</li>
         <li><strong style="color:var(--text);">Cloud drive</strong> — Google Drive, OneDrive, or iCloud Drive</li>
         <li><strong style="color:var(--text);">Note app</strong> — Obsidian, Notion, or Apple Notes</li>
         <li><strong style="color:var(--text);">Printed paper copy</strong> — Print and keep in a safe place</li>
       </ol>
     </div>
     <p class="hint" id="m-clip-note">Copying clears the clipboard automatically after 60 seconds while this tab stays open.</p>`,
    `<button id="m-later" class="secondary" type="button">Remind Me Later</button>
     <button id="m-download" class="secondary" type="button">Download Kit</button>
     <button id="m-copy" class="secondary" type="button">Copy Key</button>
     <button id="m-saved" class="primary" type="button">I Saved My Kit</button>`,
  );
  $('m-later').onclick = () => { closeModal(); renderOverview(); };
  $('m-copy').onclick = async () => {
    try {
      await navigator.clipboard.writeText(kit.recoveryKey);
      $('m-copy').textContent = 'Copied (clears in 60s)';
      setTimeout(() => { navigator.clipboard.writeText('').catch(() => {}); }, 60000);
    } catch {}
  };
  $('m-download').onclick = () => {
    const content = [
      `tlbx Link Recovery Kit`,
      `======================`,
      `Scope:       ${kit.scopeName}`,
      `Origin:      ${origin}`,
      `Fingerprint: ${kit.fingerprint}`,
      `Created:     ${new Date().toISOString()}`,
      ``,
      `Why keep this safe:`,
      `Without this Recovery Kit, you cannot perform Admin actions (pairing new`,
      `computers/devices or revoking access) in other browsers or after data loss.`,
      ``,
      `Recovery Key (keep private — grants full Admin access):`,
      kit.recoveryKey,
      ``,
      `To restore on any browser: open ${origin} -> Restore / Join -> paste this key.`,
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `tlbx-recovery-${slugifyName(kit.scopeName) || 'scope'}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  };
  $('m-saved').onclick = () => {
    pendingRecoveryByScope.delete(scopeId);
    closeModal();
    renderOverview();
  };
}

function openConfirmModal({ title, summary, bullets = [], warning = null, confirmLabel, onConfirm }) {
  const listHtml = bullets.length
    ? `<ul style="margin:10px 0 0;padding-left:18px;font-size:12.5px;color:var(--muted);line-height:1.55;">
         ${bullets.map(b => `<li>${b}</li>`).join('')}
       </ul>`
    : '';
  const warnHtml = warning
    ? `<div style="margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(245,158,11,0.1);border:1px solid rgba(245,158,11,0.35);color:#fde68a;font-size:12px;line-height:1.45;">
         ${warning}
       </div>`
    : '';
  openModal(
    title,
    `<p style="margin:0;font-size:13px;color:var(--text);line-height:1.5;">${summary}</p>${listHtml}${warnHtml}`,
    `<button id="m-cancel" class="secondary" type="button">Cancel</button>
     <button id="m-confirm" class="danger-solid" type="button">${escapeHtml(confirmLabel)}</button>`,
  );
  $('m-cancel').onclick = closeModal;
  $('m-confirm').onclick = async () => {
    const btn = $('m-confirm');
    btn.disabled = true;
    btn.textContent = 'Working…';
    try {
      await onConfirm();
      closeModal();
    } catch (e) {
      btn.disabled = false;
      btn.textContent = confirmLabel;
      setModalError(e?.message || 'Action failed.');
    }
  };
}

function openJoinScopeModal() {
  openModal(
    'Restore Recovery Kit or Join Scope',
    `<p class="hint" style="margin-bottom:12px;">Paste a <strong>Recovery Kit</strong> (<code>tlbx-s3-...</code>) to restore a scope directly on this device, or a single-use <strong>Pairing Token</strong> (<code>tlbx-i3-...</code>).</p>
     <div class="field">
       <label for="m-invite">Recovery Kit or Pairing Token</label>
       <input id="m-invite" type="text" placeholder="tlbx-s3-... or tlbx-i3-..." />
     </div>
     <div class="field">
       <label for="m-dev-name">Device name</label>
       <input id="m-dev-name" type="text" value="${escapeHtml(securityV3.detectDeviceName())}" />
     </div>
     <label class="check-row"><input id="m-temp-check" type="checkbox" /> Temporary session (RAM-only, expires in 2 hours &amp; clears on close)</label>
     <p class="hint">A non-extractable device key is generated locally in this browser.</p>`,
    `<button id="m-cancel" class="secondary" type="button">Cancel</button>
     <button id="m-submit" class="primary" type="button">Continue</button>`,
  );
  $('m-cancel').onclick = closeModal;
  const submit = async () => {
    const raw = $('m-invite').value.trim();
    const deviceName = $('m-dev-name').value.trim() || securityV3.detectDeviceName();
    const temporary = Boolean($('m-temp-check')?.checked);
    const parsed = securityV3.parsePairingInput(raw, origin);
    if (!parsed) { setModalError('Enter a valid Recovery Kit (tlbx-s3-...), Pairing Token (tlbx-i3-...), or Pairing Code (XXXX-XXXX).'); return; }
    if (parsed.kind === 'pairing-code' || parsed.kind === 'pairing-url') {
      closeModal();
      await openApproveDeviceModal(parsed.code, parsed.expectedPubHash);
      return;
    }
    const btn = $('m-submit');
    btn.disabled = true;
    btn.textContent = 'Working…';
    try {
      if (parsed.kind === 'recovery-kit') {
        await restoreScopeWithRecoveryKey(parsed.token, deviceName, temporary);
      } else {
        await joinWithInvite(parsed.token, deviceName, null, temporary ? { temporary: true, ttlSeconds: 7200 } : {});
      }
      closeModal();
    } catch (e) {
      btn.disabled = false;
      btn.textContent = 'Continue';
      setModalError(e.message || 'Could not complete request.');
    }
  };
  $('m-submit').onclick = submit;
  $('m-invite').onkeydown = e => { if (e.key === 'Enter') void submit(); };
}

async function openUnifiedPairModal(scopeId, kind) {
  const rt = scopeRuntimes.get(scopeId);
  if (!rt) return;
  const isComputer = kind === 'box';
  const scopeName = rt.entry.scopeName;
  if (!rt.entry.adminPriv) {
    openUnlockAdminModal(
      scopeId,
      scopeName,
      `This device does not hold an Admin role for "${scopeName}" yet. Restore Admin with your Recovery Kit (tlbx-s3-...) below, or pair from an Admin device.`,
      () => openUnifiedPairModal(scopeId, kind),
    );
    return;
  }

  const metaRaw = cryptoV3.fromB64u(rt.entry.metaKeyB64, 64);
  const token = await runKeyCeremony(
    isComputer ? `Preparing Computer Pairing (${scopeName})` : `Preparing Device Pairing (${scopeName})`,
    [
      'Generating single-use P-256 pairing key locally in this browser…',
      'Signing pairing grant locally (private key never sent to server)…',
      `Registering single-use pairing ID on ${hostLabel}…`,
    ],
    () => issueInviteInternal(scopeId, rt.entry.adminPriv, rt.entry.scopePub, metaRaw, scopeName, kind),
    { fingerprintHint: scopeFingerprints.get(scopeId) },
  );

  let qrHtml = '';
  try {
    const expiresAt = Math.floor(Date.now() / 1000) + 15 * 60;
    const { secretB64, ciphertext } = await securityV3.createCourierCiphertext(origin, {
      v: 3, kind, scopeName, inviteToken: token, expiresAt,
    });
    const resp = await fetch('/api/v3/pairing/courier', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ciphertext }),
    });
    if (resp.ok) {
      const { code } = await resp.json();
      const courierUrl = `${origin}/c/${encodeURIComponent(code)}#${secretB64}`;
      qrHtml = `<div style="background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:12px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
          <strong style="font-size:12.5px;">${isComputer ? 'Scan with Phone (Key Courier)' : 'Scan QR on New Phone or Device'}</strong>
          <span class="pill ok">Zero-Knowledge · 3 min</span>
        </div>
        <div class="qr-stage">
          <div class="qr-frame">${renderQrSvg(courierUrl, { pixelSize: 152, label: isComputer ? 'Key Courier QR' : 'Device Join QR' })}</div>
          <div style="flex:1;min-width:150px;">
            <p class="hint" style="margin-bottom:6px;">${isComputer
              ? 'Scan this QR with your phone, then scan the <strong>Connect QR</strong> on your computer’s local <code>tlbx</code>.'
              : 'Point your phone or tablet camera at this QR code to join <strong>' + escapeHtml(scopeName) + '</strong> immediately.'}</p>
            <div class="hint">Single-use · expires in 3 min</div>
          </div>
        </div>
      </div>`;
    }
  } catch { /* Fallback cleanly to code & manual token below */ }

  openModal(
    isComputer ? `Add tlbx Host · ${scopeName}` : `Add Browser / App · ${scopeName}`,
    `${qrHtml}
     <div style="background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:10px;">
       <strong style="font-size:12.5px;display:block;margin-bottom:6px;">${isComputer ? 'Or enter 8-character code from your local tlbx instance' : 'Or enter 8-character code from another browser / Incognito'}</strong>
       <div class="action-row">
         <input id="m-inline-code" type="text" placeholder="XXXX-XXXX" style="flex:1;min-width:140px;" />
         <button id="m-inline-approve" class="primary" type="button">Continue</button>
       </div>
     </div>
     <details class="tech-details">
       <summary>Manual pairing token (fallback)</summary>
       <p class="hint" style="margin:8px 0 4px;">Single-use · valid 15 min · paste into ${isComputer ? 'local tlbx → Link → Connect' : `${escapeHtml(hostLabel)} → Restore`}:</p>
       <pre class="keybox">${escapeHtml(token)}</pre>
       <button id="m-copy" class="secondary" type="button">Copy Token</button>
     </details>`,
    `<button id="m-done" class="secondary" type="button">Close</button>`,
  );

  const goInline = () => {
    const val = $('m-inline-code').value.trim();
    if (!val) { setModalError('Enter the 8-character pairing code (e.g. K7M9-P4X2).'); return; }
    void openApproveDeviceModal(val, null, scopeId);
  };
  $('m-inline-approve').onclick = goInline;
  $('m-inline-code').onkeydown = e => { if (e.key === 'Enter') goInline(); };
  $('m-copy').onclick = async () => { try { await navigator.clipboard.writeText(token); $('m-copy').textContent = 'Copied'; } catch {} };
  $('m-done').onclick = closeModal;
}

async function deliverCourierInviteToTarget(invite, target) {
  const approverEcdh = await securityV3.generateEphemeralEcdh();
  const pairKey = await securityV3.derivePairingAesKey(approverEcdh.privateKey, target.waiterPub, origin, target.code);
  const ciphertext = await cryptoV3.encryptOpaque(pairKey, `tlbx-link/v3/pair|${origin}|${target.code}`, {
    v: 3,
    kind: 'box',
    inviteToken: invite.inviteToken,
    scopeName: invite.scopeName,
  });
  const resp = await fetch(`/api/v3/pairing/${encodeURIComponent(target.code)}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approverPub: approverEcdh.pubB64, ciphertext }),
  });
  if (!resp.ok) throw new Error(resp.status === 410 ? 'Computer pairing code expired. Refresh the QR on the computer.' : `Delivery failed (${resp.status}).`);
  securityV3.clearCourierInvite();
  securityV3.clearCourierTarget();
  openModal(
    'Computer Connected',
    `<p class="hint" style="color:var(--text);line-height:1.5;">Delivered single-use pairing invite for <strong>${escapeHtml(invite.scopeName)}</strong> to <strong>${escapeHtml(target.deviceHint || target.code)}</strong> via encrypted Key Courier. The temporary invite was wiped from this browser.</p>`,
    `<button id="m-ok" class="primary" type="button">Done</button>`,
  );
  $('m-ok').onclick = () => { closeModal(); renderOverview(); };
}

async function handleCourierPickupLink(code, secretB64) {
  try {
    const resp = await fetch(`/api/v3/pairing/courier/${encodeURIComponent(code)}/pickup`, { method: 'POST' });
    if (!resp.ok) {
      throw new Error(resp.status === 404 || resp.status === 410
        ? 'This Key Courier QR has expired or was already picked up.'
        : `Courier pickup failed (${resp.status}).`);
    }
    const { ciphertext } = await resp.json();
    const invite = await securityV3.decryptCourierCiphertext(origin, secretB64, ciphertext);
    if (!invite?.inviteToken) throw new Error('Invalid Key Courier payload.');

    // Direct browser/device join QR scanned from "+ Add Device" on an Admin browser!
    if (invite.kind === 'browser') {
      const privateLikely = await securityV3.isPrivateBrowsingLikely();
      await joinWithInvite(
        invite.inviteToken,
        securityV3.detectDeviceName(),
        null,
        privateLikely ? { temporary: true, ttlSeconds: 3600 } : {},
      );
      return;
    }

    // If a computer Connect QR was already scanned earlier in this browser session, deliver immediately!
    const waitingTarget = securityV3.loadCourierTarget();
    if (waitingTarget) {
      await deliverCourierInviteToTarget(invite, waitingTarget);
      return;
    }

    securityV3.saveCourierInvite(invite);
    renderOverview();
    openModal(
      'Key Courier Ready',
      `<p class="hint" style="color:var(--text);line-height:1.5;margin-bottom:10px;">Picked up a single-use computer invite for <strong>${escapeHtml(invite.scopeName)}</strong> into this browser's temporary session memory.</p>
       <p class="hint">Now scan the <strong>Connect QR</strong> on your target computer's local <code>tlbx</code> — or enter its 8-character pairing code below:</p>
       <div class="field" style="margin-top:10px;">
         <label for="m-courier-code">Computer pairing code</label>
         <input id="m-courier-code" type="text" placeholder="XXXX-XXXX" />
       </div>`,
      `<button id="m-close-c" class="secondary" type="button">I'll Scan the Computer QR</button>
       <button id="m-deliver-c" class="primary" type="button">Deliver Now</button>`,
    );
    $('m-close-c').onclick = closeModal;
    $('m-deliver-c').onclick = async () => {
      const targetCode = securityV3.normalizePairingCode($('m-courier-code').value);
      if (!targetCode) { setModalError('Enter the 8-character code shown on your computer.'); return; }
      closeModal();
      await openApproveDeviceModal(targetCode, null);
    };
  } catch (e) {
    openModal('Key Courier', `<p class="error" style="margin:0;">${escapeHtml(e.message || 'Key Courier failed.')}</p>`, `<button id="m-ok" class="primary" type="button">Close</button>`);
    $('m-ok').onclick = closeModal;
  }
}

async function openApproveDeviceModal(initialCode = '', expectedPubHash = null, preferredScopeId = null) {
  const adminScopes = [...scopeRuntimes.values()].filter(rt => rt.entry.adminPriv);
  const carriedInvite = securityV3.loadCourierInvite();
  if (adminScopes.length === 0 && !carriedInvite && !initialCode) {
    openModal(
      'Approve Device or Computer',
      `<p class="hint" style="color:var(--text);">This browser does not hold an Admin role yet. To connect a computer with this phone anyway, scan the <strong>Key Courier QR</strong> from <strong>+ Pair Computer</strong> on an Admin browser, or scan your computer's Connect QR directly.</p>`,
      `<button id="m-done" class="primary" type="button">Close</button>`,
    );
    $('m-done').onclick = closeModal;
    return;
  }

  openModal(
    carriedInvite ? 'Deliver Key Courier to Computer' : 'Approve Device or Computer',
    `<div class="field">
       <label for="m-pair-code">Pairing code from the target device or computer</label>
       <input id="m-pair-code" type="text" placeholder="XXXX-XXXX or ${escapeHtml(origin)}/p/..." value="${escapeHtml(initialCode)}" />
     </div>
     <div id="m-pair-details" class="hidden"></div>`,
    `<button id="m-cancel" class="secondary" type="button">Cancel</button>
     <button id="m-lookup" class="primary" type="button">Look Up Code</button>`,
  );
  $('m-cancel').onclick = closeModal;

  const lookup = async (rawInput, hashOverride = null) => {
    const parsed = securityV3.parsePairingInput(rawInput, origin);
    if (!parsed || (parsed.kind !== 'pairing-code' && parsed.kind !== 'pairing-url')) {
      setModalError('Enter the 8-character pairing code (e.g. K7M9-P4X2) or scan link.');
      return;
    }
    if (parsed.originMismatch) {
      setModalError(`This pairing link is for ${parsed.originMismatch}, not ${origin}.`);
      return;
    }
    const code = parsed.code;
    const pubHash = hashOverride || parsed.expectedPubHash;
    const resp = await fetch(`/api/v3/pairing/${encodeURIComponent(code)}`);
    if (!resp.ok) {
      setModalError(resp.status === 404 ? 'Pairing code not found or expired. Refresh the code on the target.' : `Lookup failed (${resp.status}).`);
      return;
    }
    const info = await resp.json();
    if (info.status !== 'pending') {
      setModalError('This pairing code has already been used.');
      return;
    }
    const qrVerified = pubHash ? await securityV3.verifyWaiterPubHash(info.waiterPub, pubHash) : false;
    if (pubHash && !qrVerified) {
      setModalError('QR fingerprint mismatch — aborting to protect against interception.');
      return;
    }

    // Schlüssel-Wasserträger (Key Courier) fast path for computers!
    if (info.mode === 'computer') {
      const activeCourier = securityV3.loadCourierInvite();
      if (activeCourier) {
        try {
          await deliverCourierInviteToTarget(activeCourier, info);
          return;
        } catch (e) {
          setModalError(e.message || 'Could not deliver Key Courier invite.');
          return;
        }
      }
      if (adminScopes.length === 0) {
        securityV3.saveCourierTarget({
          code: info.code, waiterPub: info.waiterPub, deviceHint: info.deviceHint, expiresAt: info.expiresAt,
        });
        renderOverview();
        openModal(
          `Computer Waiting · ${info.deviceHint}`,
          `<p class="hint" style="color:var(--text);line-height:1.5;margin-bottom:10px;"><strong>${escapeHtml(info.deviceHint)}</strong> (<code>${escapeHtml(info.code)}</code>) is remembered in this browser's Key Courier.</p>
           <p class="hint">Now open an Admin browser on <code>${escapeHtml(hostLabel)}</code> → <strong>+ Pair Computer</strong> and scan its <strong>Key Courier QR</strong> with this device — they will connect automatically.</p>`,
          `<button id="m-ok-wait" class="primary" type="button">Got It</button>`,
        );
        $('m-ok-wait').onclick = closeModal;
        return;
      }
    } else if (adminScopes.length === 0) {
      setModalError('Approving another browser requires an Admin device. Unlock Admin with your Recovery Kit or approve from an Admin browser.');
      return;
    }

    const approverEcdh = await securityV3.generateEphemeralEcdh();
    const sasCode = await securityV3.computePairingSas(origin, info.code, info.waiterPub, approverEcdh.pubB64);
    const isComputer = info.mode === 'computer';
    const defaultTemp = info.mode === 'temporary';

    openModal(
      isComputer ? `Connect Computer "${info.deviceHint}"` : `Approve "${info.deviceHint}"`,
      `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;">
         <span class="scope-fp" style="color:var(--text);font-size:13px;">Code ${escapeHtml(info.code)}</span>
         ${qrVerified
           ? '<span class="pill ok">QR fingerprint verified</span>'
           : '<span class="pill">Manual code · verify below</span>'}
       </div>
       ${qrVerified ? '' : `
         <div class="sas-box">
           <div class="hint" style="margin-bottom:4px;">Confirm this security code matches the target screen:</div>
           <div class="sas-digits">${escapeHtml(sasCode)}</div>
         </div>`}
       <div class="field">
         <label for="m-app-scope">Scope</label>
         <select id="m-app-scope">
           ${adminScopes.map(rt => `<option value="${escapeHtml(rt.entry.scopeId)}" ${rt.entry.scopeId === preferredScopeId ? 'selected' : ''}>${escapeHtml(rt.entry.scopeName)}</option>`).join('')}
         </select>
       </div>
       ${isComputer ? '' : `
         <div class="field">
           <label for="m-app-name">Device name</label>
           <input id="m-app-name" type="text" value="${escapeHtml(info.deviceHint)}" />
         </div>
         <div class="field">
           <label for="m-app-ttl">Session lifetime</label>
           <select id="m-app-ttl">
             <option value="3600" ${defaultTemp ? 'selected' : ''}>Temporary session · 1 hour (RAM-only)</option>
             <option value="14400">Temporary session · 4 hours (RAM-only)</option>
             <option value="0" ${defaultTemp ? '' : 'selected'}>Permanent device (saved locally)</option>
           </select>
         </div>
         <label class="check-row"><input id="m-app-admin" type="checkbox" ${defaultTemp ? 'disabled' : ''} /> Also allow this device to pair &amp; manage devices (Admin role)</label>`}`,
      `<button id="m-reject" class="secondary" type="button">Reject</button>
       <button id="m-approve" class="primary" type="button">${isComputer ? 'Connect Computer' : 'Approve Device'}</button>`,
    );

    const ttlSel = $('m-app-ttl');
    const adminChk = $('m-app-admin');
    if (ttlSel && adminChk) {
      ttlSel.onchange = () => {
        const isTemp = Number(ttlSel.value) > 0;
        adminChk.disabled = isTemp;
        if (isTemp) adminChk.checked = false;
      };
    }

    $('m-reject').onclick = async () => {
      await fetch(`/api/v3/pairing/${encodeURIComponent(info.code)}/reject`, { method: 'POST' }).catch(() => {});
      closeModal();
    };
    $('m-approve').onclick = async () => {
      const btn = $('m-approve');
      btn.disabled = true;
      btn.textContent = 'Encrypting & approving…';
      try {
        const pkMeta = securityV3.getSavedPasskeyMeta();
        if (pkMeta && (idleController?.isAdminCooledDown() || adminChk?.checked)) {
          await securityV3.verifyUserPresenceWithPasskey(pkMeta.credentialId);
          idleController?.touch();
        }
        const scopeId = $('m-app-scope').value;
        const rt = scopeRuntimes.get(scopeId);
        if (!rt?.entry?.adminPriv) throw new Error('Admin key unavailable for this scope.');
        const ttlSeconds = isComputer ? 0 : (Number($('m-app-ttl')?.value) || 0);
        const temporary = !isComputer && ttlSeconds > 0;
        const deviceName = isComputer ? info.deviceHint : ($('m-app-name')?.value.trim() || info.deviceHint);
        const metaRaw = cryptoV3.fromB64u(rt.entry.metaKeyB64, 64);
        const inviteToken = await issueInviteInternal(
          scopeId, rt.entry.adminPriv, rt.entry.scopePub, metaRaw, rt.entry.scopeName, isComputer ? 'box' : 'browser',
        );
        const payload = {
          v: 3,
          kind: isComputer ? 'box' : 'browser',
          inviteToken,
          deviceName,
          temporary,
          ttlSeconds,
          scopeName: rt.entry.scopeName,
        };
        const pairKey = await securityV3.derivePairingAesKey(approverEcdh.privateKey, info.waiterPub, origin, info.code);
        const ciphertext = await cryptoV3.encryptOpaque(pairKey, `tlbx-link/v3/pair|${origin}|${info.code}`, payload);
        const approveResp = await fetch(`/api/v3/pairing/${encodeURIComponent(info.code)}/approve`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ approverPub: approverEcdh.pubB64, ciphertext }),
        });
        if (!approveResp.ok) throw new Error(`Approval failed (${approveResp.status}).`);
        closeModal();
      } catch (e) {
        btn.disabled = false;
        btn.textContent = isComputer ? 'Connect Computer' : 'Approve Device';
        setModalError(e.message || 'Could not approve request.');
      }
    };
  };

  $('m-lookup').onclick = () => void lookup($('m-pair-code').value, expectedPubHash);
  $('m-pair-code').onkeydown = e => { if (e.key === 'Enter') void lookup($('m-pair-code').value, expectedPubHash); };
  if (initialCode) void lookup(initialCode, expectedPubHash);
}

function openUnlockAdminModal(scopeId, scopeName, reason = null, onUnlocked = null) {
  const intro = reason
    ? `<p class="hint" style="color:var(--text);margin-bottom:10px;line-height:1.45;">${escapeHtml(reason)}</p>`
    : '';
  openModal(
    `Unlock Admin (${scopeName})`,
    `${intro}
     <div class="field">
       <label for="m-rec">Scope Recovery Kit (<code>tlbx-s3-...</code>)</label>
       <input id="m-rec" type="text" placeholder="tlbx-s3-..." />
     </div>
     <p class="hint">Stored locally in this browser (non-extractable) to allow pairing computers/devices and revoking access. Never sent to the server.</p>`,
    `<button id="m-cancel" class="secondary" type="button">Cancel</button>
     <button id="m-submit" class="primary" type="button">Unlock Admin</button>`,
  );
  $('m-cancel').onclick = closeModal;
  const submit = async () => {
    const key = $('m-rec').value.trim();
    if (!key) { setModalError('Paste your tlbx-s3-... Recovery Kit.'); return; }
    try {
      await unlockAdminWithRecovery(scopeId, key);
      closeModal();
      if (onUnlocked) await onUnlocked();
    } catch (e) {
      setModalError(e.message || 'Invalid Recovery Kit.');
    }
  };
  $('m-submit').onclick = submit;
  $('m-rec').onkeydown = e => { if (e.key === 'Enter') void submit(); };
}

function openSecuritySettingsModal() {
  const currentIdle = securityV3.getIdleLockMinutes(false);
  const pkMeta = securityV3.getSavedPasskeyMeta();
  const pkSupported = securityV3.isPasskeySupported();
  openModal(
    'Security & Session Settings',
    `<div class="field">
       <label>Passkey &amp; Zero-Knowledge Vault (WebAuthn PRF)</label>
       <p class="hint">${pkMeta
         ? 'A Passkey is configured for biometric unlock, step-up confirmation, and encrypted vault sign-in on Incognito tabs.'
         : 'Optionally bind a Passkey (Windows Hello, Touch ID, Face ID, or YubiKey) to enable inactivity lock, protect admin actions, and allow 1-tap Incognito sign-in.'}</p>
       <div class="action-row" style="margin-top:8px;">
         ${pkSupported
           ? `<button id="m-pk-setup" class="secondary" type="button">${pkMeta ? 'Re-sync Passkey' : 'Set Up Passkey'}</button>`
           : '<span class="hint">Passkeys are not supported in this browser.</span>'}
         ${pkMeta ? '<button id="m-pk-clear" class="icon-btn danger" type="button">Forget Local Passkey</button>' : ''}
       </div>
     </div>
     <div class="divider"></div>
     <div class="field" style="margin-top:12px;">
       <label for="m-idle-select">Workspace inactivity lock</label>
       <select id="m-idle-select" ${pkMeta ? '' : 'disabled'}>
         <option value="0" ${currentIdle === 0 ? 'selected' : ''}>Off</option>
         <option value="15" ${currentIdle === 15 ? 'selected' : ''}>After 15 minutes idle</option>
         <option value="30" ${currentIdle === 30 ? 'selected' : ''}>After 30 minutes idle (default)</option>
         <option value="60" ${currentIdle === 60 ? 'selected' : ''}>After 60 minutes idle</option>
       </select>
       <p class="hint">${pkMeta
         ? 'Locks the screen with your Passkey without closing running terminals. Temporary/Incognito sessions lock after 5 minutes idle.'
         : 'Disabled until a Passkey is set up above. Without a Passkey or biometrics, tlbx Link never locks automatically.'}</p>
     </div>
     <details class="tech-details">
       <summary>End-to-End Encryption &amp; Zero-Knowledge Architecture</summary>
       <p style="margin:6px 0 0;line-height:1.45;">Tunnels combine <code>P-256 ECDH</code> with a scope-local <code>256-bit PSK</code> through <code>HKDF-SHA-256</code> into <code>AES-256-GCM</code>. Passkey vaults are encrypted client-side with WebAuthn PRF output before leaving the browser.</p>
     </details>`,
    `<button id="m-close-sec" class="primary" type="button">Done</button>`,
  );
  $('m-idle-select').onchange = e => securityV3.setIdleLockMinutes(Number(e.target.value));
  const pkBtn = $('m-pk-setup');
  if (pkBtn) {
    pkBtn.onclick = async () => {
      pkBtn.disabled = true;
      pkBtn.textContent = 'Waiting for Passkey…';
      try {
        await securityV3.createPasskeyForVault(origin, `tlbx Link (${securityV3.detectDeviceName()})`);
        openSecuritySettingsModal();
      } catch (e) {
        pkBtn.disabled = false;
        pkBtn.textContent = pkMeta ? 'Re-sync Passkey' : 'Set Up Passkey';
        setModalError(e.message || 'Passkey setup failed.');
      }
    };
  }
  const clearBtn = $('m-pk-clear');
  if (clearBtn) {
    clearBtn.onclick = () => {
      securityV3.clearSavedPasskeyMeta();
      idleController?.unlock();
      $('idle-lock-overlay').classList.add('hidden');
      openSecuritySettingsModal();
    };
  }
  $('m-close-sec').onclick = closeModal;
}

// --- Core Link v3 Flows ---
async function createScopeFlow(scopeName) {
  const adminPair = await cryptoV3.generateIdentityKeyPair(true);
  const adminPrivRaw = await cryptoV3.exportPrivateScalar(adminPair.privateKey);
  const metaKeyRaw = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const metaKey = await cryptoV3.importMetaKey(metaKeyRaw);
  const scopeId = await cryptoV3.computeScopeId(origin, adminPair.pubRaw);
  const now = Math.floor(Date.now() / 1000);

  const createProof = cryptoV3.utf8(JSON.stringify({ v: 3, origin, scopeId, issuedAt: now }));
  const createSig = await cryptoV3.signDomain(adminPair.privateKey, 'tlbx-link/v3/create-scope|', createProof);
  const record = await cryptoV3.encryptOpaque(metaKey, `tlbx-link/v3/scope-record|${origin}|${scopeId}`, { name: scopeName });

  const createResp = await fetch('/api/v3/scopes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      scopeId, scopePub: adminPair.pubB64, record,
      createProof: cryptoV3.b64u(createProof), createSig: cryptoV3.b64u(createSig),
    }),
  });
  if (!createResp.ok) throw new Error(`Scope creation failed (${createResp.status}).`);

  const adminNonExtractable = await cryptoV3.importPrivateEcdsaFromRaw(adminPrivRaw, adminPair.pubRaw, false);
  const fingerprint = await securityV3.computeShortFingerprint(adminPair.pubRaw);
  scopeFingerprints.set(scopeId, fingerprint);
  const recoveryKey = cryptoV3.RECOVERY_PREFIX + cryptoV3.b64u(cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, adminPriv: cryptoV3.b64u(adminPrivRaw), adminPub: adminPair.pubB64, metaKey: cryptoV3.b64u(metaKeyRaw), name: scopeName,
  })));

  const inviteToken = await issueInviteInternal(scopeId, adminNonExtractable, adminPair.pubB64, metaKeyRaw, scopeName, 'browser');
  await joinWithInvite(inviteToken, securityV3.detectDeviceName(), adminNonExtractable);
  adminPrivRaw.fill(0);
  metaKeyRaw.fill(0);
  return { scopeId, recoveryKey, fingerprint };
}

async function issueInviteInternal(scopeId, adminPrivKey, scopePubB64, metaKeyRaw, scopeName, kind = 'any') {
  const invitePair = await cryptoV3.generateIdentityKeyPair(true);
  const invitePrivRaw = await cryptoV3.exportPrivateScalar(invitePair.privateKey);
  const inviteId = cryptoV3.randomHex(16);
  const expiresAt = Math.floor(Date.now() / 1000) + 15 * 60;
  const grantBytes = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, inviteId, invitePub: invitePair.pubB64, kind, expiresAt,
  }));
  const grantSig = await cryptoV3.signDomain(adminPrivKey, 'tlbx-link/v3/invite|', grantBytes);

  const resp = await fetch(`/api/v3/scopes/${scopeId}/invites`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant: cryptoV3.b64u(grantBytes), grantSig: cryptoV3.b64u(grantSig) }),
  });
  if (!resp.ok) throw new Error(`Invite registration failed (${resp.status}).`);

  const token = cryptoV3.INVITE_PREFIX + cryptoV3.b64u(cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, scopePub: scopePubB64, inviteId,
    invitePriv: cryptoV3.b64u(invitePrivRaw), metaKey: cryptoV3.b64u(metaKeyRaw),
    grant: cryptoV3.b64u(grantBytes), grantSig: cryptoV3.b64u(grantSig), scopeName,
  })));
  invitePrivRaw.fill(0);
  return token;
}

async function joinWithInvite(inviteToken, browserName, optionalAdminKey = null, { temporary = false, ttlSeconds = 0 } = {}) {
  const invite = cryptoV3.parseInviteToken(inviteToken);
  if (invite.origin !== origin) throw new Error(`Pairing token is for ${invite.origin}, not ${origin}.`);
  const scopePubBytes = cryptoV3.fromB64u(invite.scopePub, 128);
  const grantBytes = cryptoV3.fromB64u(invite.grant, 8192);
  const grantSig = cryptoV3.fromB64u(invite.grantSig, 128);
  if (!await cryptoV3.verifyDomain(scopePubBytes, 'tlbx-link/v3/invite|', grantBytes, grantSig)) {
    throw new Error('Pairing signature verification failed.');
  }
  const grant = JSON.parse(decoder.decode(grantBytes));
  const invitePubBytes = cryptoV3.fromB64u(grant.invitePub, 128);
  const invitePrivRaw = cryptoV3.fromB64u(invite.invitePriv, 64);
  const inviteKey = await cryptoV3.importPrivateEcdsaFromRaw(invitePrivRaw, invitePubBytes, false);
  invitePrivRaw.fill(0);

  const metaKey = await cryptoV3.importMetaKey(cryptoV3.fromB64u(invite.metaKey, 64));
  const nodePair = await cryptoV3.generateIdentityKeyPair(false);
  const nodeId = await cryptoV3.computeNodeId(origin, invite.scopeId, nodePair.pubRaw);
  const nodeToken = cryptoV3.randomHex(32);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = temporary && ttlSeconds > 0 ? now + Math.max(300, Math.min(24 * 3600, ttlSeconds)) : null;

  const joinProof = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId: invite.scopeId, inviteId: invite.inviteId,
    nodeId, nodePub: nodePair.pubB64, kind: 'browser', issuedAt: now,
  }));
  const joinSig = await cryptoV3.signDomain(inviteKey, 'tlbx-link/v3/join|', joinProof);
  const record = await cryptoV3.encryptOpaque(
    metaKey,
    `tlbx-link/v3/record|${origin}|${invite.scopeId}|${nodeId}`,
    { name: browserName || securityV3.detectDeviceName(), kind: 'browser', temporary: Boolean(expiresAt) },
  );

  const body = {
    inviteId: invite.inviteId, nodeId, nodePub: nodePair.pubB64, nodeToken, kind: 'browser',
    record, grant: invite.grant, grantSig: invite.grantSig,
    joinProof: cryptoV3.b64u(joinProof), joinSig: cryptoV3.b64u(joinSig),
  };
  if (expiresAt) body.expiresAt = expiresAt;

  const resp = await fetch(`/api/v3/scopes/${invite.scopeId}/nodes/join`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!resp.ok) throw new Error(resp.status === 410 ? 'Pairing token expired or already used.' : `Enrollment failed (${resp.status}).`);

  const entry = {
    scopeId: invite.scopeId, scopeName: invite.scopeName || invite.scopeId.slice(0, 8),
    origin, scopePub: invite.scopePub, metaKey, metaKeyB64: invite.metaKey,
    nodeId, nodePriv: nodePair.privateKey, nodePub: nodePair.pubB64, nodeToken,
    deviceName: browserName || securityV3.detectDeviceName(),
    epoch: 0, revokedNodeIds: [], adminPriv: optionalAdminKey,
    temporary: Boolean(expiresAt), expiresAt,
  };
  stopEmptyPairingSession();
  await ensureScopeFingerprint(entry);
  if (!entry.temporary) {
    await store.saveScope(entry);
  }
  connectScopeSocket(entry);
  renderOverview();
}

async function restoreScopeWithRecoveryKey(text, deviceName, temporary = false) {
  const rec = cryptoV3.parseRecoveryKey(text);
  if (rec.origin !== origin) throw new Error(`Recovery Kit is for ${rec.origin}, not ${origin}.`);
  const existing = scopeRuntimes.get(rec.scopeId)?.entry || await store.getScope(rec.scopeId);
  if (existing) {
    await unlockAdminWithRecovery(rec.scopeId, text);
    return;
  }
  const adminPrivRaw = cryptoV3.fromB64u(rec.adminPriv, 64);
  const adminPubRaw = cryptoV3.fromB64u(rec.adminPub, 128);
  const metaKeyRaw = cryptoV3.fromB64u(rec.metaKey, 64);
  const adminPriv = await cryptoV3.importPrivateEcdsaFromRaw(adminPrivRaw, adminPubRaw, false);
  adminPrivRaw.fill(0);
  const scopeName = rec.name || rec.scopeId.slice(0, 8);
  const inviteToken = await issueInviteInternal(rec.scopeId, adminPriv, rec.adminPub, metaKeyRaw, scopeName, 'browser');
  metaKeyRaw.fill(0);
  await joinWithInvite(inviteToken, deviceName || securityV3.detectDeviceName(), temporary ? null : adminPriv, temporary ? { temporary: true, ttlSeconds: 7200 } : {});
}

async function endTemporarySession(scopeId, { useKeepalive = false } = {}) {
  const rt = scopeRuntimes.get(scopeId);
  if (!rt?.entry) return;
  const { nodeToken } = rt.entry;
  if (activeSession?.scopeId === scopeId) showOverview();
  rt.close();
  scopeRuntimes.delete(scopeId);
  try {
    await fetch(`/api/v3/scopes/${scopeId}/nodes/self-revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${nodeToken}` },
      keepalive: useKeepalive,
    });
  } catch { /* Best-effort cleanup */ }
  if (!useKeepalive) renderOverview();
}

async function unlockAdminWithRecovery(expectedScopeId, text) {
  const rec = cryptoV3.parseRecoveryKey(text);
  if (rec.origin !== origin) throw new Error(`Recovery key is for ${rec.origin}.`);
  if (expectedScopeId && rec.scopeId !== expectedScopeId) throw new Error('Recovery key belongs to a different scope.');
  const existing = await store.getScope(rec.scopeId);
  if (!existing) throw new Error('Join this scope first.');
  const adminPrivRaw = cryptoV3.fromB64u(rec.adminPriv, 64);
  const adminPubRaw = cryptoV3.fromB64u(rec.adminPub, 128);
  existing.adminPriv = await cryptoV3.importPrivateEcdsaFromRaw(adminPrivRaw, adminPubRaw, false);
  adminPrivRaw.fill(0);
  existing.metaKeyB64 = rec.metaKey;
  await store.saveScope(existing);
  const rt = scopeRuntimes.get(rec.scopeId);
  if (rt) rt.entry = existing;
  renderOverview();
}

async function removeScopeFromBrowser(scopeId) {
  rememberPath(null);
  const rt = scopeRuntimes.get(scopeId);
  rt?.close();
  scopeRuntimes.delete(scopeId);
  await store.removeScope(scopeId);
  renderOverview();
}

async function revokePeerNode(scopeId, targetNodeId) {
  const rt = scopeRuntimes.get(scopeId);
  if (!rt?.entry?.adminPriv) return;
  const nextEpoch = (rt.entry.epoch || 0) + 1;
  const revokedNodeIds = [...new Set([...(rt.entry.revokedNodeIds || []), targetNodeId])];
  const stateBytes = cryptoV3.utf8(JSON.stringify({
    v: 3, origin, scopeId, epoch: nextEpoch, revokedNodeIds, issuedAt: Math.floor(Date.now() / 1000),
  }));
  const sig = await cryptoV3.signDomain(rt.entry.adminPriv, 'tlbx-link/v3/revocation|', stateBytes);
  const resp = await fetch(`/api/v3/scopes/${scopeId}/revocations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ state: cryptoV3.b64u(stateBytes), sig: cryptoV3.b64u(sig) }),
  });
  if (!resp.ok) throw new Error(`Revocation failed (${resp.status}).`);
  rt.entry.epoch = nextEpoch;
  rt.entry.revokedNodeIds = revokedNodeIds;
  await store.saveScope(rt.entry);
  rt.peers.delete(targetNodeId);
  renderOverview();
}

// --- Signaling & Presence (boxes only, no session list in Link UI) ---
function connectScopeSocket(entry, failures = 0, earlyConnect = null, speculativeWs = null, fastHedge = false) {
  const prev = scopeRuntimes.get(entry.scopeId);
  prev?.close();

  const runtime = { entry, ws: null, peers: new Map(), readyReceived: false, startedAt: Date.now() };
  scopeRuntimes.set(entry.scopeId, runtime);

  const sockets = new Set();
  const open = (reusedWs = null) => {
    const ws = reusedWs || new WebSocket(origin.replace(/^http/, 'ws') + '/ws/v3/node');
    sockets.add(ws);
    runtime.ws ??= ws;
    const sendAuth = () => {
      if (!sockets.has(ws) || ws.readyState !== WebSocket.OPEN) return;
      const authMsg = { type: 'auth', scopeId: entry.scopeId, nodeId: entry.nodeId, nodeToken: entry.nodeToken };
      if (earlyConnect && activeSession?.scopeId === entry.scopeId && activeSession.requestId === earlyConnect.requestId && !activeSession.signal) {
        authMsg.connectTarget = earlyConnect;
      }
      ws.send(JSON.stringify(authMsg));
    };
    ws.onopen = sendAuth;
    // Apply presence changes after initial certificate checks, even on a busy scope.
    let messages = Promise.resolve();
    ws.onmessage = evt => {
      if (!sockets.has(ws)) return;
      // The first socket to answer wins. The hedge must not leave a second tab online.
      if (sockets.size > 1) {
        runtime.ws = ws;
        for (const other of sockets) if (other !== ws) { sockets.delete(other); other.close(); }
      }
      clearTimeout(runtime.hedgeTimer);
      clearTimeout(runtime.pingHedgeTimer);
      runtime.pendingPing = null;
      messages = messages.then(() => {
        if (scopeRuntimes.get(entry.scopeId) === runtime) return handleScopeMessage(runtime, JSON.parse(evt.data));
      }).catch(() => ws.close());
    };
    ws.onclose = () => {
      if (!sockets.delete(ws)) return;
      if (sockets.size > 0) { [runtime.ws] = sockets; return; }
      clearTimeout(runtime.readyTimer);
      clearTimeout(runtime.hedgeTimer);
      clearTimeout(runtime.pingHedgeTimer);
      if (scopeRuntimes.get(entry.scopeId) !== runtime) return;
      const wasReady = runtime.readyReceived;
      runtime.readyReceived = false;
      // An established tunnel does not need signaling. Only an unfinished one restarts.
      if (activeSession?.scopeId === entry.scopeId && activeSession.requestId) {
        scheduleSessionReconnect(activeSession);
      }
      renderOverview();
      if (runtime.unauthorized) return;
      const retry = wasReady && Date.now() - runtime.readyAt > 5000 ? 0 : failures + 1;
      const delay = [0, 180, 800, 2000, 4000][Math.min(retry, 4)];
      setTimeout(() => {
        if (scopeRuntimes.get(entry.scopeId) === runtime) connectScopeSocket(runtime.entry, retry);
      }, delay);
    };
    if (reusedWs && ws.readyState === WebSocket.OPEN) sendAuth();
  };
  runtime.close = () => {
    clearTimeout(runtime.readyTimer);
    clearTimeout(runtime.hedgeTimer);
    clearTimeout(runtime.pingHedgeTimer);
    for (const ws of sockets) ws.close();
  };
  open(speculativeWs && speculativeWs.readyState < 2 ? speculativeWs : null);
  // A lost SYN or TLS packet can stall one attempt for seconds. Race a fresh one.
  runtime.hedgeTimer = setTimeout(() => {
    if (scopeRuntimes.get(entry.scopeId) === runtime && !runtime.readyReceived) open();
  }, fastHedge ? 500 : 1800);
  runtime.readyTimer = setTimeout(() => {
    if (scopeRuntimes.get(entry.scopeId) === runtime && !runtime.readyReceived) for (const ws of sockets) ws.close();
  }, 8000);
}

function checkActiveRevocation(rt) {
  const session = activeSession;
  if (session?.scopeId !== rt.entry.scopeId || session.failed) return;
  const revoked = rt.entry.revokedNodeIds || [];
  if (revoked.includes(session.peerNodeId) || revoked.includes(rt.entry.nodeId)) {
    failSession(session, 'Access to this computer was revoked.');
  }
}

async function handleScopeMessage(rt, msg) {
  const scopePubBytes = cryptoV3.fromB64u(rt.entry.scopePub, 128);
  switch (msg.type) {
    case 'ready':
      clearTimeout(rt.readyTimer);
      rt.readyAt = Date.now();
      if (msg.revocationState && msg.revocationSig) {
        const rev = await cryptoV3.verifyRevocationState(origin, rt.entry.scopeId, scopePubBytes, msg.revocationState, msg.revocationSig);
        if (rev && rev.epoch > (rt.entry.epoch || 0)) {
          rt.entry.epoch = rev.epoch;
          rt.entry.revokedNodeIds = rev.revokedNodeIds;
          await store.saveScope(rt.entry);
        }
      }
      checkActiveRevocation(rt);
      rt.peers.clear();
      await Promise.all((msg.peers || []).filter(p => p.nodeId !== rt.entry.nodeId)
        .map(p => upsertPeer(rt, scopePubBytes, p)));
      if (scopeRuntimes.get(rt.entry.scopeId) !== rt || rt.ws.readyState !== WebSocket.OPEN) return;
      rt.readyReceived = true;
      if (activeSession?.scopeId === rt.entry.scopeId && !activeSession.signal) {
        const targetPeer = rt.peers.get(activeSession.peerNodeId);
        if (!targetPeer) {
          endSession(activeSession);
          deepLinkConnecting = false;
        } else if (!targetPeer.online) {
          activeSession.requestId = null;
          $('connect-status').textContent = `${targetPeer.name} is currently offline. Waiting for it to come online…`;
        } else if (targetPeer.localPort && targetPeer.certVerified && !rt.entry.revokedNodeIds?.includes(targetPeer.nodeId) && activeSession.requestId) {
          startPeerLocalLoopback(rt, activeSession, targetPeer);
        }
      }
      renderOverview();
      tryResolveDeepLink();
      maybeWakeActiveSession(rt.entry.scopeId);
      return;
    case 'peer_joined':
      if (msg.peer && msg.peer.nodeId !== rt.entry.nodeId) { await upsertPeer(rt, scopePubBytes, msg.peer); renderOverview(); tryResolveDeepLink(); maybeWakeActiveSession(rt.entry.scopeId, msg.peer.nodeId); }
      return;
    case 'peer_presence': {
      const peer = rt.peers.get(msg.nodeId);
      if (!peer) return;
      peer.online = msg.online !== false;
      if (msg.lastSeenAt) peer.lastSeenAt = msg.lastSeenAt;
      if (msg.lastUserAgent) peer.lastUserAgent = msg.lastUserAgent;
      if (msg.lastIp) peer.lastIp = msg.lastIp;
      if (msg.lastLocation) peer.lastLocation = msg.lastLocation;
      if (msg.record) await decryptPeerRecord(rt, peer, msg.record);
      if (msg.payload) await decryptPeerPresence(rt, peer, msg.payload);
      renderOverview();
      tryResolveDeepLink();
      if (peer.online) maybeWakeActiveSession(rt.entry.scopeId, peer.nodeId);
      return;
    }
    case 'peer_offline': {
      const peer = rt.peers.get(msg.nodeId);
      if (peer) {
        peer.online = false;
        if (msg.lastSeenAt) peer.lastSeenAt = msg.lastSeenAt;
        renderOverview();
        const session = activeSession;
        if (session?.peerNodeId === msg.nodeId && session.scopeId === rt.entry.scopeId && isEstablished(session)) {
          session.bridge.probeHealth(session.probeTimeout);
        }
      }
      return;
    }
    case 'peer_removed': {
      if (msg.nodeId && rt.peers.delete(msg.nodeId)) renderOverview();
      return;
    }
    case 'revocation': {
      const rev = await cryptoV3.verifyRevocationState(origin, rt.entry.scopeId, scopePubBytes, msg.state, msg.sig);
      if (!rev || rev.epoch < (rt.entry.epoch || 0)) return;
      rt.entry.epoch = Math.max(rt.entry.epoch || 0, rev.epoch);
      rt.entry.revokedNodeIds = rev.revokedNodeIds;
      await store.saveScope(rt.entry);
      for (const id of rev.revokedNodeIds) rt.peers.delete(id);
      checkActiveRevocation(rt);
      renderOverview();
      return;
    }
    case 'error':
      if (msg.error === 'unauthorized') {
        rt.unauthorized = true;
        if (activeSession?.scopeId === rt.entry.scopeId) failSession(activeSession, 'Access expired or revoked. Rejoin this scope.');
        else if (deepLinkTarget && !deepLinkConnecting) $('connect-status').textContent = 'Check saved access in the overview.';
      }
      return;
    case 'peer_connect':
      if (msg.role !== 'initiator' || activeSession?.signal?.connectionId === msg.connectionId) return;
      if (!activeSession?.requestId || activeSession.signal || activeSession.scopeId !== rt.entry.scopeId ||
          activeSession.requestId !== msg.requestId || activeSession.peerNodeId !== msg.peerNodeId) {
        closeSignal(rt, msg.connectionId);
        return;
      }
      try {
        await startPeerWebRtc(rt, msg);
      } catch {
        if (activeSession?.requestId === msg.requestId) {
          if (!activeSession.signal) closeSignal(rt, msg.connectionId);
          scheduleSessionReconnect(activeSession);
        }
      }
      return;
    case 'connect_error':
      if (!activeSession?.requestId || activeSession.signal || activeSession.scopeId !== rt.entry.scopeId || activeSession.requestId !== msg.requestId) return;
      scheduleSessionReconnect(activeSession);
      return;
    case 'answer':
    case 'candidate':
    case 'state':
    case 'close':
      await handlePeerSignal(rt, msg);
      return;
  }
}

async function upsertPeer(rt, scopePubBytes, raw) {
  const peer = {
    nodeId: raw.nodeId, kind: raw.kind, nodePub: raw.nodePub,
    online: !!raw.online, name: raw.nodeId.slice(0, 8), os: null,
    pqKem: null, negotiatedKem: null,
    createdAt: raw.createdAt || null,
    expiresAt: raw.expiresAt || null, temporary: Boolean(raw.expiresAt),
    lastSeenAt: raw.lastSeenAt || null,
    lastUserAgent: raw.lastUserAgent || null,
    lastIp: raw.lastIp || null,
    lastLocation: raw.lastLocation || null,
  };
  const [verified] = await Promise.all([
    cryptoV3.verifyPeerCertChain(origin, rt.entry.scopeId, scopePubBytes, raw),
    raw.record && decryptPeerRecord(rt, peer, raw.record),
    raw.presence && decryptPeerPresence(rt, peer, raw.presence),
  ]);
  peer.certVerified = verified;
  rt.peers.set(peer.nodeId, peer);
}

async function decryptPeerPresence(rt, peer, payloadB64) {
  try {
    const summary = await cryptoV3.decryptOpaque(rt.entry.metaKey, `tlbx-link/v3/presence|${origin}|${rt.entry.scopeId}|${peer.nodeId}`, payloadB64);
    if (summary?.os && !peer.os) peer.os = summary.os;
    if (typeof summary?.pqKem === 'string' && summary.pqKem) peer.pqKem = summary.pqKem;
    else if (summary && 'pqKem' in summary && !summary.pqKem) peer.pqKem = null;
    if (Number.isInteger(summary?.localPort) && summary.localPort >= 1024 && summary.localPort <= 65535) {
      peer.localPort = summary.localPort;
    } else if (summary && 'localPort' in summary && !summary.localPort) {
      peer.localPort = null;
    }
  } catch {}
}

async function decryptPeerRecord(rt, peer, recordB64) {
  try {
    const rec = await cryptoV3.decryptOpaque(rt.entry.metaKey, `tlbx-link/v3/record|${origin}|${rt.entry.scopeId}|${peer.nodeId}`, recordB64);
    if (rec?.name) {
      peer.name = rec.name;
      if (activeSession?.scopeId === rt.entry.scopeId && activeSession?.peerNodeId === peer.nodeId) {
        setPageTitle(peer.name);
      }
    }
    if (rec?.os) peer.os = rec.os;
    if (rec?.temporary) peer.temporary = true;
  } catch {}
}

async function startEmptyPairingSession(preferredTemp = null) {
  stopEmptyPairingSession();
  const state = { aborted: false, pollTimer: null, tickTimer: null };
  emptyPairingState = state;
  const privateLikely = preferredTemp !== null ? preferredTemp : await securityV3.isPrivateBrowsingLikely();
  if (state.aborted || scopeRuntimes.size > 0) return;

  const statusEl = $('empty-pair-status');
  const qrEl = $('empty-pair-qr');
  const codeEl = $('empty-pair-code');
  const ttlEl = $('empty-pair-ttl');
  if (!qrEl || !codeEl) return;

  try {
    const ecdh = await securityV3.generateEphemeralEcdh();
    const deviceHint = `${securityV3.detectDeviceName()}${privateLikely ? ' (Private)' : ''}`;
    const resp = await fetch('/api/v3/pairing', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        waiterPub: ecdh.pubB64,
        mode: privateLikely ? 'temporary' : 'device',
        deviceHint,
      }),
    });
    if (!resp.ok) throw new Error(`Could not start pairing (${resp.status}).`);
    const { code, pollSecret, expiresAt } = await resp.json();
    if (state.aborted) return;

    const pairUrl = `${origin}/p/${encodeURIComponent(code)}#${ecdh.pubHash}`;
    qrEl.innerHTML = renderQrSvg(pairUrl, { pixelSize: 176, label: `Pairing QR code ${code}` });
    codeEl.textContent = code;
    if (statusEl) statusEl.textContent = 'Scan with your phone or enter this code under + Add Browser / App inside your Scope on a signed-in browser.';

    const updateCountdown = () => {
      if (state.aborted) return;
      const secs = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
      const m = Math.floor(secs / 60);
      const s = String(secs % 60).padStart(2, '0');
      if (ttlEl) ttlEl.textContent = secs > 0 ? `Refreshes automatically in ${m}:${s}` : 'Refreshing code…';
      if (secs === 0) void startEmptyPairingSession(privateLikely);
    };
    updateCountdown();
    state.tickTimer = setInterval(updateCountdown, 1000);
    state.tickTimer.unref?.();

    state.pollTimer = setInterval(async () => {
      if (state.aborted) return;
      try {
        const pollResp = await fetch(`/api/v3/pairing/${encodeURIComponent(code)}/poll`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pollSecret }),
        });
        if (pollResp.status === 404 || pollResp.status === 410) {
          void startEmptyPairingSession(privateLikely);
          return;
        }
        if (!pollResp.ok) return;
        const data = await pollResp.json();
        if (data.status === 'rejected') {
          if (statusEl) statusEl.textContent = 'Pairing request was rejected. Refreshing code…';
          setTimeout(() => { if (!state.aborted) void startEmptyPairingSession(privateLikely); }, 1800);
          return;
        }
        if (data.status === 'approved' && data.approverPub && data.ciphertext) {
          stopEmptyPairingSession();
          const pairKey = await securityV3.derivePairingAesKey(ecdh.privateKey, data.approverPub, origin, code);
          const payload = await cryptoV3.decryptOpaque(pairKey, `tlbx-link/v3/pair|${origin}|${code}`, data.ciphertext);
          await joinWithInvite(
            payload.inviteToken,
            payload.deviceName || securityV3.detectDeviceName(),
            null,
            { temporary: Boolean(payload.temporary), ttlSeconds: payload.ttlSeconds || 3600 },
          );
        }
      } catch { /* Retry on next poll */ }
    }, 1500);
    state.pollTimer.unref?.();
  } catch (e) {
    if (statusEl) statusEl.textContent = e.message || 'Pairing unavailable offline. Retry when connected.';
  }
}

function renderCourierBannerHtml() {
  const carried = securityV3.loadCourierInvite();
  if (carried) {
    return `<div class="banner banner-backup">
      <span><strong>Key Courier ready:</strong> Carrying a single-use computer invite for <strong>${escapeHtml(carried.scopeName)}</strong> (${formatRemainingTime(carried.expiresAt)} left). Scan your computer's Connect QR or enter its code.</span>
      <div class="action-row">
        <button class="primary" data-action="approve-device" data-scope="" type="button">Deliver to Computer</button>
        <button class="icon-btn" data-action="clear-courier" data-scope="" type="button">Discard</button>
      </div>
    </div>`;
  }
  const waiting = securityV3.loadCourierTarget();
  if (waiting) {
    return `<div class="banner banner-temp">
      <span><strong>Key Courier waiting:</strong> Computer <strong>${escapeHtml(waiting.deviceHint || waiting.code)}</strong> is waiting. Scan the <strong>Key Courier QR</strong> from <strong>+ Pair Computer</strong> on an Admin browser.</span>
      <button class="icon-btn" data-action="clear-courier" data-scope="" type="button">Cancel</button>
    </div>`;
  }
  return '';
}

function renderOverview() {
  if (deepLinkTarget || activeSession) return;
  const root = $('scopes-root');
  const courierBanner = renderCourierBannerHtml();
  if (scopeRuntimes.size === 0) {
    root.innerHTML = courierBanner + `<div class="start-grid">
      <section class="panel-card">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <h2>Sign in from another device</h2>
          <span class="pill ok">E2EE · Zero-Knowledge</span>
        </div>
        <div class="qr-stage">
          <div id="empty-pair-qr" class="qr-frame" style="width:192px;height:192px;display:flex;align-items:center;justify-content:center;color:#0b0f17;font-size:12px;">Loading QR…</div>
          <div style="flex:1;min-width:170px;display:flex;flex-direction:column;gap:8px;">
            <div class="hint">Pairing code</div>
            <div id="empty-pair-code" class="code-display">---- ----</div>
            <div id="empty-pair-ttl" class="hint">Starting secure rendezvous…</div>
            <div class="action-row" style="margin-top:4px;">
              <button id="btn-refresh-pair" class="secondary" type="button">New Code</button>
            </div>
          </div>
        </div>
        <p id="empty-pair-status" class="hint">Scan with your phone or enter this code under <strong>+ Add Browser / App</strong> inside your Scope on a signed-in browser. On private/Incognito windows, sessions default to RAM-only and clear automatically on close.</p>
      </section>
      <section class="panel-card">
        <h2>Start fresh or restore</h2>
        <p class="hint">Create a new Scope with keys forged locally in this browser, or restore directly from a Recovery Kit or Passkey.</p>
        <div class="action-stack">
          <button id="btn-empty-create" class="primary" type="button">Create New Scope</button>
          <button id="btn-empty-join" class="secondary" type="button">Restore Recovery Kit / Token</button>
          ${securityV3.isPasskeySupported() ? '<button id="btn-empty-passkey" class="secondary" type="button">Sign in with Passkey</button>' : ''}
        </div>
        <details class="tech-details">
          <summary>How pairing stays zero-knowledge</summary>
          <p style="margin:6px 0 0;line-height:1.45;">This browser generates an ephemeral <code>P-256 ECDH</code> keypair. Only the public key and encrypted grant pass through <code>${escapeHtml(hostLabel)}</code> for at most 3 minutes; private device keys never leave your device.</p>
        </details>
      </section>
    </div>`;
    $('btn-empty-create').onclick = openCreateScopeModal;
    $('btn-empty-join').onclick = openJoinScopeModal;
    $('btn-refresh-pair').onclick = () => void startEmptyPairingSession();
    const pkBtn = $('btn-empty-passkey');
    if (pkBtn) {
      pkBtn.onclick = async () => {
        pkBtn.disabled = true;
        pkBtn.textContent = 'Authenticating Passkey…';
        try {
          const auth = await securityV3.authenticatePasskeyForPrf(origin);
          const resp = await fetch(`/api/v3/vault/${auth.vaultId}`);
          if (!resp.ok) throw new Error(`No encrypted vault found for this Passkey on ${hostLabel}.`);
          const { ciphertext } = await resp.json();
          const vault = await cryptoV3.decryptOpaque(auth.encKey, `tlbx-link/v3/vault|${origin}|${auth.vaultId}`, ciphertext);
          if (!Array.isArray(vault?.recoveryKeys) || vault.recoveryKeys.length === 0) {
            throw new Error('Passkey vault is empty.');
          }
          for (const rk of vault.recoveryKeys) {
            await restoreScopeWithRecoveryKey(rk, `${securityV3.detectDeviceName()} (Passkey)`, true);
          }
        } catch (e) {
          pkBtn.disabled = false;
          pkBtn.textContent = 'Sign in with Passkey';
          openModal('Passkey Sign-In', `<p class="error" style="margin:0;">${escapeHtml(e.message || 'Passkey sign-in failed.')}</p>`, `<button id="m-ok" class="primary" type="button">Close</button>`);
          $('m-ok').onclick = closeModal;
        }
      };
    }
    if (!emptyPairingState) void startEmptyPairingSession();
    return;
  }

  stopEmptyPairingSession();
  const slugCounts = getBoxSlugCounts();

  // Banners: Key Courier, Temporary session reminder & Recovery Kit backup
  let bannersHtml = courierBanner;
  for (const rt of scopeRuntimes.values()) {
    if (rt.entry.temporary) {
      const rem = formatRemainingTime(rt.entry.expiresAt);
      bannersHtml += `<div class="banner banner-temp">
        <span><strong>Temporary session (${escapeHtml(rt.entry.scopeName)})</strong> · RAM-only · auto-clears on close${rem ? ` or in ${escapeHtml(rem)}` : ''}.</span>
        <button class="icon-btn danger" data-action="end-temp" data-scope="${rt.entry.scopeId}" type="button">End Temporary Session</button>
      </div>`;
    }
  }
  for (const [scopeId, kit] of pendingRecoveryByScope.entries()) {
    bannersHtml += `<div class="banner banner-backup">
      <span><strong>${escapeHtml(kit.scopeName)}</strong> is active. Save your Recovery Kit before closing this tab so you can recover Admin access if you lose this device.</span>
      <button class="primary" data-action="open-recovery-kit" data-scope="${scopeId}" type="button">Backup Recovery Kit</button>
    </div>`;
  }

  root.innerHTML = bannersHtml + [...scopeRuntimes.values()].map(rt => {
    const boxes = [...rt.peers.values()].filter(p => p.kind === 'box');
    const devices = [...rt.peers.values()].filter(p => p.kind === 'browser');
    const fp = scopeFingerprints.get(rt.entry.scopeId) || rt.entry.scopeId.slice(0, 12).toUpperCase();
    const rolePill = rt.entry.temporary
      ? '<span class="pill temp">Temporary</span>'
      : rt.entry.adminPriv
        ? '<span class="pill admin">Admin</span>'
        : '<span class="pill">Standard</span>';

    const adminBtns = `<button class="icon-btn" data-action="pair-computer" data-scope="${rt.entry.scopeId}" title="Connect an installed tlbx instance to ${escapeHtml(rt.entry.scopeName)}">+ Add tlbx Host</button>
         <button class="icon-btn" data-action="pair-device" data-scope="${rt.entry.scopeId}" title="Authorize a browser, phone app, or Incognito tab for ${escapeHtml(rt.entry.scopeName)}">+ Add Browser / App</button>${rt.entry.adminPriv || rt.entry.temporary ? '' : `
         <button class="icon-btn" data-action="unlock-admin" data-scope="${rt.entry.scopeId}" title="Unlock Admin role with your Recovery Kit">Unlock Admin</button>`}`;

    const boxesHtml = boxes.length === 0
      ? '<p class="hint">No tlbx hosts connected yet. Click <strong>+ Add tlbx Host</strong> to connect an installed tlbx instance.</p>'
      : `<div class="box-grid">${boxes.map(box => {
          const slug = slugifyName(box.name);
          const isDup = slug && (slugCounts.get(slug) || 0) > 1;
          const linkPath = getBoxDeepLinkPath(rt, box, slugCounts);
          const subParts = [box.online ? 'Online' : 'Offline'];
          if (box.os) subParts.push(box.os);
          if (linkPath) subParts.push(linkPath);
          const dupWarn = isDup ? ' · Duplicate name' : '';
          let cryptoPill = '';
          if (box.online && browserSupportsMlKem1024 !== null) {
            const hostSupportsPq = box.pqKem === cryptoV3.ML_KEM_1024_ALG || box.negotiatedKem === 'ML-KEM-1024+P-256';
            if (browserSupportsMlKem1024 && hostSupportsPq) {
              cryptoPill = '<span class="pill ok" title="Hybrid PQ: ML-KEM-1024 + P-256 ECDH">PQ · ML-KEM-1024</span>';
            } else {
              const reason = !browserSupportsMlKem1024
                ? 'Browser lacks WebCrypto ML-KEM-1024 — using classic P-256 ECDH + PSK'
                : 'Host OS or tlbx version lacks native ML-KEM-1024 — using classic P-256 ECDH + PSK';
              cryptoPill = `<span class="pill temp" title="${escapeHtml(reason)}">P-256</span>`;
            }
          }
          return `
          <div class="box-card ${box.online ? '' : 'offline'}" data-action="${box.online ? 'connect-box' : ''}" data-scope="${rt.entry.scopeId}" data-node="${box.nodeId}">
            <div class="box-info">
              <span class="dot ${box.online ? 'online' : ''}"></span>
              <div>
                <div class="box-name" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span>${escapeHtml(box.name)}</span>${cryptoPill}</div>
                <div class="box-sub">${escapeHtml(subParts.join(' · '))}${dupWarn ? `<span style="color:#f59e0b">${dupWarn}</span>` : ''}</div>
              </div>
            </div>
            ${rt.entry.adminPriv ? `<button class="icon-btn danger" data-action="revoke-node" data-scope="${rt.entry.scopeId}" data-node="${box.nodeId}" title="Revoke tlbx host access">Revoke</button>` : ''}
          </div>`;
        }).join('')}</div>`;

    const selfDeviceHtml = `<div class="box-card device-card">
      <div class="box-info">
        <span class="dot ${rt.readyReceived ? 'online' : ''}"></span>
        <div>
          <div class="box-name">${escapeHtml(rt.entry.deviceName || securityV3.detectDeviceName())}</div>
          <div class="box-sub">This browser · ${rt.entry.temporary ? `Temporary (${formatRemainingTime(rt.entry.expiresAt)} left)` : (rt.entry.adminPriv ? 'Admin' : 'Standard')}</div>
        </div>
      </div>
    </div>`;

    const otherDevicesHtml = [...devices]
      .sort((a, b) => Number(b.online) - Number(a.online) || (b.lastSeenAt || b.createdAt || 0) - (a.lastSeenAt || a.createdAt || 0))
      .map(dev => {
        const genericBrowserName = dev.name === 'Browser' || dev.name.startsWith('Browser ·');
        const displayName = (genericBrowserName && dev.lastUserAgent) ? dev.lastUserAgent : dev.name;
        const line1 = [dev.online ? 'Online' : (dev.lastSeenAt ? `Last seen ${formatRelativeTime(dev.lastSeenAt)}` : (dev.createdAt ? `Added ${formatRelativeTime(dev.createdAt)}` : 'Offline'))];
        if (dev.temporary) line1.push(`Temporary${dev.expiresAt ? ` · ${formatRemainingTime(dev.expiresAt)} left` : ''}`);
        const line2 = [];
        if (dev.lastUserAgent && dev.lastUserAgent !== displayName) line2.push(dev.lastUserAgent);
        if (dev.lastLocation) line2.push(dev.lastLocation);
        if (dev.lastIp) line2.push(dev.lastIp);
        return `<div class="box-card device-card">
          <div class="box-info">
            <span class="dot ${dev.online ? 'online' : ''}"></span>
            <div style="min-width:0;">
              <div class="box-name">${escapeHtml(displayName)}</div>
              <div class="box-sub">${escapeHtml(line1.join(' · '))}</div>
              ${line2.length ? `<div class="box-sub" style="opacity:0.85;">${escapeHtml(line2.join(' · '))}</div>` : ''}
            </div>
          </div>
          ${rt.entry.adminPriv ? `<button class="icon-btn danger" data-action="revoke-node" data-scope="${rt.entry.scopeId}" data-node="${dev.nodeId}" title="Revoke browser / app access">${dev.temporary ? 'End' : 'Revoke'}</button>` : ''}
        </div>`;
      }).join('');

    return `<section class="scope-section">
      <div class="scope-head">
        <div class="scope-title-wrap">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class="scope-name">${escapeHtml(rt.entry.scopeName)}${rt.readyReceived ? '' : ' (connecting…)'}</span>
              ${rolePill}
            </div>
            <div class="scope-fp">${escapeHtml(fp)}</div>
          </div>
        </div>
        <div class="scope-actions">
          ${adminBtns}
          <button class="icon-btn danger" data-action="${rt.entry.temporary ? 'end-temp' : 'remove-scope'}" data-scope="${rt.entry.scopeId}" title="${rt.entry.temporary ? 'End temporary session' : 'Remove this scope from this browser only'}">${rt.entry.temporary ? 'Sign Out' : 'Remove'}</button>
        </div>
      </div>
      <div class="sub-heading"><span>tlbx Hosts (${boxes.length})</span><span style="font-weight:400;text-transform:none;letter-spacing:0;opacity:0.75;">Installed tlbx instances</span></div>
      ${boxesHtml}
      <div class="sub-heading"><span>Browsers &amp; Apps (${devices.length + 1})</span><span style="font-weight:400;text-transform:none;letter-spacing:0;opacity:0.75;">Authorized frontends</span></div>
      <div class="box-grid">${selfDeviceHtml}${otherDevicesHtml}</div>
    </section>`;
  }).join('');
}

// --- Direct 1-Hop E2EE WebRTC -> Full-Viewport tlbx Workspace ---
function tryResolveDeepLink() {
  if (!deepLinkTarget || deepLinkConnecting) return;
  if (scopeRuntimes.size === 0) {
    $('connect-status').textContent = `No scopes enrolled in this browser yet. Join or create a scope to open "${deepLinkTarget.raw}".`;
    return;
  }

  const matches = [];
  let allReady = true;
  for (const rt of scopeRuntimes.values()) {
    if (deepLinkTarget.scopeSlug && slugifyName(rt.entry.scopeName) !== deepLinkTarget.scopeSlug) continue;
    if (!rt.readyReceived) { allReady = false; continue; }
    for (const peer of rt.peers.values()) {
      if (peer.kind !== 'box') continue;
      if (slugifyName(peer.name) === deepLinkTarget.boxSlug) {
        matches.push({ rt, peer });
      }
    }
  }

  if (matches.length > 1) {
    $('connect-status').textContent = `Multiple boxes match "/${deepLinkTarget.boxSlug}". Box names must be unique for direct deep links — pick one in the overview.`;
    return;
  }
  if (!allReady) return;
  if (matches.length === 1) {
    const { rt, peer } = matches[0];
    if (!peer.online) {
      $('connect-status').textContent = `${peer.name} is currently offline. Waiting for it to come online…`;
      return;
    }
    deepLinkConnecting = true;
    requestPeerTunnel(rt.entry.scopeId, peer.nodeId, { updateHistory: false });
    return;
  }
  $('connect-status').textContent = `No box named "${deepLinkTarget.raw}" found in your enrolled scopes.`;
}

function closeSignal(rt, connectionId) {
  if (rt.ws.readyState !== WebSocket.OPEN) return;
  try { rt.ws.send(JSON.stringify({ type: 'close', connectionId })); } catch {}
}

const isEstablished = session => !!session.signal && !session.requestId && !session.needsReconnect;
const isUsable = signal => signal.dc.readyState === 'open' && (signal.localOnly === true || !['failed', 'closed'].includes(signal.pc?.connectionState));

function closePeer(signal) {
  if (!signal) return;
  if (signal.localOnly) {
    clearTimeout(signal.connectTimer);
    try { signal.ws?.close(); } catch {}
    return;
  }
  clearTimeout(signal.candidateTimer);
  clearTimeout(signal.remoteFlushTimer);
  closeSignal(signal.rt, signal.connectionId);
  signal.pc.close();
}

function releasePeer(session) {
  cancelLocalProbe(session);
  const { signal, standing } = session;
  session.signal = null;
  session.standing = null;
  session.requestId = null;
  closePeer(signal);
  closePeer(standing);
}

// Leaving a computer on purpose. Tell the host first, so it does not keep the session.
function endSession(session) {
  clearSessionTimers(session);
  cancelLocalProbe(session);
  const { signal, standing, bridge } = session;
  const peers = [signal, standing].filter(Boolean);
  const live = standing ?? (isEstablished(session) ? signal : null);
  session.signal = session.standing = session.requestId = session.bridge = null;
  for (const peer of peers) if (peer !== live) closePeer(peer);
  const ended = bridge?.destroy();
  if (live) void Promise.resolve(ended).then(() => setTimeout(() => closePeer(live), 100));
}

function dropStanding(session) {
  const standing = session.standing;
  if (!standing) return;
  session.standing = null;
  session.bridge?.releaseTunnel(standing.dc);
  closePeer(standing);
}

function scheduleSessionReconnect(session, preferRelay = false) {
  if (activeSession !== session || session.retryTimer || session.failed) return;
  if (session.directHint && session.requestId) {
    rememberPath(null);
    preferRelay = false;
  }
  const wasStable = session.connectedAt > 0 && (Date.now() - session.connectedAt) >= 5000;
  session.connectedAt = 0;
  clearSessionTimers(session);
  cancelLocalProbe(session);
  const signal = session.signal;
  session.signal = null;
  if (signal && isEstablished({ ...session, signal }) && isUsable(signal)) {
    // Make before break: the current tunnel stays until its replacement has authenticated.
    session.standing = signal;
  } else if (signal) {
    session.bridge?.releaseTunnel(signal.dc);
    closePeer(signal);
  }
  session.requestId = null;
  session.needsReconnect = true;
  showConnecting();
  if (!wasStable && session.retryAttempt === 0) session.retryAttempt = 1;
  const delays = [0, 250, 800, 2000, 4000];
  const delay = delays[Math.min(session.retryAttempt++, delays.length - 1)];
  session.retryTimer = setTimeout(() => {
    session.retryTimer = null;
    if (activeSession !== session) return;
    requestPeerTunnel(session.scopeId, session.peerNodeId, { updateHistory: false, hostRelay: preferRelay });
  }, delay);
}

// The probed tunnel answered after all. Keep it and abandon the unfinished replacement.
function restoreStanding(session, dc) {
  if (activeSession !== session || session.standing?.dc !== dc || !isUsable(session.standing)) return;
  clearSessionTimers(session);
  closePeer(session.signal);
  session.signal = session.standing;
  session.standing = null;
  session.requestId = null;
  session.needsReconnect = false;
  session.retryAttempt = 0;
  hideReconnectBadge();
}

function maybeWakeActiveSession(scopeId, peerNodeId = null) {
  const session = activeSession;
  if (!session || session.scopeId !== scopeId || !session.needsReconnect || session.requestId || session.failed) return;
  if (peerNodeId && session.peerNodeId !== peerNodeId) return;
  const rt = scopeRuntimes.get(scopeId);
  if (rt?.ws?.readyState !== WebSocket.OPEN || !rt.readyReceived || !rt.peers.get(session.peerNodeId)?.online) return;
  requestPeerTunnel(scopeId, session.peerNodeId, { updateHistory: false });
}

function armConnectWatchdog(session, rt, hostRelay) {
  const requestId = session.requestId;
  clearTimeout(session.connectWatchdog);
  // A broker reply costs one round trip. ICE and peer verification have a
  // separate budget, so a half-open signaling socket cannot consume both.
  let budget = 4500;
  if (!session.signal) {
    budget = rt.replyTimeout ?? 1800;
    // The signaling ping and tunnel probe started together. Count that time
    // once if both paths stayed silent, keeping a window for the fresh reply.
    if (rt.pendingPing) budget = Math.max(150, budget - Math.max(0, Date.now() - rt.pendingPing));
  } else if (session.directHint && session.signal.pc.connectionState !== 'connected') budget = 1800;
  session.deadline = Date.now() + budget;
  session.connectWatchdog = setTimeout(() => {
    if (activeSession !== session || requestId !== session.requestId) return;
    // A missing broker reply indicates a stale socket. A slow ICE attempt does not.
    if (!session.signal && scopeRuntimes.get(rt.entry.scopeId) === rt) connectScopeSocket(rt.entry);
    scheduleSessionReconnect(session, !hostRelay && !!session.signal);
  }, budget);
}

function handleForegroundResume(source) {
  if (source === 'online' || source === 'network') {
    rememberPath(null);
    if (activeSession?.directHint) {
      delete activeSession.directHint.priority;
      delete activeSession.directHint.remoteAddress;
    }
    activeSession?.signal?.flushCandidates?.();
    activeSession?.signal?.flushRemoteCandidates?.();
  }
  const hiddenMs = hiddenAt ? Date.now() - hiddenAt : 0;
  if (document.visibilityState === 'visible') hiddenAt = 0;
  const session = activeSession;
  for (const rt of scopeRuntimes.values()) {
    const stalled = !rt.readyReceived && Date.now() - rt.startedAt > 2500;
    if (!rt.unauthorized && (stalled || rt.ws.readyState === WebSocket.CLOSED || rt.ws.readyState === WebSocket.CLOSING)) {
      connectScopeSocket(rt.entry, 0, null, null, source === 'network' || source === 'online');
    } else if (source === 'network' && !rt.unauthorized && rt.readyReceived && rt.ws.readyState === WebSocket.OPEN) {
      // On a carrier/network handoff, probe signaling immediately and replace a half-open socket within 350ms.
      rt.pendingPing = rt.lastPing = Date.now();
      clearTimeout(rt.pingHedgeTimer);
      rt.pingHedgeTimer = setTimeout(() => {
        if (scopeRuntimes.get(rt.entry.scopeId) === rt && rt.pendingPing) {
          connectScopeSocket(rt.entry, 0, null, null, true);
        }
      }, 350);
      try { rt.ws.send('{"type":"ping"}'); } catch { connectScopeSocket(rt.entry, 0, null, null, true); }
    }
  }
  if (!session || session.failed) return;
  if (session.requestId) {
    // Focus, pageshow, visibility and network events often arrive as one burst.
    if (Date.now() >= session.deadline) {
      const rt = scopeRuntimes.get(session.scopeId);
      if (!session.signal && rt?.ws.readyState === WebSocket.OPEN) connectScopeSocket(rt.entry);
      scheduleSessionReconnect(session);
    }
    return;
  }
  if (session.needsReconnect) {
    maybeWakeActiveSession(session.scopeId);
    return;
  }
  if (!session.signal || !isUsable(session.signal)) {
    scheduleSessionReconnect(session);
  } else if (source === 'online' || source === 'network') {
    // The previous path may be gone. Build the next one now, while this one still carries traffic.
    scheduleSessionReconnect(session);
  } else if (source !== 'visible' || hiddenMs > 500) {
    const rt = scopeRuntimes.get(session.scopeId);
    const now = Date.now();
    if (rt?.readyReceived && rt.ws.readyState === WebSocket.OPEN && (!rt.lastPing || now - rt.lastPing > 1500)) {
      rt.pendingPing = rt.lastPing = now;
      try { rt.ws.send('{"type":"ping"}'); } catch { /* The tunnel can still be healthy. */ }
    }
    const probeBudget = hiddenMs > 0 && hiddenMs < 3000 ? Math.max(1000, session.probeTimeout) : session.probeTimeout;
    session.bridge.probeHealth(probeBudget);
  }
}

function failSession(session, reason) {
  if (activeSession !== session) return;
  session.failed = true;
  rememberPath(null);
  clearSessionTimers(session);
  releasePeer(session);
  session.bridge?.destroy();
  session.bridge = null;
  session.loaded = false;
  showConnecting();
  $('connect-status').textContent = reason;
}

async function prepareWorkspace(session, peer) {
  let target = await workspaceOrigin;
  if (activeSession !== session || session.failed) return;
  if (!target) {
    // The speculative fetch may have run while offline, before signaling recovered.
    workspaceOrigin = fetchWorkspaceOrigin();
    target = await workspaceOrigin;
    if (activeSession !== session || session.failed) return;
  }
  if (!target) {
    failSession(session, 'Could not load Link configuration. Retry when online.');
    return;
  }
  // The frame has its own lifetime across tunnel replacements. It can prepare
  // its service worker now, but receives no host traffic before authOk.
  session.bridge = createWorkspaceSession(target, $('workspace-host'), crypto.randomUUID(), peer, {
    onTunnelReady: () => {
      if (activeSession !== session || !session.signal) return;
      connectionTiming('authenticated');
      cancelLocalProbe(session);
      const rt = scopeRuntimes.get(session.scopeId);
      const livePeer = rt?.peers.get(session.peerNodeId);
      if (rt && livePeer) rememberDeepLinkHint(rt, livePeer);
      clearSessionTimers(session);
      session.requestId = null;
      session.needsReconnect = false;
      session.connectedAt = Date.now();
      session.stableTimer = setTimeout(() => {
        session.stableTimer = null;
        if (activeSession === session && isEstablished(session)) session.retryAttempt = 0;
      }, 5000);
      if (session.signal.statsResolved) rememberPath(session);
      else session.signal.captureStats?.();
      if (!session.loaded) {
        session.loadTimer = setTimeout(() => failSession(session, 'Workspace did not respond. Please retry.'), 30000);
      }
      hideReconnectBadge();
      dropStanding(session);
    },
    onError: (message, dc) => {
      // A standing tunnel already has a replacement on its way.
      if (activeSession === session && session.signal && (!dc || session.signal.dc === dc)) scheduleSessionReconnect(session);
    },
    onRecovered: dc => restoreStanding(session, dc),
    onPremountLoaded: () => {
      if (activeSession !== session || session.failed) return;
      $('connect-overlay').classList.add('hidden');
    },
    onLoaded: () => {
      if (activeSession !== session || session.needsReconnect) return;
      clearSessionTimers(session);
      connectionTiming('workspace-loaded');
      session.loaded = true;
      $('connect-overlay').classList.add('hidden');
      hideReconnectBadge();
    },
    onFailed: () => failSession(session, 'Could not load the workspace. Check site permissions and retry.'),
    onReturnOverview: () => { if (activeSession === session) showOverview(); },
  });
}

function requestPeerTunnel(scopeId, peerNodeId, { updateHistory = true, hostRelay = false } = {}) {
  const rt = scopeRuntimes.get(scopeId);
  const peer = rt?.peers.get(peerNodeId);
  if (!peer) return;

  // Initialize or switch activeSession when connecting to a new box.
  if (!activeSession || activeSession.scopeId !== scopeId || activeSession.peerNodeId !== peerNodeId) {
    if (activeSession) {
      endSession(activeSession);
    }
    activeSession = {
      scopeId,
      peerNodeId,
      bridge: null,
      standing: null,
      loaded: false,
      needsReconnect: false,
      retryAttempt: 0,
      connectedAt: 0,
      retryTimer: null,
      connectWatchdog: null,
      webrtcDelayTimer: null,
      stableTimer: null,
      probeTimeout: 700,
    };
    const opening = activeSession;
    opening.prepared = prepareWorkspace(opening, peer)
      .then(() => { if (activeSession === opening) opening.bridge?.premount(); })
      .catch(() => failSession(opening, 'Could not open workspace. Please retry.'));
  }
  const session = activeSession;
  if (session.requestId || session.signal || session.failed) return;
  clearSessionTimers(session);

  if (updateHistory) {
    const path = getBoxDeepLinkPath(rt, peer);
    if (path && window.location.pathname !== path) {
      try { history.pushState({ scopeId, peerNodeId }, '', path); } catch {}
    }
  }
  setPageTitle(peer.name);
  showConnecting();
  session.needsReconnect = true;
  if (rt.ws.readyState !== WebSocket.OPEN || !rt.readyReceived || !peer.online) {
    // The next ready/presence event wakes this session, without a polling loop.
    if (!session.loaded && !peer.online) $('connect-status').textContent = `${peer.name} is offline.`;
    return;
  }
  if (!peer.certVerified || rt.entry.revokedNodeIds?.includes(peerNodeId)) {
    failSession(session, 'Could not verify this computer.');
    return;
  }
  connectionTiming('selection');
  session.startedAt = Date.now();
  session.requestId = crypto.randomUUID();
  session.hostRelay = hostRelay;
  session.directHint = hostRelay ? null : recentDirectPath(session);
  armConnectWatchdog(session, rt, hostRelay);
  const expectedRequestId = session.requestId;
  let connectPeerSent = false;
  const sendConnectPeer = () => {
    if (connectPeerSent) return;
    if (session.webrtcDelayTimer) { clearTimeout(session.webrtcDelayTimer); session.webrtcDelayTimer = null; }
    if (activeSession !== session || session.failed || session.requestId !== expectedRequestId || isEstablished(session) || session.signal) return;
    connectPeerSent = true;
    try {
      const request = { type: 'connect_peer', requestId: expectedRequestId, targetNodeId: peerNodeId };
      if (hostRelay) request.responderRelayOnly = true;
      if (session.directHint) request.directOnly = true;
      rt.ws.send(JSON.stringify(request));
    } catch {
      connectScopeSocket(rt.entry);
      scheduleSessionReconnect(session, hostRelay);
    }
  };
  if (peer.localPort && !hostRelay) {
    // Give same-machine loopback a brief head start so local browser connections
    // do not spawn an unnecessary WebRTC worker on the host. Remote clients get
    // immediate TCP refusal on 127.0.0.1 and fall back to WebRTC without waiting.
    startPeerLocalLoopback(rt, session, peer, sendConnectPeer);
    if (session.localProbe) {
      session.webrtcDelayTimer = setTimeout(sendConnectPeer, 120);
      return;
    }
  }
  sendConnectPeer();
}

function wrapLoopbackSocket(ws) {
  const lowListeners = new Set();
  const closeListeners = new Set();
  let threshold = 16384;
  let drainPoll = null;
  const stopDrain = () => { if (drainPoll) { clearInterval(drainPoll); drainPoll = null; } };
  const checkDrain = () => {
    if (ws.readyState !== WebSocket.OPEN || ws.bufferedAmount <= threshold) {
      stopDrain();
      if (ws.readyState === WebSocket.OPEN) {
        for (const fn of [...lowListeners]) { lowListeners.delete(fn); try { fn(); } catch {} }
      }
    }
  };
  const wrapper = {
    binaryType: 'arraybuffer',
    get readyState() {
      return ws.readyState === WebSocket.OPEN ? 'open' : ws.readyState === WebSocket.CONNECTING ? 'connecting' : 'closed';
    },
    get bufferedAmount() { return ws.bufferedAmount; },
    get bufferedAmountLowThreshold() { return threshold; },
    set bufferedAmountLowThreshold(v) { threshold = Number(v) || 0; },
    send(data) { ws.send(data); },
    close() { stopDrain(); try { ws.close(); } catch {} },
    set onmessage(fn) { ws.onmessage = fn; },
    get onmessage() { return ws.onmessage; },
    set onclose(fn) { wrapper._onclose = fn; },
    get onclose() { return wrapper._onclose; },
    addEventListener(type, fn) {
      if (type === 'bufferedamountlow') {
        lowListeners.add(fn);
        if (ws.bufferedAmount <= threshold) queueMicrotask(checkDrain);
        else drainPoll ??= setInterval(checkDrain, 10);
      } else if (type === 'close') {
        closeListeners.add(fn);
      }
    },
    removeEventListener(type, fn) {
      if (type === 'bufferedamountlow') {
        lowListeners.delete(fn);
        if (lowListeners.size === 0) stopDrain();
      } else if (type === 'close') {
        closeListeners.delete(fn);
      }
    },
  };
  ws.onclose = evt => {
    stopDrain();
    for (const fn of [...closeListeners]) { closeListeners.delete(fn); try { fn(evt); } catch {} }
    wrapper._onclose?.(evt);
  };
  return wrapper;
}

function startPeerLocalLoopback(rt, session, peer, onFailed = null) {
  if (!peer?.localPort || session.localProbe || session.failed || isEstablished(session) || typeof WebSocket !== 'function') return;
  if (!peer.certVerified || rt.entry.revokedNodeIds?.includes(peer.nodeId)) return;
  const connId = crypto.randomUUID();
  let ws;
  try {
    ws = new WebSocket(
      `ws://127.0.0.1:${peer.localPort}/ws/connect-v3-local` +
      `?scopeId=${encodeURIComponent(rt.entry.scopeId)}` +
      `&nodeId=${encodeURIComponent(rt.entry.nodeId)}` +
      `&connectionId=${encodeURIComponent(connId)}`,
    );
  } catch { onFailed?.(); return; }
  ws.binaryType = 'arraybuffer';
  const dc = wrapLoopbackSocket(ws);
  const authReassembler = new ConnectFrameReassembler();
  const localState = {
    rt, connectionId: connId, session, localOnly: true, ws, dc,
    path: 'direct', statsResolved: true, hostPair: false, verifying: false, won: false,
  };
  session.localProbe = localState;

  let failedNotified = false;
  const notifyFailed = () => {
    if (failedNotified || localState.won) return;
    failedNotified = true;
    onFailed?.();
  };

  const abandonProbe = () => {
    clearTimeout(localState.connectTimer);
    if (session.localProbe === localState) session.localProbe = null;
    if (!localState.won) {
      try { ws.close(); } catch {}
      notifyFailed();
    }
  };

  localState.connectTimer = setTimeout(abandonProbe, 1200);
  ws.onerror = abandonProbe;
  dc.onclose = () => {
    clearTimeout(localState.connectTimer);
    if (session.localProbe === localState) session.localProbe = null;
    if (session.standing === localState) { dropStanding(session); return; }
    if (localState.won && session.signal === localState) {
      scheduleSessionReconnect(session, false);
      return;
    }
    notifyFailed();
  };

  const preCrypto = (async () => {
    try {
      const metaRaw = rt.entry.metaKeyB64 ? cryptoV3.fromB64u(rt.entry.metaKeyB64, 64) : null;
      const [ecdh, scopePqPsk] = await Promise.all([
        globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']),
        metaRaw ? cryptoV3.deriveScopePqPsk(metaRaw, origin, rt.entry.scopeId) : Promise.resolve(null),
      ]);
      metaRaw?.fill(0);
      const ecdhPubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdh.publicKey));
      return { ecdh, ecdhPubRaw, scopePqPsk };
    } catch { return null; }
  })();

  dc.onmessage = async evt => {
    let scopePqPsk = null;
    try {
      if (typeof evt.data === 'string') return;
      const rawBuf = new Uint8Array(evt.data);
      const completed = authReassembler.push(rawBuf);
      if (!completed) return;
      const env = JSON.parse(decoder.decode(completed.payload));
      if (env.type !== 'authChallenge') return;
      if (activeSession !== session || session.failed || isEstablished(session) || localState.verifying) {
        abandonProbe();
        return;
      }
      localState.verifying = true;

      const tbBytes = cryptoV3.fromB64u(env.data, 16384);
      const sig = cryptoV3.fromB64u(env.signature, 128);
      const peerPubBytes = cryptoV3.fromB64u(peer.nodePub, 128);
      const pre = await preCrypto;
      if (pre?.scopePqPsk) {
        scopePqPsk = pre.scopePqPsk;
      } else {
        const metaRaw = cryptoV3.fromB64u(rt.entry.metaKeyB64, 64);
        scopePqPsk = await cryptoV3.deriveScopePqPsk(metaRaw, origin, rt.entry.scopeId);
        metaRaw.fill(0);
      }
      const [sigOk, macOk] = await Promise.all([
        cryptoV3.verifyDomain(peerPubBytes, 'tlbx-link/v3/responder|', tbBytes, sig),
        typeof env.mac === 'string' && cryptoV3.verifyPqMac(scopePqPsk, 'tlbx-link/v3/pq-responder|', tbBytes, cryptoV3.fromB64u(env.mac, 64)),
      ]);
      const tb = JSON.parse(decoder.decode(tbBytes));
      const validBinding = tb.scopeId === rt.entry.scopeId
        && tb.connectionId === connId
        && tb.initiatorFingerprint === `loopback:initiator:${connId}`
        && tb.responderFingerprint === `loopback:responder:${connId}`;
      if (!sigOk || !macOk || !validBinding) {
        scopePqPsk.fill(0);
        abandonProbe();
        return;
      }

      const ecdh = pre?.ecdh || await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const ecdhPubRaw = pre?.ecdhPubRaw || new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdh.publicKey));
      let mlKemShared = null;
      let negotiatedKem = 'P-256';
      const taObj = {
        initiatorEcdhPub: cryptoV3.b64u(ecdhPubRaw),
        nonce: cryptoV3.b64u(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      };
      if (tb.responderMlKemAlg === cryptoV3.ML_KEM_1024_ALG && typeof tb.responderMlKemPub === 'string') {
        peer.pqKem = cryptoV3.ML_KEM_1024_ALG;
        if (await cryptoV3.detectMlKem1024Support()) {
          const peerKemPub = cryptoV3.fromB64u(tb.responderMlKemPub, 4096);
          const kem = await cryptoV3.encapsulateMlKem1024(peerKemPub);
          taObj.mlKemAlg = cryptoV3.ML_KEM_1024_ALG;
          taObj.mlKemCiphertext = cryptoV3.b64u(kem.ciphertext);
          mlKemShared = kem.sharedKey;
          negotiatedKem = 'ML-KEM-1024+P-256';
        }
      }
      peer.negotiatedKem = negotiatedKem;
      const taBytes = cryptoV3.utf8(JSON.stringify(taObj));
      const combined = cryptoV3.concat(tbBytes, taBytes);
      let proofSig, proofMac, ciphers;
      try {
        [proofSig, proofMac, ciphers] = await Promise.all([
          cryptoV3.signDomain(rt.entry.nodePriv, 'tlbx-link/v3/initiator|', combined),
          cryptoV3.signPqMac(scopePqPsk, 'tlbx-link/v3/pq-initiator|', combined),
          cryptoV3.deriveV3ChannelCiphers(ecdh.privateKey, cryptoV3.fromB64u(tb.responderEcdhPub, 128), scopePqPsk, tbBytes, taBytes, mlKemShared),
        ]);
      } finally {
        mlKemShared?.fill(0);
        scopePqPsk.fill(0);
        scopePqPsk = null;
      }

      await session.prepared;
      if (activeSession !== session || session.failed || isEstablished(session) || !session.bridge || ws.readyState !== WebSocket.OPEN) {
        abandonProbe();
        return;
      }

      // Same-machine loopback won the race: promote it and retire any in-flight WebRTC attempt.
      clearTimeout(localState.connectTimer);
      if (session.webrtcDelayTimer) { clearTimeout(session.webrtcDelayTimer); session.webrtcDelayTimer = null; }
      localState.won = true;
      if (session.localProbe === localState) session.localProbe = null;
      const prevWebRtc = session.signal;
      session.signal = localState;
      if (prevWebRtc && prevWebRtc !== localState) closePeer(prevWebRtc);

      connectionTiming('webrtc-connected');
      connectionTiming('channel-open');
      console.info('[v3] selected ICE path:', peer.name, `loopback/tcp <-> 127.0.0.1:${peer.localPort}`);

      const tunnel = {
        dc, bulk: null, ciphers, path: 'direct', kem: negotiatedKem, probeTimeout: 1200,
        details: {
          source: '127.0.0.1',
          target: `127.0.0.1:${peer.localPort}`,
          sourceType: 'host',
          targetType: 'host',
          protocol: 'tcp',
          dtlsState: 'connected',
          tlsVersion: 'E2EE',
          cipher: 'AES-256-GCM',
          signaling: 'connected',
        },
      };
      session.bridge.attachTunnel(tunnel);

      const proofPayload = cryptoV3.utf8(JSON.stringify({
        type: 'authProof', data: cryptoV3.b64u(taBytes),
        signature: cryptoV3.b64u(proofSig), mac: cryptoV3.b64u(proofMac), binaryFrames: true,
        ...session.bridge.resumeOffer(),
      }));
      for (const frame of encodeConnectFrames(1, proofPayload)) dc.send(frame);
      connectionTiming('proof-sent');
    } catch {
      scopePqPsk?.fill(0);
      abandonProbe();
    }
  };
}

async function startPeerWebRtc(rt, msg) {
  const session = activeSession;
  const peer = rt.peers.get(msg.peerNodeId);
  if (!peer?.certVerified || rt.entry.revokedNodeIds?.includes(peer.nodeId)) {
    closeSignal(rt, msg.connectionId);
    failSession(session, 'Could not verify this computer.');
    return;
  }
  connectionTiming('peer-connect');
  const replyMs = Date.now() - session.startedAt;
  rt.replyTimeout = Math.min(3000, Math.max(600, 6 * replyMs));
  const hostRelay = msg.relayOnly === true || session.hostRelay;
  const pc = new RTCPeerConnection({ iceServers: msg.iceServers || [], iceTransportPolicy: msg.relayOnly ? 'relay' : 'all' });
  const dc = pc.createDataChannel('tlbx', { ordered: true });
  dc.binaryType = 'arraybuffer';
  const bulk = pc.createDataChannel('tlbx-bulk', { ordered: true });
  bulk.binaryType = 'arraybuffer';
  const authReassembler = new ConnectFrameReassembler();
  const sigState = session.signal = {
    rt, connectionId: msg.connectionId, session, hostRelay, pc, dc,
    offerSent: false, localCandidates: [], remoteCandidates: [], deferredRemote: [],
    preferredRemote: normalizeIceAddress(session.directHint?.remoteAddress),
  };

  armConnectWatchdog(session, rt, hostRelay);

  const handleDisconnect = () => {
    if (session.standing === sigState) { dropStanding(session); return; }
    if (session.signal !== sigState) return;
    scheduleSessionReconnect(session, !hostRelay && !!session.requestId);
  };

  // Prioritize the last winning remote IP and defer unroutable link-local/APIPA
  // remote host candidates so multi-NIC hosts (WSL/Hyper-V/VMware/fe80::) connect
  // on the real LAN/STUN pair immediately instead of pacing through dead adapters.
  sigState.flushRemoteCandidates = () => {
    clearTimeout(sigState.remoteFlushTimer);
    sigState.remoteFlushTimer = null;
    sigState.preferredRemote = null;
    if (pc.connectionState === 'connected' || ['failed', 'closed'].includes(pc.connectionState)) {
      sigState.deferredRemote.length = 0;
      return;
    }
    const batch = sigState.deferredRemote.splice(0);
    // Feed routable candidates before link-local/APIPA fallbacks.
    batch.sort((a, b) => Number(a.unroutable) - Number(b.unroutable));
    for (const item of batch) {
      if (pc.remoteDescription) pc.addIceCandidate(item.cand).catch(() => {});
      else if (sigState.remoteCandidates.length < 128) sigState.remoteCandidates.push(item.cand);
    }
  };
  sigState.addRemoteCandidate = cand => {
    const info = parseIceCandidateInfo(cand.candidate);
    const isHost = info?.type === 'host';
    const unroutable = isHost && isUnroutableHostIp(info?.ip);
    const preferredRemote = sigState.preferredRemote;
    if (preferredRemote && isHost) {
      if (info?.ip === preferredRemote) {
        sigState.remoteFlushTimer ??= setTimeout(sigState.flushRemoteCandidates, 220);
      } else if (sigState.deferredRemote.length < 128) {
        sigState.deferredRemote.push({ cand, unroutable });
        sigState.remoteFlushTimer ??= setTimeout(sigState.flushRemoteCandidates, 220);
        return;
      }
    } else if (unroutable && sigState.deferredRemote.length < 128) {
      sigState.deferredRemote.push({ cand, unroutable: true });
      sigState.remoteFlushTimer ??= setTimeout(sigState.flushRemoteCandidates, 300);
      return;
    }
    if (pc.remoteDescription) pc.addIceCandidate(cand).catch(() => {});
    else if (sigState.remoteCandidates.length < 128) sigState.remoteCandidates.push(cand);
  };

  // The host can check many adapter pairs. Give the last successful local
  // UDP priority a head start, using only newly gathered candidates. If that
  // priority is missing, release the entire batch almost immediately.
  // Sending the remaining adapters on the 'connected' event interferes
  // with the initial data-channel authentication on multi-adapter hosts.
  const deferred = [];
  let preferred = session.directHint?.priority;
  const signalCandidate = payload => {
    if (session.signal !== sigState || rt.ws.readyState !== WebSocket.OPEN) return;
    if (sigState.offerSent) rt.ws.send(JSON.stringify(payload));
    else if (sigState.localCandidates.length < 128) sigState.localCandidates.push(payload);
  };
  sigState.flushCandidates = () => {
    clearTimeout(sigState.candidateTimer);
    preferred = null;
    if (pc.connectionState === 'connected') {
      deferred.length = 0;
      return;
    }
    for (const payload of deferred.splice(0)) signalCandidate(payload);
  };
  pc.onicecandidate = ({ candidate }) => {
    if (session.signal !== sigState || !candidate) return;
    const payload = {
      type: 'candidate', connectionId: msg.connectionId,
      candidate: candidate.candidate, sdpMid: candidate.sdpMid, sdpMLineIndex: candidate.sdpMLineIndex,
    };
    const info = parseIceCandidateInfo(candidate.candidate);
    if (candidate.type === 'host' && isUnroutableHostIp(info?.ip)) {
      if (deferred.length < 128) {
        deferred.push(payload);
        sigState.candidateTimer ??= setTimeout(sigState.flushCandidates, 250);
      }
      return;
    }
    if (Number.isInteger(preferred) && candidate.type === 'host') {
      if (candidate.protocol === 'udp' && candidate.priority === preferred) {
        clearTimeout(sigState.candidateTimer);
        sigState.candidateTimer = setTimeout(sigState.flushCandidates, 650);
      } else if (deferred.length < 128) {
        deferred.push(payload);
        sigState.candidateTimer ??= setTimeout(sigState.flushCandidates, 25);
        return;
      }
    }
    signalCandidate(payload);
  };

  sigState.captureStats = () => {
    if (sigState.statsRequested || typeof pc.getStats !== 'function') return;
    sigState.statsRequested = true;
    void pc.getStats().then(stats => {
      for (const transport of stats.values()) {
        if (transport.type !== 'transport' || !transport.selectedCandidatePairId) continue;
        const pair = stats.get(transport.selectedCandidatePairId);
        if (!pair || session.signal !== sigState) return;
        const local = stats.get(pair.localCandidateId), remote = stats.get(pair.remoteCandidateId);
        if (local && remote) {
          sigState.path = local.candidateType === 'relay' || remote.candidateType === 'relay' ? 'relay' : 'direct';
        }
        sigState.hostPair = local?.protocol === 'udp' && remote?.protocol === 'udp'
          && local.candidateType !== 'relay' && remote.candidateType !== 'relay';
        if (sigState.hostPair && local.candidateType === 'host' && Number.isInteger(local.priority)) sigState.localPriority = local.priority;
        if (sigState.hostPair && remote?.address) {
          sigState.remoteAddress = normalizeIceAddress(remote.address);
          sigState.remoteType = remote.candidateType;
        }
        sigState.statsResolved = true;
        if (!session.needsReconnect) rememberPath(session);
        console.info('[v3] selected ICE path:', peer.name, `${local?.candidateType}/${local?.protocol} <-> ${remote?.candidateType}/${remote?.protocol} (${remote?.address || '?'})`);
        if (pair.currentRoundTripTime > 0) {
          session.probeTimeout = Math.min(1800, Math.max(900, Math.ceil(pair.currentRoundTripTime * 5000)));
        }
        return;
      }
      sigState.statsRequested = false;
    }).catch(() => { sigState.statsRequested = false; });
  };

  pc.onconnectionstatechange = () => {
    if (session.standing === sigState && ['failed', 'closed'].includes(pc.connectionState)) handleDisconnect();
    if (session.signal !== sigState) return;
    if (pc.connectionState === 'connected') {
      connectionTiming('webrtc-connected');
      clearTimeout(sigState.remoteFlushTimer);
      sigState.deferredRemote.length = 0;
      if (session.directHint && session.requestId) armConnectWatchdog(session, rt, hostRelay);
      sigState.captureStats();
    } else if (pc.connectionState === 'disconnected' && !session.needsReconnect) {
      session.bridge.probeHealth(session.probeTimeout);
    } else if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
      handleDisconnect();
    }
  };

  dc.onopen = () => { if (session.signal === sigState) connectionTiming('channel-open'); };
  dc.onclose = handleDisconnect;
  bulk.onclose = handleDisconnect;
  // Pre-generate ephemeral P-256 ECDH keypair and derive scopePqPsk in parallel with ICE
  // so authChallenge -> authProof completes immediately when the data channel opens.
  const preCrypto = (async () => {
    try {
      const metaRaw = rt.entry.metaKeyB64 ? cryptoV3.fromB64u(rt.entry.metaKeyB64, 64) : null;
      const [ecdh, scopePqPsk] = await Promise.all([
        globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']),
        metaRaw ? cryptoV3.deriveScopePqPsk(metaRaw, origin, rt.entry.scopeId) : Promise.resolve(null),
      ]);
      metaRaw?.fill(0);
      const ecdhPubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdh.publicKey));
      return { ecdh, ecdhPubRaw, scopePqPsk };
    } catch { return null; }
  })();
  dc.onmessage = async evt => {
    let scopePqPsk = null;
    try {
      const rawBuf = new Uint8Array(evt.data);
      const completed = authReassembler.push(rawBuf);
      if (!completed) return;
      const env = JSON.parse(decoder.decode(completed.payload));
      if (env.type !== 'authChallenge') return;
      if (session.signal !== sigState || sigState.verifying) return;
      sigState.verifying = true;

      const tbBytes = cryptoV3.fromB64u(env.data, 16384);
      const sig = cryptoV3.fromB64u(env.signature, 128);
      const peerPubBytes = cryptoV3.fromB64u(peer.nodePub, 128);
      const pre = await preCrypto;
      if (pre?.scopePqPsk) {
        scopePqPsk = pre.scopePqPsk;
      } else {
        const metaRaw = cryptoV3.fromB64u(rt.entry.metaKeyB64, 64);
        scopePqPsk = await cryptoV3.deriveScopePqPsk(metaRaw, origin, rt.entry.scopeId);
        metaRaw.fill(0);
      }
      const [sigOk, macOk] = await Promise.all([
        cryptoV3.verifyDomain(peerPubBytes, 'tlbx-link/v3/responder|', tbBytes, sig),
        typeof env.mac === 'string' && cryptoV3.verifyPqMac(scopePqPsk, 'tlbx-link/v3/pq-responder|', tbBytes, cryptoV3.fromB64u(env.mac, 64)),
      ]);
      if (session.signal !== sigState) { scopePqPsk.fill(0); return; }
      const tb = JSON.parse(decoder.decode(tbBytes));
      if (!sigOk || !macOk || tb.scopeId !== rt.entry.scopeId || tb.connectionId !== msg.connectionId) {
        scopePqPsk.fill(0);
        failSession(session, 'Peer cryptographic verification failed.');
        return;
      }
      const ecdh = pre?.ecdh || await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const ecdhPubRaw = pre?.ecdhPubRaw || new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdh.publicKey));
      let mlKemShared = null;
      let negotiatedKem = 'P-256';
      const taObj = {
        initiatorEcdhPub: cryptoV3.b64u(ecdhPubRaw),
        nonce: cryptoV3.b64u(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      };
      if (tb.responderMlKemAlg === cryptoV3.ML_KEM_1024_ALG && typeof tb.responderMlKemPub === 'string') {
        peer.pqKem = cryptoV3.ML_KEM_1024_ALG;
        if (await cryptoV3.detectMlKem1024Support()) {
          const peerKemPub = cryptoV3.fromB64u(tb.responderMlKemPub, 4096);
          const kem = await cryptoV3.encapsulateMlKem1024(peerKemPub);
          taObj.mlKemAlg = cryptoV3.ML_KEM_1024_ALG;
          taObj.mlKemCiphertext = cryptoV3.b64u(kem.ciphertext);
          mlKemShared = kem.sharedKey;
          negotiatedKem = 'ML-KEM-1024+P-256';
        }
      }
      peer.negotiatedKem = negotiatedKem;
      const taBytes = cryptoV3.utf8(JSON.stringify(taObj));
      const combined = cryptoV3.concat(tbBytes, taBytes);
      let proofSig;
      let proofMac;
      let ciphers;
      try {
        [proofSig, proofMac, ciphers] = await Promise.all([
          cryptoV3.signDomain(rt.entry.nodePriv, 'tlbx-link/v3/initiator|', combined),
          cryptoV3.signPqMac(scopePqPsk, 'tlbx-link/v3/pq-initiator|', combined),
          cryptoV3.deriveV3ChannelCiphers(ecdh.privateKey, cryptoV3.fromB64u(tb.responderEcdhPub, 128), scopePqPsk, tbBytes, taBytes, mlKemShared),
        ]);
      } finally {
        mlKemShared?.fill(0);
        scopePqPsk.fill(0);
        scopePqPsk = null;
      }

      await session.prepared;
      if (session.signal !== sigState || !session.bridge) return;
      const tunnel = { dc, bulk, ciphers, path: sigState.path ?? 'unknown', kem: negotiatedKem, probeTimeout: session.probeTimeout };
      session.bridge.attachTunnel(tunnel);

      const proofPayload = cryptoV3.utf8(JSON.stringify({
        type: 'authProof', data: cryptoV3.b64u(taBytes),
        signature: cryptoV3.b64u(proofSig), mac: cryptoV3.b64u(proofMac), binaryFrames: true,
        ...session.bridge.resumeOffer(),
      }));
      for (const frame of encodeConnectFrames(1, proofPayload)) dc.send(frame);
      connectionTiming('proof-sent');
    } catch {
      scopePqPsk?.fill(0);
      handleDisconnect();
    }
  };

  const offer = await pc.createOffer();
  if (session.signal !== sigState) return;
  await pc.setLocalDescription(offer);
  if (session.signal !== sigState) return;
  rt.ws.send(JSON.stringify({ type: 'offer', connectionId: msg.connectionId, sdp: offer.sdp }));
  connectionTiming('offer-sent');
  sigState.offerSent = true;
  for (const cand of sigState.localCandidates.splice(0)) {
    if (rt.ws?.readyState === WebSocket.OPEN) rt.ws.send(JSON.stringify(cand));
  }
}

async function handlePeerSignal(rt, msg) {
  const entry = [activeSession?.signal, activeSession?.standing].find(x => x?.rt === rt && x.connectionId === msg.connectionId);
  if (!entry) return;
  try {
    if (msg.type === 'answer') {
      connectionTiming('answer');
      const { sdp: cleanSdp, candidates: inlineCandidates } = splitSdpCandidates(msg.sdp);
      await entry.pc.setRemoteDescription({ type: 'answer', sdp: cleanSdp });
      for (const cand of entry.remoteCandidates.splice(0)) {
        try { await entry.pc.addIceCandidate(cand); } catch {}
      }
      for (const cand of inlineCandidates) {
        if (entry.addRemoteCandidate) entry.addRemoteCandidate(cand);
        else { try { await entry.pc.addIceCandidate(cand); } catch {} }
      }
    } else if (msg.type === 'candidate' && typeof msg.candidate === 'string') {
      const cand = { candidate: msg.candidate, sdpMid: msg.sdpMid ?? '0', sdpMLineIndex: msg.sdpMLineIndex ?? 0 };
      if (entry.addRemoteCandidate) {
        entry.addRemoteCandidate(cand);
      } else if (entry.pc.remoteDescription) {
        try { await entry.pc.addIceCandidate(cand); } catch {}
      } else if (entry.remoteCandidates.length < 128) {
        entry.remoteCandidates.push(cand);
      }
    } else if (entry === entry.session.standing) {
      if (msg.type === 'close') dropStanding(entry.session);
    } else if (msg.type === 'close' || (msg.type === 'state' && ['failed', 'closed', 'authentication-timeout'].includes(msg.state))) {
      scheduleSessionReconnect(entry.session, msg.type === 'state' && !entry.hostRelay && !!entry.session.requestId);
    }
  } catch {
    if (entry.session.signal === entry) scheduleSessionReconnect(entry.session, !entry.hostRelay);
  }
}

// --- Events ---
$('btn-new-scope').onclick = openCreateScopeModal;
$('btn-join-scope-open').onclick = openJoinScopeModal;
$('btn-security-settings').onclick = openSecuritySettingsModal;
$('btn-cancel-connect').onclick = event => { event.preventDefault(); showOverview(); };
$('btn-badge-overview').onclick = () => showOverview();
$('btn-idle-unlock').onclick = async () => {
  const pkMeta = securityV3.getSavedPasskeyMeta();
  if (pkMeta) {
    try {
      await securityV3.verifyUserPresenceWithPasskey(pkMeta.credentialId);
    } catch { return; }
  }
  idleController?.unlock();
  $('idle-lock-overlay').classList.add('hidden');
};
window.addEventListener('pagehide', () => {
  for (const rt of scopeRuntimes.values()) {
    if (rt.entry.temporary) void endTemporarySession(rt.entry.scopeId, { useKeepalive: true });
  }
});
window.addEventListener('online', () => handleForegroundResume('online'));
window.addEventListener('tlbx-network-changed', () => handleForegroundResume('network'));
let networkType = navigator.connection?.type;
navigator.connection?.addEventListener('change', () => {
  // The event also reports mere bandwidth estimates. Only another carrier invalidates the path.
  const changed = navigator.connection.type !== networkType;
  networkType = navigator.connection.type;
  handleForegroundResume(changed ? 'network' : 'focus');
});
document.addEventListener('resume', () => handleForegroundResume('resume'));
window.addEventListener('focus', () => handleForegroundResume('focus'));
window.addEventListener('pageshow', () => handleForegroundResume('pageshow'));
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    hiddenAt = Date.now();
  } else if (document.visibilityState === 'visible') {
    handleForegroundResume('visible');
  }
});
if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', syncWorkspaceViewport);
  window.visualViewport.addEventListener('scroll', syncWorkspaceViewport);
}
window.addEventListener('resize', syncWorkspaceViewport);
syncWorkspaceViewport();
$('modal-close').onclick = closeModal;
$('modal').addEventListener('click', e => { if (e.target === $('modal')) closeModal(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeModal(); $('sec-popover').classList.add('hidden'); } });
$('btn-sec-info').onclick = () => $('sec-popover').classList.toggle('hidden');

$('scopes-root').addEventListener('click', async evt => {
  const target = evt.target.closest('[data-action]');
  if (!target || !target.dataset.action) return;
  evt.stopPropagation();
  const { action, scope, node } = target.dataset;
  if (action === 'clear-courier') {
    securityV3.clearCourierInvite();
    securityV3.clearCourierTarget();
    renderOverview();
    return;
  }
  if (action === 'approve-device') {
    await openApproveDeviceModal();
    return;
  }
  const rt = scopeRuntimes.get(scope);
  if (!rt) return;

  if (action === 'open-recovery-kit') {
    openRecoveryKitModal(scope);
    return;
  }
  if (action === 'end-temp') {
    await endTemporarySession(scope);
    return;
  }
  if (action === 'approve-device') {
    await openApproveDeviceModal();
    return;
  }

  if (action === 'pair-computer' || action === 'pair-device') {
    await openUnifiedPairModal(scope, action === 'pair-computer' ? 'box' : 'browser');
  } else if (action === 'unlock-admin') {
    openUnlockAdminModal(scope, rt.entry.scopeName);
  } else if (action === 'remove-scope') {
    const scopeSafe = escapeHtml(rt.entry.scopeName);
    openConfirmModal({
      title: `Remove "${rt.entry.scopeName}" from this browser?`,
      summary: `This only removes <strong>${scopeSafe}</strong> from <strong>this browser</strong>.`,
      bullets: [
        'Deletes the locally stored access keys for this scope on this browser.',
        'Your <strong>tlbx Hosts</strong> and other authorized <strong>Browsers &amp; Apps</strong> are not affected and stay connected.',
        'You can re-add this browser later via <strong>+ Add Browser / App</strong> from another Admin browser or by restoring your Recovery Kit.',
      ],
      warning: rt.entry.adminPriv
        ? '<strong>Admin role warning:</strong> This browser currently holds the Admin key. Make sure your <strong>Recovery Kit</strong> (<code>tlbx-s3-...</code>) is safely backed up first — without it, you cannot add or revoke hosts/browsers later.'
        : null,
      confirmLabel: 'Remove from This Browser',
      onConfirm: () => removeScopeFromBrowser(scope),
    });
  } else if (action === 'revoke-node') {
    const peer = rt.peers.get(node);
    const isHost = peer?.kind === 'box';
    const rawName = peer ? ((peer.name === 'Browser' || peer.name.startsWith('Browser ·')) && peer.lastUserAgent ? peer.lastUserAgent : peer.name) : node.slice(0, 8);
    const labelSafe = escapeHtml(rawName);
    const scopeSafe = escapeHtml(rt.entry.scopeName);
    if (isHost) {
      const hostMeta = [peer?.os, peer?.online ? 'currently online' : 'currently offline'].filter(Boolean).join(', ');
      openConfirmModal({
        title: `Revoke tlbx Host "${rawName}"?`,
        summary: `Permanently disconnect <strong>${labelSafe}</strong>${hostMeta ? ` (${escapeHtml(hostMeta)})` : ''} from <strong>${scopeSafe}</strong>?`,
        bullets: [
          'Remote access to this tlbx instance via tlbx Link stops immediately.',
          'Running terminals and processes on the host itself keep running locally.',
          'Its current credentials are invalidated permanently — to connect it again later, pair it via <strong>+ Add tlbx Host</strong>.',
        ],
        confirmLabel: 'Revoke tlbx Host',
        onConfirm: () => revokePeerNode(scope, node),
      });
    } else {
      const clientDetails = [peer?.lastLocation, peer?.lastIp].filter(Boolean).join(' · ');
      openConfirmModal({
        title: `${peer?.temporary ? 'End session' : 'Revoke Browser / App'} "${rawName}"?`,
        summary: `Immediately block <strong>${labelSafe}</strong>${clientDetails ? ` (${escapeHtml(clientDetails)})` : ''} from accessing <strong>${scopeSafe}</strong>?`,
        bullets: [
          'Active remote connections from this browser or app are terminated immediately.',
          'Its saved keys can no longer connect to any tlbx Host in this scope.',
          'To grant access again later, re-authorize it via <strong>+ Add Browser / App</strong>.',
        ],
        confirmLabel: peer?.temporary ? 'End Session' : 'Revoke Browser / App',
        onConfirm: () => revokePeerNode(scope, node),
      });
    }
  } else if (action === 'connect-box') {
    requestPeerTunnel(scope, node);
  }
});

window.addEventListener('popstate', () => {
  const target = parseDeepLink(window.location.pathname);
  if (!target) {
    showOverview({ updateHistory: false });
  } else {
    showOverview({ updateHistory: false });
    deepLinkTarget = target;
    deepLinkConnecting = false;
    setPageTitle(target.raw || target.boxSlug);
    showConnecting();
    tryResolveDeepLink();
  }
});

(async function boot() {
  pendingPairingLink = parsePairingDeepLink(window.location.pathname, window.location.hash);
  pendingCourierLink = pendingPairingLink ? null : parseCourierDeepLink(window.location.pathname, window.location.hash);
  deepLinkTarget = (pendingPairingLink || pendingCourierLink) ? null : parseDeepLink(window.location.pathname);
  if (deepLinkTarget) {
    setPageTitle(deepLinkTarget.raw || deepLinkTarget.boxSlug);
    showConnecting();
  } else {
    showOverview({ updateHistory: false });
  }
  // Start premounting workspace and opening the signaling socket in parallel with IndexedDB
  // whenever a cached deep-link hint is available.
  const dlHint = deepLinkTarget ? getDeepLinkHint(deepLinkTarget) : null;
  let earlyConnectTemplate = null;
  let speculativeWs = null;
  if (dlHint && !activeSession) {
    const requestId = crypto.randomUUID();
    const hintPeer = { nodeId: dlHint.nodeId, name: dlHint.name || deepLinkTarget.raw || deepLinkTarget.boxSlug };
    const directHint = recentDirectPath({ scopeId: dlHint.scopeId, peerNodeId: dlHint.nodeId });
    deepLinkConnecting = true;
    activeSession = {
      scopeId: dlHint.scopeId,
      peerNodeId: dlHint.nodeId,
      bridge: null,
      standing: null,
      loaded: false,
      needsReconnect: true,
      retryAttempt: 0,
      retryTimer: null,
      connectWatchdog: null,
      probeTimeout: 900,
      startedAt: Date.now(),
      requestId,
      hostRelay: false,
      directHint,
    };
    connectionTiming('selection');
    setPageTitle(hintPeer.name);
    const opening = activeSession;
    opening.prepared = prepareWorkspace(opening, hintPeer)
      .then(() => { if (activeSession === opening) opening.bridge?.premount(); })
      .catch(() => failSession(opening, 'Could not open workspace. Please retry.'));
    earlyConnectTemplate = { scopeId: dlHint.scopeId, targetNodeId: dlHint.nodeId, requestId, directOnly: Boolean(directHint) };
    try {
      speculativeWs = new WebSocket(origin.replace(/^http/, 'ws') + '/ws/v3/node');
    } catch { speculativeWs = null; }
  }
  const scopes = await store.listScopes();
  let consumedSpeculative = false;
  for (const entry of scopes) {
    const matchesEarly = earlyConnectTemplate && earlyConnectTemplate.scopeId === entry.scopeId;
    const earlyConnect = matchesEarly
      ? { targetNodeId: earlyConnectTemplate.targetNodeId, requestId: earlyConnectTemplate.requestId, directOnly: earlyConnectTemplate.directOnly }
      : null;
    const wsToReuse = matchesEarly && !consumedSpeculative ? speculativeWs : null;
    if (wsToReuse) consumedSpeculative = true;
    connectScopeSocket(entry, 0, earlyConnect, wsToReuse);
  }
  if (speculativeWs && !consumedSpeculative) {
    try { speculativeWs.close(); } catch {}
  }
  if (earlyConnectTemplate && !consumedSpeculative && activeSession?.scopeId === earlyConnectTemplate.scopeId) {
    endSession(activeSession);
    activeSession = null;
    deepLinkConnecting = false;
  }
  void Promise.all(scopes.map(entry => ensureScopeFingerprint(entry))).then(() => renderOverview());
  idleController = securityV3.createIdleController({
    isTemporary: hasAnyTemporaryScope,
    isActive: () => scopeRuntimes.size > 0,
    canLock: () => Boolean(securityV3.getSavedPasskeyMeta()),
    onWorkspaceLock: () => {
      if (!securityV3.getSavedPasskeyMeta()) return;
      $('idle-lock-overlay').classList.remove('hidden');
    },
  });
  renderOverview();
  tryResolveDeepLink();
  if ('serviceWorker' in navigator) {
    const swTimer = setTimeout(() => { navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' }).catch(() => {}); }, 1200);
    swTimer.unref?.();
  }
  if (pendingPairingLink) {
    const { code, expectedPubHash } = pendingPairingLink;
    pendingPairingLink = null;
    try { history.replaceState({}, '', '/'); } catch {}
    void openApproveDeviceModal(code, expectedPubHash);
  } else if (pendingCourierLink) {
    const { code, secretB64 } = pendingCourierLink;
    pendingCourierLink = null;
    try { history.replaceState({}, '', '/'); } catch {}
    void handleCourierPickupLink(code, secretB64);
  }
})().catch(() => {
  showConnecting();
  $('connect-status').textContent = 'Could not open saved access. Check browser storage and retry.';
});

import './install.js?v=44';
import { connectionTiming } from './timings.js?v=44';
import { WorkspaceConnection, toBase64, decodeHttpBody, formatIceTelemetry } from './rtc.js?v=44';
import { importLinkKey, fetchVaultDevices, credentialFor, readKeyInput } from './keys.js?v=44';
import { listVaults, loadPreferredDevice, saveVault, updateVaultDevices, markAccessUsed, removeVault } from './key-store.js?v=44';
import { trackWorkspaceViewport } from './viewport.js?v=44';
import { requestedLink, deviceLink, resolveLink } from './links.js?v=44';
function httpTimeout(body, slack = 0) { return 60000 + Math.ceil((body?.byteLength || 0) / 65536) * 1000 + slack; }
const $ = selector => document.querySelector(selector);
const TRANSPORT_BIAS_KEY = 'tlbx-link-transport-bias';
const DIRECT_FIRST_TIMEOUT_MS = 6000;
const TRANSPORT_BIASES = new Set(['direct-first', 'balanced', 'relay-only']);
const TRANSPORT_HINTS = {
  'direct-first': 'Versucht bis zu 6 Sekunden lang eine direkte STUN-Verbindung und nutzt TURN erst bei Fehlschlag.',
  balanced: 'Prüft Direktverbindung und TURN-Relay parallel für schnelleren Aufbau.',
  'relay-only': 'Erzwingt den Verbindungsaufbau ausschließlich über das TURN-Relay.',
};
function readTransportBias() {
  try {
    const stored = localStorage.getItem(TRANSPORT_BIAS_KEY);
    return TRANSPORT_BIASES.has(stored) ? stored : 'direct-first';
  } catch { return 'direct-first'; }
}
function saveTransportBias(value) {
  const normalized = TRANSPORT_BIASES.has(value) ? value : 'direct-first';
  try { localStorage.setItem(TRANSPORT_BIAS_KEY, normalized); } catch {}
  return normalized;
}
function effectiveTransportBias() {
  return new URLSearchParams(location.search).get('transport') === 'relay' ? 'relay-only' : readTransportBias();
}
function renderTransportBias() {
  const select = $('#transport-bias'), hint = $('#transport-bias-hint');
  if (!select) return;
  const value = readTransportBias();
  if (select.value !== value) select.value = value;
  if (hint) text(hint, TRANSPORT_HINTS[value] || TRANSPORT_HINTS['direct-first']);
}
trackWorkspaceViewport($('#workspace'));
let tabDeviceId;
let vaults = [], savedEntries = [], preferredDeviceId, savedRevision = 0, lastVaultCheck = 0;
const presence = new Map();
let presenceRefresh;
let linkOpening = document.documentElement.classList.contains('link-opening'), linkLaunch;
let credential, addingDevice = false, selectingDeviceId, authGeneration = 0, authQueue = Promise.resolve();
function serializeAuth(operation, signal) {
  const run = () => { signal?.throwIfAborted(); return navigator.locks?.request ? navigator.locks.request('tlbx-connect-auth', { signal }, operation) : operation(); };
  const result = authQueue.then(run); authQueue = result.catch(() => {}); return result;
}
let account, csrf, devices = [], devicesOwner, active, currentDevice, brokerPort, brokerFrame, refreshTimer, workspaceTimer;
const authChannel = 'BroadcastChannel' in window ? new BroadcastChannel('tlbx-connect-account') : null;
let lastAccountCheck = 0;
const browserInstance = crypto.randomUUID();
let workspaceConnectionId, workspaceEpoch = 0, workspaceLoaded = false, reconnectTimer, reconnectAttempt = null, reconnectFailures = 0, recoveryEnabled = false, hostRestartUntil = 0, iceTelemetry = [];
const HOST_RESTART_GRACE_MS = 180000;
const NON_RETRYABLE_ERROR_CODES = new Set(['invalid_request', 'device_not_found', 'device_not_in_family']);
const IMMEDIATE_ERROR_CODES = new Set([
  ...NON_RETRYABLE_ERROR_CODES,
  'device_offline', 'connection_limit', 'connection_device_limit', 'connection_owner_limit',
  'connection_service_limit', 'connection_pending_limit', 'relay_unavailable',
]);
function sendIceTelemetry(entry) {
  if (!entry) return;
  iceTelemetry = [...iceTelemetry.slice(-2), entry];
  void api('/api/telemetry/ice', { bias: effectiveTransportBias(), ...entry }, 'POST', AbortSignal.timeout(5000)).catch(() => {});
}
const show = (selector, visible) => { $(selector).hidden = !visible; };
function text(element, value) { if (element.textContent !== value) element.textContent = value; }
function notice(message, error = false) { $('#notice').textContent = message; $('#notice').classList.toggle('error', error); show('#notice', true); $('#notice').scrollIntoView({ block: 'nearest' }); }
async function api(path, body, method = 'POST', signal = AbortSignal.timeout(10000)) {
  const response = await fetch(path, { method: body === undefined && method === 'POST' ? 'GET' : method, credentials: 'same-origin', signal, headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF': csrf } : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  if (!response.ok) {
    let problem; try { problem = await response.json(); } catch {}
    const errors = { invalid_request: 'Der Link-Schlüssel ist ungültig.', device_not_found: 'Dieser Rechner ist mit deinem Link-Schlüssel nicht registriert.', device_offline: 'Der Rechner ist gerade nicht mit dem Link-Dienst verbunden.', connection_limit: 'Für diesen Rechner oder Zugang sind bereits alle Link-Verbindungen belegt.', connection_device_limit: 'Dieser Rechner hat bereits acht offene Link-Verbindungen.', connection_owner_limit: 'Dieser Zugang hat bereits acht offene Link-Verbindungen über alle Rechner hinweg.', connection_service_limit: 'Der Link-Dienst hat sein Verbindungsmaximum erreicht.', connection_pending_limit: 'Zu viele Link-Verbindungen werden gerade aufgebaut.', relay_unavailable: 'Der Relay-Dienst ist für diesen Aufbau nicht verfügbar.', invalid_transport_mode: 'Ungültige Verbindungsart ausgewählt.' };
    const error = new Error(problem?.detail || problem?.message || errors[problem?.error] || (Array.isArray(problem?.errors) ? problem.errors.join(' ') : '') || problem?.title || (response.status === 401 ? 'Bitte melde dich erneut an.' : `Die Anfrage ist fehlgeschlagen (${response.status}).`));
    error.status = response.status; error.code = problem?.error; throw error;
  }
  return response.status === 204 ? {} : response.json();
}
async function guarded(button, operation) {
  if (button) button.disabled = true;
  show('#notice', false);
  try { await operation(); } catch (error) { notice(error.message, true); }
  finally { if (button) button.disabled = false; renderDevices(); }
}
function flattenVaultDevices(list) {
  const entries = [], seen = new Set();
  for (const item of list) {
    for (const device of item.devices || []) {
      if (seen.has(device.deviceId)) continue;
      seen.add(device.deviceId);
      entries.push({ ...device, vaultToken: item.vaultToken });
    }
  }
  return entries;
}
async function refreshSavedAccess(generation = authGeneration) {
  const revision = ++savedRevision;
  const [nextVaults, preferred] = await Promise.all([listVaults(), loadPreferredDevice()]);
  if (generation !== authGeneration || revision !== savedRevision) return;
  const oldTokens = vaults.map(v => v.vaultToken).sort().join(',');
  const newTokens = nextVaults.map(v => v.vaultToken).sort().join(',');
  if (oldTokens !== newTokens) lastVaultCheck = 0;
  vaults = nextVaults; savedEntries = flattenVaultDevices(nextVaults); preferredDeviceId = preferred;
  for (const id of presence.keys()) if (!savedEntries.some(entry => entry.deviceId === id)) presence.delete(id);
  renderScreens();
}
function savedPresence(entry) { return presence.get(entry.deviceId) || null; }
function applyVaultDevices(devices, checkedAt = Date.now()) {
  for (const device of devices) presence.set(device.deviceId, { state: 'ready', online: device.online, linkSlug: device.linkSlug, checkedAt });
}
// Cookie-free vault requests return each saved key's encrypted records and online state.
async function refreshPresence(force = false, allowHidden = false) {
  if (!vaults.length || active || addingDevice || selectingDeviceId || ((document.hidden || linkOpening) && !allowHidden)) return;
  if (presenceRefresh) { await presenceRefresh; return; }
  if (!force && Date.now() - lastVaultCheck < 25000) return;
  const snapshot = vaults.slice();
  const snapshotKey = snapshot.map(v => v.vaultToken).sort().join(',');
  for (const entry of savedEntries) if (!savedPresence(entry)) presence.set(entry.deviceId, { state: 'checking' });
  renderDevices();
  presenceRefresh = (async () => {
    const checkedAt = Date.now();
    const results = await Promise.all(snapshot.map(async item => {
      try { return { item, devices: await fetchVaultDevices(item, AbortSignal.timeout(10000)) }; }
      catch { return { item, error: true }; }
    }));
    if (vaults.map(v => v.vaultToken).sort().join(',') !== snapshotKey) return;
    for (const result of results) {
      if (result.error) {
        for (const device of result.item.devices || []) presence.set(device.deviceId, { ...savedPresence(device), state: 'error' });
        continue;
      }
      await updateVaultDevices(result.item.vaultToken, result.devices).catch(() => {});
      applyVaultDevices(result.devices, checkedAt);
    }
    const nextVaults = await listVaults().catch(() => undefined);
    if (vaults.map(v => v.vaultToken).sort().join(',') !== snapshotKey) return;
    if (nextVaults) { vaults = nextVaults; savedEntries = flattenVaultDevices(nextVaults); }
    for (const id of presence.keys()) if (!savedEntries.some(entry => entry.deviceId === id)) presence.delete(id);
    lastVaultCheck = checkedAt;
    renderScreens();
  })();
  try { await presenceRefresh; } finally { presenceRefresh = null; }
}
function renderScreens() {
  const selected = savedEntries.find(entry => entry.deviceId === tabDeviceId);
  document.title = selected ? `tlbx Link · ${selected.name}` : 'tlbx Link';
  $('#auth-title').textContent = vaults.length ? 'Link-Schlüssel hinzufügen' : 'Link-Schlüssel einfügen';
  show('#auth', addingDevice || vaults.length === 0);
  show('#devices', !addingDevice && vaults.length > 0);
  show('#import-back', vaults.length > 0);
  show('#no-devices', vaults.length > 0 && savedEntries.length === 0);
  show('#logout', !!credential || !!active || !!account?.authenticated);
  $('#account-label').textContent = selected ? selected.name : '';
  renderDevices(); scheduleRefresh(); void refreshPresence().catch(() => {});
}
function renderDevices() {
  const list = $('#device-list'), existing = new Map([...list.children].map(row => [row.dataset.deviceId, row]));
  const current = tabDeviceId;
  const selected = savedEntries.find(entry => entry.deviceId === current);
  if (selected && (active || selectingDeviceId)) setLinkPath('/' + deviceLink(selected, savedEntries, presence), true);
  savedEntries.forEach((entry, index) => {
    const statusValue = savedPresence(entry);
    const known = statusValue?.state === 'ready' && Date.now() - statusValue.checkedAt < 60000;
    const online = known && statusValue.online === true;
    const busy = selectingDeviceId === entry.deviceId;
    let row = existing.get(entry.deviceId);
    if (!row) {
      row = document.createElement('article'); row.dataset.deviceId = entry.deviceId;
      row.innerHTML = '<svg class="device-icon" viewBox="0 0 42 36" aria-hidden="true"><rect x="3" y="2" width="36" height="25" rx="2"/><path d="M21 27v6m-9 0h18"/></svg><div class="device-content"><h2 class="device-name"></h2><div class="device-state"><span class="dot"></span><span class="device-status"></span></div><a class="device-link"></a></div><div class="device-actions"><button class="open" data-action="open">Verbinden →</button><button class="quiet forget" data-action="forget">Schlüssel entfernen</button></div>';
    }
    existing.delete(entry.deviceId);
    row.className = `device${online ? ' online' : ''}${current === entry.deviceId ? ' current' : ''}${busy ? ' switching' : ''}`;
    row.setAttribute('aria-busy', String(busy));
    text(row.querySelector('.device-name'), entry.name);
    const link = row.querySelector('.device-link');
    link.setAttribute('href', '/' + deviceLink(entry, savedEntries, presence));
    text(link, location.host + link.getAttribute('href'));
    link.setAttribute('aria-label', `${entry.name}: Direktlink öffnen`);
    const status = busy ? 'Zugang wird geöffnet …' : known ? online ? 'Online' : 'Offline' : statusValue?.state === 'invalid' ? 'Zugang nicht mehr gültig' : statusValue?.state === 'error' ? 'Status nicht verfügbar' : 'Status wird geprüft …';
    text(row.querySelector('.device-status'), status + (!busy && current === entry.deviceId ? ' · Ausgewählt' : !current && preferredDeviceId === entry.deviceId ? ' · Zuletzt verwendet' : ''));
    const open = row.querySelector('.open'); open.disabled = busy || (known && !online);
    text(open, busy ? 'Verbinde …' : current === entry.deviceId ? 'Öffnen →' : 'Verbinden →');
    const forget = row.querySelector('.forget'); forget.setAttribute('aria-label', `${entry.name}: Link-Schlüssel aus diesem Browser entfernen`);
    if (list.children[index] !== row) list.insertBefore(row, list.children[index] || null);
  });
  for (const row of existing.values()) row.remove();
  show('#empty', !!current && presence.get(current)?.state === 'invalid');
}
function scheduleRefresh() {
  clearInterval(refreshTimer);
  if (!savedEntries.length || addingDevice || selectingDeviceId || active) return;
  refreshTimer = setInterval(() => { void refreshPresence(true).catch(() => {}); }, 30000);
}
async function loadAccount(generation = authGeneration) {
  const next = await api('/api/account/me'); if (generation !== authGeneration) return;
  account = next; csrf = next.csrfToken;
  renderScreens();
  if (tabDeviceId) await loadDevices(generation);
  scheduleRefresh();
}
async function loadDevices(generation = authGeneration) {
  if (generation !== authGeneration || !tabDeviceId) return;
  const expected = tabDeviceId;
  const cookie = await api('/api/account/me');
  if (generation !== authGeneration) return;
  account = cookie; csrf = cookie.csrfToken;
  if (!cookie.authenticated || cookie.deviceId !== expected) { devicesOwner = null; renderDevices(); return; }
  const response = await api('/api/devices');
  const next = await api('/api/account/me');
  if (generation !== authGeneration) return;
  account = next; csrf = next.csrfToken;
  if (!next.authenticated || next.deviceId !== expected) {
    devicesOwner = null; renderDevices(); return;
  }
  const received = Array.isArray(response) ? response : response.devices;
  // A response from a cookie switched in another tab must never become this
  // computer's offline status or connection target.
  if (!Array.isArray(received) || received.some(device => device.id !== expected)) return;
  devices = received; devicesOwner = expected;
  const entry = savedEntries.find(value => value.deviceId === expected), device = received.find(value => value.id === expected);
  if (entry) presence.set(expected, { checkedAt: Date.now(), state: device ? 'ready' : 'invalid', online: !!device && (device.online ?? device.isOnline) === true, linkSlug: device?.linkSlug ?? presence.get(expected)?.linkSlug });
  renderDevices();
}
async function revokeBrowserSession() {
  const state = await api('/api/account/me'); csrf = state.csrfToken;
  if (state.authenticated) {
    try { await api('/api/account/logout', {}); }
    catch (error) { const next = await api('/api/account/me'); if (next.authenticated) throw error; }
  }
}
async function authenticateAccess(imported, generation, recover = false, signal) {
  await serializeAuth(async () => {
    signal?.throwIfAborted();
    if (generation !== authGeneration) return;
    const [currentVaults, existingSession] = await Promise.all([listVaults(), api('/api/account/me', undefined, 'GET', signal)]);
    if (generation !== authGeneration) return;
    const ownerVault = currentVaults.find(v => v.vaultToken === imported.vaultToken);
    if (!ownerVault || !ownerVault.devices.some(entry => entry.deviceId === imported.data.deviceId))
      throw new Error('Dieser Rechner ist mit den gespeicherten Link-Schlüsseln nicht mehr verfügbar.');
    let selected = existingSession;
    csrf = selected.csrfToken;
    try {
      if (!selected.authenticated || selected.deviceId !== imported.data.deviceId) {
        selected = await api('/api/keys/authenticate', { deviceId: imported.data.deviceId, vaultToken: imported.vaultToken }, 'POST', signal);
      }
      // A valid login remains a legitimate family membership. A stale
      // UI intent must not revoke another tab's existing peer on that device.
      if (generation !== authGeneration) return;
      if (!await markAccessUsed(imported.vaultToken, imported.data.deviceId, selected.linkSlug ?? undefined)) throw new Error('Der gespeicherte Link-Schlüssel wurde geändert oder entfernt. Bitte füge ihn erneut ein.');
      if (generation !== authGeneration) return;
      // Login returns its committed identity and fresh CSRF token. An existing
      // session already supplied them above. Connection creation still validates
      // the current cookie, ownership and revocation under the server session gate.
      if (generation !== authGeneration) return;
      if (!selected.authenticated || selected.deviceId !== imported.data.deviceId)
        throw new Error('Der Browserzugang wurde in einem anderen Tab geändert. Öffne den Rechner erneut.');
      connectionTiming('login-ready');
      account = selected; csrf = selected.csrfToken;
      credential = imported; preferredDeviceId = imported.data.deviceId;
      if (selected.linkSlug) {
        presence.set(imported.data.deviceId, { ...presence.get(imported.data.deviceId), linkSlug: selected.linkSlug });
        const entry = savedEntries.find(value => value.deviceId === imported.data.deviceId);
        if (entry) setLinkPath('/' + deviceLink(entry, savedEntries, presence), true);
      }
      addingDevice = false;
      await connect({ id: imported.data.deviceId, name: imported.data.name }, recover, signal);
    } catch (error) {
      if (generation === authGeneration) throw error;
    }
  }, signal);
}
function beginSelection(deviceId) {
  connectionTiming('selection');
  tabDeviceId = deviceId;
  const entry = savedEntries.find(value => value.deviceId === deviceId);
  if (entry) setLinkPath('/' + deviceLink(entry, savedEntries, presence));
  ++authGeneration; selectingDeviceId = deviceId; addingDevice = false;
  clearInterval(refreshTimer); closeWorkspace(); renderScreens(); return authGeneration;
}
async function selectStored(deviceId) {
  const generation = beginSelection(deviceId);
  try {
    await refreshSavedAccess(generation); if (generation !== authGeneration) return;
    const entry = savedEntries.find(value => value.deviceId === deviceId);
    const ownerVault = entry && vaults.find(v => v.vaultToken === entry.vaultToken);
    if (!entry || !ownerVault) throw new Error('Dieser Rechner ist mit den gespeicherten Link-Schlüsseln nicht verfügbar.');
    const restored = credentialFor(ownerVault, entry); if (generation !== authGeneration) return;
    await authenticateAccess(restored, generation);
  } catch (error) { if (generation === authGeneration) throw error; }
  finally { if (generation === authGeneration) { selectingDeviceId = null; renderScreens(); scheduleRefresh(); } }
}
function clearSensitiveUi() { credential = null; selectingDeviceId = null; addingDevice = false; $('#auth-form').reset(); }
async function logout(broadcast) {
  const generation = ++authGeneration;
  closeWorkspace(); clearSensitiveUi(); tabDeviceId = null; setLinkPath('/'); clearInterval(refreshTimer); renderScreens();
  if (broadcast) authChannel?.postMessage({ type: 'logout' });
  await serializeAuth(async () => {
    await revokeBrowserSession();
    await refreshSavedAccess(generation); if (generation === authGeneration) await loadAccount(generation);
  });
}
async function revokeVaultDeviceSessions(vaultToken, deviceIds) {
  let state = await api('/api/account/me'); csrf = state.csrfToken;
  if (!state.authenticated) return;
  if (deviceIds.includes(state.deviceId)) {
    for (const entry of savedEntries.filter(e => e.vaultToken !== vaultToken)) {
      try {
        await api('/api/keys/authenticate', { deviceId: entry.deviceId, vaultToken: entry.vaultToken });
        state = await api('/api/account/me'); csrf = state.csrfToken;
        if (state.authenticated && !deviceIds.includes(state.deviceId)) break;
      } catch {}
    }
  }
  for (const deviceId of deviceIds) {
    try { await api('/api/account/logout-device', { deviceId }); }
    catch (error) { if (error.status !== 404 || error.code !== 'device_not_in_family') throw error; }
  }
}
async function forgetVault(vaultToken, broadcast) {
  const affectedIds = vaultToken
    ? savedEntries.filter(e => e.vaultToken === vaultToken).map(e => e.deviceId)
    : savedEntries.map(e => e.deviceId);
  const affectsTab = !vaultToken || affectedIds.includes(tabDeviceId) || affectedIds.includes(selectingDeviceId) || affectedIds.includes(credential?.data.deviceId);
  if (affectsTab) {
    ++authGeneration; selectingDeviceId = null; clearInterval(refreshTimer);
    credential = null; closeWorkspace(); tabDeviceId = null; setLinkPath('/');
  }
  if (!vaultToken || affectedIds.includes(devicesOwner)) devicesOwner = null;
  for (const id of affectedIds) presence.delete(id);
  lastVaultCheck = 0;
  await serializeAuth(async () => {
    let revokeError;
    if (broadcast) {
      try {
        if (vaultToken) await revokeVaultDeviceSessions(vaultToken, affectedIds);
        else await revokeBrowserSession();
      } catch (error) { revokeError = error; }
      const tokensToRemove = vaultToken ? [vaultToken] : vaults.map(v => v.vaultToken);
      for (const token of tokensToRemove) await removeVault(token);
      authChannel?.postMessage({ type: 'forget', vaultToken: vaultToken || null });
    }
    const generation = authGeneration;
    await refreshSavedAccess(generation); if (generation === authGeneration) await loadAccount(generation);
    if (revokeError) throw new Error('Der Link-Schlüssel wurde hier entfernt. Die Serversitzung konnte nicht bestätigt abgemeldet werden.');
  });
}
$('#device-list').addEventListener('click', event => {
  const link = event.target.closest('a.device-link');
  if (link) {
    if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    void guarded(null, () => selectStored(link.closest('[data-device-id]').dataset.deviceId)); return;
  }
  const button = event.target.closest('button[data-action]'); if (!button || button.disabled) return;
  const deviceId = button.closest('[data-device-id]')?.dataset.deviceId; if (!deviceId) return;
  if (button.dataset.action === 'forget') {
    const entry = savedEntries.find(e => e.deviceId === deviceId);
    if (!entry) return;
    const siblings = savedEntries.filter(e => e.vaultToken === entry.vaultToken).map(e => `„${e.name}“`);
    const prompt = siblings.length > 1
      ? `Den Link-Schlüssel für ${siblings.join(', ')} aus diesem Browser entfernen? Andere gespeicherte Schlüssel bleiben erhalten.`
      : `Den Link-Schlüssel für ${siblings[0]} aus diesem Browser entfernen? Andere gespeicherte Schlüssel bleiben erhalten.`;
    if (!confirm(prompt)) return;
    void guarded(button, () => forgetVault(entry.vaultToken, true).then(() => notice('Der Link-Schlüssel wurde aus diesem Browser entfernt. Andere gespeicherte Schlüssel bleiben verfügbar.')));
    return;
  }
  void guarded(button, () => selectStored(deviceId));
});
$('#add-device').addEventListener('click', () => {
  ++authGeneration; selectingDeviceId = null; addingDevice = true;
  setLinkPath('/');
  clearInterval(refreshTimer); closeWorkspace(); renderScreens(); $('#access-text').focus();
});
$('#import-back').addEventListener('click', () => {
  ++authGeneration; selectingDeviceId = null; addingDevice = false;
  $('#auth-form').reset(); renderScreens(); scheduleRefresh();
});
$('#forget-vault').addEventListener('click', event => {
  if (!confirm('Alle gespeicherten Link-Schlüssel aus diesem Browser entfernen? Du brauchst sie danach erneut, um dich hier zu verbinden.')) return;
  void guarded(event.currentTarget, () => forgetVault(null, true).then(() => notice('Alle Link-Schlüssel wurden aus diesem Browser entfernt.')));
});
$('#auth-form').addEventListener('submit', event => { event.preventDefault(); void guarded($('#auth-submit'), async () => {
  const generation = ++authGeneration;
  try {
    const imported = await importLinkKey(readKeyInput($('#access-text'))); if (generation !== authGeneration) return;
    const devices = await fetchVaultDevices(imported, AbortSignal.timeout(10000)); if (generation !== authGeneration) return;
    await serializeAuth(async () => {
      if (generation !== authGeneration) return;
      await saveVault({ ...imported, devices });
      authChannel?.postMessage({ type: 'saved' });
      if (generation !== authGeneration) return;
      credential = null; tabDeviceId = null; devicesOwner = null; addingDevice = false;
      $('#auth-form').reset(); applyVaultDevices(devices); await refreshSavedAccess(generation);
      if (generation === authGeneration) notice(devices.length
        ? `Der Link-Schlüssel ist in diesem Browser gespeichert. ${devices.length === 1 ? 'Ein Rechner ist' : `${devices.length} Rechner sind`} darüber verfügbar.`
        : 'Der Link-Schlüssel ist gespeichert. Richte tlbx auf deinem Rechner lokal mit demselben Schlüssel ein; der Rechner erscheint dann hier.');
    });
  } catch (error) { if (generation === authGeneration) throw error; }
  finally { if (generation === authGeneration) { selectingDeviceId = null; renderScreens(); scheduleRefresh(); } }
}); });
$('#access-text').addEventListener('input', () => { ++authGeneration; selectingDeviceId = null; });
$('#refresh').addEventListener('click', event => { const generation = authGeneration; void guarded(event.currentTarget, () => serializeAuth(async () => { await refreshSavedAccess(generation); await loadAccount(generation); await refreshPresence(true); })); });
$('#logout').addEventListener('click', event => { void guarded(event.currentTarget, () => logout(true)); });
$('#transport-bias')?.addEventListener('change', event => { saveTransportBias(event.target.value); renderTransportBias(); });
window.addEventListener('storage', event => { if (event.key === TRANSPORT_BIAS_KEY || event.key === null) renderTransportBias(); });
renderTransportBias();
if (authChannel) authChannel.onmessage = event => {
  if (event.data?.type === 'logout') void logout(false).catch(error => notice(error.message, true));
  else if (event.data?.type === 'forget') void forgetVault(event.data.vaultToken || null, false).catch(error => notice(error.message, true));
  else if (event.data?.type === 'saved') { lastVaultCheck = 0; void refreshSavedAccess().catch(() => {}); }
};
async function checkAccountOnReturn() {
  if (linkOpening || addingDevice || selectingDeviceId || Date.now() - lastAccountCheck < 5000) return;
  lastAccountCheck = Date.now(); const generation = authGeneration;
  try {
    await serializeAuth(async () => {
      const next = await api('/api/account/me'); if (generation !== authGeneration) return;
      account = next; csrf = next.csrfToken;
      await refreshSavedAccess(generation); if (generation === authGeneration) { renderScreens(); if (!active) await loadDevices(generation); }
    });
  } catch {}
}
window.addEventListener('focus', () => { void checkAccountOnReturn(); });

function markHostRestarting() {
  if (!workspaceLoaded || !recoveryEnabled) return;
  hostRestartUntil = Math.max(hostRestartUntil, Date.now() + HOST_RESTART_GRACE_MS);
  show('#workspace-error', false);
}
function noteHostRestartRequest(method, path) {
  if (typeof path !== 'string') return;
  const normalizedMethod = typeof method === 'string' ? method.toUpperCase() : 'GET';
  if ((normalizedMethod === 'POST' && /^\/api\/(?:update\/apply|restart)(?:$|\?)/.test(path))
    || (normalizedMethod === 'GET' && /^\/api\/update\/progress(?:$|\?)/.test(path))) {
    markHostRestarting();
  }
}
function showWorkspaceError(error, { allowSilentRecovery = false } = {}) {
  const message = error?.message || 'Die Verbindung wurde unterbrochen.';
  const code = error?.code;
  if (NON_RETRYABLE_ERROR_CODES.has(code) || error?.retryable === false) recoveryEnabled = false;
  const hostRestarting = hostRestartUntil > Date.now();
  const silent = allowSilentRecovery
    && workspaceLoaded
    && recoveryEnabled
    && ((hostRestarting && (code === 'device_offline' || !IMMEDIATE_ERROR_CODES.has(code)))
      || (!IMMEDIATE_ERROR_CODES.has(code) && (document.hidden || reconnectFailures < 2)));
  text($('#workspace-error-text'), message + (recoveryEnabled ? ' Die Verbindung wird automatisch erneut versucht.' : ''));
  show('#workspace-loading', false);
  show('#workspace-error', !silent);
}
function scheduleReconnect(immediate = false) {
  if (!recoveryEnabled || !credential || !currentDevice || reconnectAttempt || (active && !active.closed)) return;
  if (document.hidden) { clearTimeout(reconnectTimer); reconnectTimer = null; return; }
  if (reconnectTimer && !immediate) return;
  clearTimeout(reconnectTimer);
  const epoch = workspaceEpoch;
  const maxBackoff = hostRestartUntil > Date.now() ? 2000 : 9000;
  const backoff = immediate ? 0 : Math.min(maxBackoff, 500 * 2 ** Math.min(Math.max(0, reconnectFailures - 1), 4));
  const delay = backoff * (0.9 + Math.random() * 0.2);
  reconnectTimer = setTimeout(() => { reconnectTimer = null; if (epoch === workspaceEpoch) void reconnectWorkspace(epoch); }, delay);
}
async function reconnectWorkspace(epoch) {
  if (epoch !== workspaceEpoch || !recoveryEnabled || reconnectAttempt || !credential || (active && !active.closed)) return;
  const attempt = { controller: new AbortController(), started: Date.now(), backgrounded: document.hidden }; reconnectAttempt = attempt;
  try { await authenticateAccess(credential, authGeneration, true, AbortSignal.any([attempt.controller.signal, AbortSignal.timeout(10000)])); }
  catch (error) {
    if (epoch !== workspaceEpoch || !recoveryEnabled || attempt.controller.signal.aborted) return;
    if (!document.hidden) reconnectFailures++;
    showWorkspaceError(error, { allowSilentRecovery: true });
  } finally {
    if (reconnectAttempt === attempt) reconnectAttempt = null;
    if (!active || active.closed) scheduleReconnect(attempt.controller.signal.aborted);
  }
}
function wakeConnection({ fromBackground = false } = {}) {
  if (document.hidden || !recoveryEnabled) return;
  if (fromBackground) reconnectFailures = 0;
  // Focus/visibility events are not evidence of transport failure. Keep an active
  // foreground handshake, but replace a stale attempt that was suspended in background.
  if (reconnectAttempt) {
    if (fromBackground && reconnectAttempt.backgrounded) reconnectAttempt.controller.abort();
    return;
  }
  if (!active || active.closed) {
    if (fromBackground && workspaceLoaded) show('#workspace-error', false);
    scheduleReconnect(true);
    return;
  }
  if (!active.authenticated) {
    if (fromBackground && active.backgrounded) active.fail(new Error('Verbindung wird nach Hintergrundpause neu aufgebaut.'));
    return;
  }
  if (!fromBackground && active.hasRecentActivity?.()) return;
  void active.probeHealth({ fast: fromBackground });
}
async function connect(device, recover = false, signal, attemptOptions = {}) {
  if (!credential) throw new Error('Bitte den Link-Schlüssel erneut einfügen.');
  const generation = authGeneration, imported = credential;
  if (!recover && !attemptOptions.preserveWorkspace) { closeWorkspace(); recoveryEnabled = true; reconnectFailures = 0; iceTelemetry = []; }
  else if (!attemptOptions.preserveWorkspace && (!recoveryEnabled || (active && !active.closed))) return;
  currentDevice = device; clearInterval(refreshTimer);
  const epoch = workspaceEpoch;
  const bias = effectiveTransportBias();
  const relayOnly = bias === 'relay-only';
  const directOnly = !relayOnly && bias === 'direct-first' && attemptOptions.allowTurnFallback !== true;
  let result;
  try { result = await api('/api/connections', { deviceId: device.id, relayOnly, directOnly, browserInstance }, 'POST', signal ? AbortSignal.any([signal, AbortSignal.timeout(20000)]) : AbortSignal.timeout(20000)); }
  catch (error) {
    if (generation === authGeneration && epoch === workspaceEpoch && recoveryEnabled && !signal?.aborted) {
      if (!recover) {
        if (!document.hidden && workspaceLoaded) reconnectFailures++;
        show('#portal', false); show('#workspace', true);
        showWorkspaceError(error, { allowSilentRecovery: attemptOptions.preserveWorkspace === true });
        scheduleReconnect();
      }
    }
    throw error;
  }
  if (generation !== authGeneration || credential !== imported || epoch !== workspaceEpoch || !recoveryEnabled) return;
  connectionTiming('connection-created');
  const connection = new WorkspaceConnection(result.connectionId, result.iceServers, relayOnly, credential, directOnly ? { directOnly: true, directTimeoutMs: DIRECT_FIRST_TIMEOUT_MS } : {}); active = connection;
  show('#portal', false); show('#workspace', true); show('#workspace-error', false); show('#workspace-loading', !workspaceLoaded);
  text($('#workspace-progress'), attemptOptions.allowTurnFallback ? 'Direktverbindung nicht möglich – verbinde über TURN-Notfall-Relay …' : 'Die Verbindung wird vorbereitet …');
  clearTimeout(workspaceTimer);
  workspaceTimer = setTimeout(() => {
    if (active === connection) connection.fail(new Error('Der Arbeitsplatz konnte nicht vollständig geladen werden. Öffne den Rechner erneut. Dein gespeicherter Link-Schlüssel bleibt erhalten.'));
  }, 75000);
  connection.addEventListener('progress', event => { if (active === connection) text($('#workspace-progress'), event.detail); });
  connection.addEventListener('path', () => { if (active === connection) publishWorkspaceState(); });
  connection.addEventListener('failure', event => {
    if (active !== connection) return;
    clearTimeout(workspaceTimer);
    if (directOnly && !connection.authenticated && event.detail?.directFallback === true && recoveryEnabled && generation === authGeneration && epoch === workspaceEpoch) {
      sendIceTelemetry(connection.telemetrySnapshot('direct-fallback'));
      active = null;
      show('#workspace-error', false); show('#workspace-loading', !workspaceLoaded);
      text($('#workspace-progress'), 'Direktverbindung nicht möglich – verbinde über TURN-Notfall-Relay …');
      void connect(device, false, undefined, { allowTurnFallback: true, preserveWorkspace: true }).catch(() => {});
      return;
    }
    if (!connection.authenticated) {
      sendIceTelemetry(connection.telemetrySnapshot('failed'));
      if (!document.hidden && workspaceLoaded) reconnectFailures++;
    } else {
      reconnectFailures = 0;
    }
    publishWorkspaceState();
    showWorkspaceError(event.detail, { allowSilentRecovery: true });
    brokerPort?.postMessage({ type: 'transport-closed', reason: event.detail.message });
    scheduleReconnect(connection.authenticated);
  });
  connection.addEventListener('ready', () => {
    if (active !== connection) return;
    reconnectFailures = 0;
    hostRestartUntil = 0;
    show('#workspace-error', false);
    void connection.sampleTelemetry().then(() => {
      if (active === connection) { sendIceTelemetry(connection.telemetrySnapshot(connection.path?.type || 'connected')); publishWorkspaceState(); }
    });
    connectWorkspace();
  });
  connection.addEventListener('message', event => {
    if (active !== connection || !brokerPort) return;
    const detail = event.detail;
    brokerPort.postMessage(detail, detail?.rawData instanceof ArrayBuffer ? [detail.rawData] : []);
  });
  // Prepare the workspace origin and service worker while ICE and the key proof
  // are running. Host HTTP stays gated on the authenticated ready event below.
  if (!brokerFrame) {
    workspaceConnectionId = connection.id;
    brokerFrame = document.createElement('iframe'); brokerFrame.title = `tlbx auf ${device.name}`;
    brokerFrame.allow = 'clipboard-read; clipboard-write; fullscreen; microphone; camera';
    brokerFrame.sandbox = 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-modals';
    const url = new URL('/workspace.html', account.workspaceOrigin); url.searchParams.set('connectionId', workspaceConnectionId); url.searchParams.set('deviceId', device.id);
    brokerFrame.src = url; $('#workspace-container').replaceChildren(brokerFrame);
  }
  try { await connection.start(); } catch (error) {
    if (active !== connection) return;
    connection.fail(error);
    if (active === connection) throw error;
  }
}
window.addEventListener('message', event => {
  if (!active || event.origin !== new URL(account.workspaceOrigin).origin || event.source !== brokerFrame?.contentWindow || event.data?.connectionId !== workspaceConnectionId) return;
  if (event.data.type === 'workspace-failed') { active.fail(new Error('Der Arbeitsplatz-Transport konnte nicht gestartet werden. Erlaube Website-Daten und Service Worker für lnk.tlbx.ai und seine Arbeitsplatz-Origin. Dein gespeicherter Link-Schlüssel bleibt erhalten.')); return; }
  if (event.data.type !== 'workspace-ready' || event.ports.length !== 1) return;
  connectionTiming('workspace-ready');
  brokerPort?.close(); brokerPort = event.ports[0]; const replyPort = brokerPort;
  replyPort.onmessage = async event => {
    if (brokerPort !== replyPort) return;
    const connection = active, message = event.data;
    if (message?.type === 'workspace-switch') { returnToDevices(); return; }
    if (message?.type === 'workspace-host-restarting') { markHostRestarting(); return; }
    if (!connection || connection.closed || !connection.authenticated) {
      if (message?.type === 'http') {
        noteHostRestartRequest(message.method, message.path);
        replyPort.postMessage({ type: 'http-error', id: message.id, message: 'Verbindung wird wiederhergestellt.' });
      }
      else if (message?.type === 'ws-open') replyPort.postMessage({ type: 'ws-close', id: message.id, code: 1006, reason: 'Verbindung wird wiederhergestellt.' });
      return;
    }
    if (message?.type === 'workspace-loaded') { workspaceLoaded = true; connectionTiming('workspace-loaded'); clearTimeout(workspaceTimer); show('#workspace-loading', false); show('#workspace-error', false); }
    else if (message?.type === 'workspace-failed') connection.fail(new Error('Der Arbeitsplatz konnte nicht geladen werden. Öffne den Rechner erneut. Dein gespeicherter Link-Schlüssel bleibt erhalten.'));
    else if (connection.closed) return;
    else if (message?.type === 'http') {
      try {
        noteHostRestartRequest(message.method, message.path);
        const useBinaryUpload = connection.binaryFrames && message.body instanceof ArrayBuffer && message.body.byteLength > 0;
        const response = await connection.request(
          { method: message.method, path: message.path, headers: message.headers, body: !useBinaryUpload && message.body ? toBase64(message.body) : undefined, surface: message.surface, previewRouteKey: message.previewRouteKey, acceptBodyEncoding: connection.bodyEncoding },
          httpTimeout(message.body),
          useBinaryUpload ? new Uint8Array(message.body) : null,
        );
        if (active !== connection || brokerPort !== replyPort) return;
        const body = await decodeHttpBody(response.rawBody !== undefined ? response.rawBody : response.body, response.bodyEncoding);
        if (active !== connection || brokerPort !== replyPort) return;
        const ownedBody = body.byteOffset === 0 && body.byteLength === body.buffer.byteLength ? body.buffer : body.slice().buffer;
        const { rawBody: _rawBody, ...meta } = response;
        replyPort.postMessage({ ...meta, id: message.id, body: ownedBody }, [ownedBody]);
      } catch (error) { if (active === connection && brokerPort === replyPort) replyPort.postMessage({ type: 'http-error', id: message.id, message: error.message }); }
    } else if (message?.type === 'ws-open') {
      try { await connection.send({ ...message, acceptBodyEncoding: connection.bodyEncoding }); } catch (error) { if (active === connection && brokerPort === replyPort) replyPort.postMessage({ type: 'ws-close', id: message.id, code: 1011, reason: error.message }); }
    } else if (message?.type === 'ws-data') {
      try {
        if (message.rawData instanceof ArrayBuffer) {
          const { rawData, ...meta } = message;
          if (connection.binaryFrames) await connection.send(meta, undefined, new Uint8Array(rawData));
          else await connection.send({ ...meta, data: toBase64(rawData) });
        } else {
          await connection.send(message);
        }
      } catch (error) { if (active === connection && brokerPort === replyPort) replyPort.postMessage({ type: 'ws-close', id: message.id, code: 1011, reason: error.message }); }
    } else if (message?.type === 'ws-close') {
      try { await connection.send(message); } catch (error) { if (active === connection && brokerPort === replyPort) replyPort.postMessage({ type: 'ws-close', id: message.id, code: 1011, reason: error.message }); }
    }
  };
  brokerPort.start();
  connectWorkspace();
});
function connectWorkspace() {
  if (active && !active.closed && active.authenticated && brokerPort)
    brokerPort.postMessage({ type: 'connected', workspace: workspaceState() });
}
function workspaceState() {
  const iceDiag = formatIceTelemetry(iceTelemetry);
  return {
    type: 'workspace-state', name: currentDevice?.name || '', path: active?.closed ? 'closed' : active?.path?.type || 'unknown', detailsAvailable: true,
    details: active?.closed ? { dtlsState: 'closed', verified: false, signaling: 'closed', ...(iceDiag ? { iceDiag } : {}) } : {
      ...active?.path?.details, signaling: active?.socket?.readyState === 1 ? 'connected' : 'unknown', ...(iceDiag ? { iceDiag } : {}),
    },
  };
}
function publishWorkspaceState() { brokerPort?.postMessage(workspaceState()); }
function closeWorkspace() {
  ++workspaceEpoch; workspaceLoaded = false; recoveryEnabled = false; hostRestartUntil = 0; reconnectAttempt?.controller.abort(); clearTimeout(reconnectTimer); reconnectTimer = null;
  clearTimeout(workspaceTimer); show('#workspace-loading', linkOpening); show('#workspace-error', false);
  active?.close(); active = null; brokerPort?.close(); brokerPort = null; brokerFrame = null; workspaceConnectionId = null;
  $('#workspace-container').replaceChildren(); show('#workspace', linkOpening); show('#portal', !linkOpening);
}
function setLinkPath(path, replace = false) {
  const target = path + location.search;
  if (location.pathname + location.search !== target || location.hash)
    history[replace ? 'replaceState' : 'pushState'](null, '', target);
}
function returnToDevices(updatePath = true) {
  linkLaunch = null; linkOpening = false; document.documentElement.classList.remove('link-opening');
  ++authGeneration; selectingDeviceId = null; tabDeviceId = null;
  closeWorkspace(); if (updatePath) setLinkPath('/'); renderScreens();
}
async function openLinkFromLocation() {
  const path = location.pathname, slug = requestedLink(path), generation = authGeneration;
  if (slug === null) { returnToDevices(false); return; }
  const launch = {}; linkLaunch = launch;
  linkOpening = true;
  show('#portal', false); show('#workspace', true); show('#workspace-error', false); show('#workspace-loading', true);
  try {
    let entry = resolveLink(slug, savedEntries, presence);
    if (!entry) {
      await refreshPresence(false, true);
      if (generation !== authGeneration || location.pathname !== path) return;
      entry = resolveLink(slug, savedEntries, presence);
    }
    if (!entry) throw new Error('Für diesen Direktlink ist hier kein eindeutiger Rechner verfügbar. Füge den passenden Link-Schlüssel ein oder wähle einen Rechner aus der Liste.');
    setLinkPath('/' + deviceLink(entry, savedEntries, presence), true);
    await selectStored(entry.deviceId);
  } finally {
    if (linkLaunch === launch) {
      linkOpening = false; document.documentElement.classList.remove('link-opening');
      if (!active && !recoveryEnabled) { show('#workspace', false); show('#portal', true); }
    }
  }
}
window.addEventListener('popstate', () => {
  returnToDevices(false);
  void guarded(null, openLinkFromLocation);
});
$('#workspace-return').addEventListener('click', () => returnToDevices());
$('#workspace-cancel').addEventListener('click', () => returnToDevices());
$('#workspace-retry').addEventListener('click', () => { if (active?.closed && credential) { reconnectFailures = 0; recoveryEnabled = true; show('#workspace-error', false); scheduleReconnect(true); } else void guarded(null, () => selectStored(tabDeviceId || currentDevice?.id)); });
window.addEventListener('pagehide', () => { if (active) closeWorkspace(); });
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (reconnectAttempt) reconnectAttempt.backgrounded = true;
    if (active && !active.authenticated) active.backgrounded = true;
    clearTimeout(reconnectTimer); reconnectTimer = null;
    return;
  }
  wakeConnection({ fromBackground: true }); void checkAccountOnReturn();
});
window.addEventListener('pageshow', () => wakeConnection({ fromBackground: true }));
// The online event can arrive before network requests can succeed.
window.addEventListener('online', () => setTimeout(() => wakeConnection(), 150));
window.addEventListener('focus', () => wakeConnection());
document.addEventListener('resume', () => wakeConnection({ fromBackground: true }));
if ('serviceWorker' in navigator) void navigator.serviceWorker.register('/sw.js').catch(() => {});

async function start() {
  const generation = authGeneration;
  await refreshSavedAccess(generation);
  if (generation === authGeneration && requestedLink(location.pathname) !== null) {
    void guarded(null, openLinkFromLocation);
    return;
  }
  void serializeAuth(() => loadAccount(generation)).catch(error => notice(error.message, true));
}
export const ready = start().catch(error => { returnToDevices(false); renderScreens(); notice(error.message, true); });

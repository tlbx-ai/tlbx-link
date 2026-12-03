// IndexedDB structured-clones each non-extractable HKDF CryptoKey; Link key text is never stored.
// Multiple Link keys (vaults) can coexist in one browser profile (e.g. work, home, business).
const DATABASE = 'tlbx-link';
const STORE = 'vault';
const CURRENT = 'current';
const LEGACY_SINGLE = 'vault';
const LEGACY_DATABASE = 'tlbx-connect-access';

async function open() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => { request.result.onversionchange = () => request.result.close(); resolve(request.result); };
    request.onerror = () => reject(new Error('Der Browser konnte den Link-Schlüssel nicht dauerhaft speichern. Prüfe die Website-Speichereinstellungen.'));
    request.onblocked = () => reject(new Error('Bitte schließe andere Link-Fenster und versuche es erneut.'));
  });
}

async function transaction(mode, operation) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    let value;
    tx.oncomplete = () => { db.close(); resolve(value); };
    tx.onabort = tx.onerror = () => { db.close(); reject(new Error('Die gespeicherten Link-Schlüssel konnten nicht aktualisiert werden.')); };
    try { operation(tx.objectStore(STORE), result => { value = result; }); }
    catch { tx.abort(); }
  });
}

function valid(vault) {
  return vault?.version === 2 && vault.root instanceof CryptoKey && typeof vault.vaultToken === 'string' ? vault : undefined;
}

function keyFor(vaultToken) { return 'k:' + vaultToken; }

export function listVaults() {
  return transaction('readonly', (store, result) => {
    const request = store.getAll();
    request.onsuccess = () => {
      const byToken = new Map();
      for (const item of request.result) {
        const vault = valid(item);
        if (vault) byToken.set(vault.vaultToken, vault);
      }
      result([...byToken.values()]);
    };
  });
}

export function loadPreferredDevice() {
  return transaction('readonly', (store, result) => {
    const request = store.get(CURRENT);
    request.onsuccess = () => result(typeof request.result?.deviceId === 'string' ? request.result.deviceId : undefined);
  });
}

export async function saveVault(vault) {
  await transaction('readwrite', store => {
    const entry = { version: 2, origin: vault.origin, root: vault.root, vaultToken: vault.vaultToken, devices: vault.devices || [] };
    store.put(entry, keyFor(vault.vaultToken));
    store.delete(LEGACY_SINGLE);
  });
  if (navigator.storage?.persist) void navigator.storage.persist().catch(() => {});
  try { indexedDB.deleteDatabase(LEGACY_DATABASE); } catch {}
}

/** Updates cached computer names/records for one saved vault without touching other vaults. */
export function updateVaultDevices(vaultToken, devices) {
  return transaction('readwrite', (store, result) => {
    const k = keyFor(vaultToken);
    const request = store.get(k);
    request.onsuccess = () => {
      const existing = valid(request.result);
      const finish = vault => {
        if (!vault || vault.vaultToken !== vaultToken) { result(false); return; }
        const slugs = new Map((vault.devices || []).map(device => [device.deviceId, device.linkSlug]));
        const next = { ...vault, devices: devices.map(({ deviceId, name, record, linkSlug }) => ({ deviceId, name, record, linkSlug: linkSlug ?? slugs.get(deviceId) ?? null })) };
        store.put(next, k);
        store.delete(LEGACY_SINGLE);
        result(true);
      };
      if (existing) { finish(existing); return; }
      const legacy = store.get(LEGACY_SINGLE);
      legacy.onsuccess = () => finish(valid(legacy.result));
    };
  });
}

export function markAccessUsed(vaultToken, deviceId, linkSlug) {
  return transaction('readwrite', (store, result) => {
    const k = keyFor(vaultToken);
    const request = store.get(k);
    request.onsuccess = () => {
      const existing = valid(request.result);
      const finish = vault => {
        if (!vault || vault.vaultToken !== vaultToken) { result(false); return; }
        const devices = (vault.devices || []).map(device => device.deviceId === deviceId && linkSlug !== undefined ? { ...device, linkSlug } : device);
        store.put({ ...vault, devices }, k);
        store.delete(LEGACY_SINGLE);
        store.put({ deviceId, vaultToken }, CURRENT);
        result(true);
      };
      if (existing) { finish(existing); return; }
      const legacy = store.get(LEGACY_SINGLE);
      legacy.onsuccess = () => finish(valid(legacy.result));
    };
  });
}

export function removeVault(vaultToken) {
  return transaction('readwrite', store => {
    store.delete(keyFor(vaultToken));
    const legacy = store.get(LEGACY_SINGLE);
    legacy.onsuccess = () => {
      if (valid(legacy.result)?.vaultToken === vaultToken) store.delete(LEGACY_SINGLE);
    };
    const current = store.get(CURRENT);
    current.onsuccess = () => {
      if (current.result?.vaultToken === vaultToken) store.delete(CURRENT);
    };
  });
}

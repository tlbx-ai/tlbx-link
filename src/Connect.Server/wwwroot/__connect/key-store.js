// IndexedDB structured-clones the non-extractable HKDF CryptoKey; the Link key text is never stored.
const DATABASE = 'tlbx-link';
const STORE = 'vault';
const VAULT = 'vault';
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
    tx.onabort = tx.onerror = () => { db.close(); reject(new Error('Der gespeicherte Link-Schlüssel konnte nicht aktualisiert werden.')); };
    try { operation(tx.objectStore(STORE), result => { value = result; }); }
    catch { tx.abort(); }
  });
}
function valid(vault) { return vault?.version === 2 && vault.root instanceof CryptoKey && typeof vault.vaultToken === 'string' ? vault : undefined; }
export function loadVault() {
  return transaction('readonly', (store, result) => { const request = store.get(VAULT); request.onsuccess = () => result(valid(request.result)); });
}
export async function saveVault(vault) {
  await transaction('readwrite', store => {
    store.put({ version: 2, origin: vault.origin, root: vault.root, vaultToken: vault.vaultToken, devices: vault.devices || [], current: vault.current }, VAULT);
  });
  if (navigator.storage?.persist) void navigator.storage.persist().catch(() => {});
  // v1 access keys are obsolete after the v2 cut; remove them from this profile.
  try { indexedDB.deleteDatabase(LEGACY_DATABASE); } catch {}
}
/** Updates cached computer names/records; only for the vault that fetched them. */
export function updateVaultDevices(vaultToken, devices) {
  return transaction('readwrite', (store, result) => {
    const request = store.get(VAULT);
    request.onsuccess = () => {
      const vault = valid(request.result);
      if (!vault || vault.vaultToken !== vaultToken) { result(false); return; }
      const slugs = new Map((vault.devices || []).map(device => [device.deviceId, device.linkSlug]));
      store.put({ ...vault, devices: devices.map(({ deviceId, name, record, linkSlug }) => ({ deviceId, name, record, linkSlug: linkSlug ?? slugs.get(deviceId) ?? null })) }, VAULT);
      result(true);
    };
  });
}
export function markAccessUsed(vaultToken, deviceId, linkSlug) {
  return transaction('readwrite', (store, result) => {
    const request = store.get(VAULT);
    request.onsuccess = () => {
      const vault = valid(request.result);
      if (!vault || vault.vaultToken !== vaultToken) { result(false); return; }
      const devices = (vault.devices || []).map(device => device.deviceId === deviceId && linkSlug !== undefined ? { ...device, linkSlug } : device);
      store.put({ ...vault, devices, current: deviceId }, VAULT);
      result(true);
    };
  });
}
export function removeVault() { return transaction('readwrite', store => { store.delete(VAULT); }); }

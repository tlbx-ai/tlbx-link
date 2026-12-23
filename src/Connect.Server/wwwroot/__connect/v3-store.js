// Multi-scope IndexedDB store for Link v3 browser profiles.
// Stores non-extractable P-256 ECDSA node keys and AES-GCM metadata keys per scope.
const DB_NAME = 'tlbx-link-v3';
const STORE_SCOPES = 'scopes';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_SCOPES)) {
        req.result.createObjectStore(STORE_SCOPES, { keyPath: 'scopeId' });
      }
    };
    req.onsuccess = () => {
      req.result.onversionchange = () => req.result.close();
      resolve(req.result);
    };
    req.onerror = () => reject(new Error('Could not open Link v3 browser key store.'));
  });
}

async function runTx(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_SCOPES, mode);
    let result;
    tx.oncomplete = () => { db.close(); resolve(result); };
    tx.onabort = tx.onerror = () => { db.close(); reject(new Error('Link v3 store transaction failed.')); };
    try { fn(tx.objectStore(STORE_SCOPES), v => { result = v; }); }
    catch (err) { tx.abort(); reject(err); }
  });
}

export function listScopes() {
  return runTx('readonly', (store, done) => {
    const req = store.getAll();
    req.onsuccess = () => done(req.result || []);
  });
}

export function getScope(scopeId) {
  return runTx('readonly', (store, done) => {
    const req = store.get(scopeId);
    req.onsuccess = () => done(req.result || null);
  });
}

export async function saveScope(scopeEntry) {
  await runTx('readwrite', store => {
    store.put(scopeEntry);
  });
  if (navigator.storage?.persist) void navigator.storage.persist().catch(() => {});
}

export async function removeScope(scopeId) {
  await runTx('readwrite', store => {
    store.delete(scopeId);
  });
}

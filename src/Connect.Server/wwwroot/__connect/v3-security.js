// tlbx Link v3 Pairing Crypto, Key Fingerprints, Passkey-PRF Vault, and Tiered Session Idle Controller.
// Uses standard Web Crypto & WebAuthn APIs only. Never invents cryptographic primitives.
import * as cryptoV3 from './v3-crypto.js';

const subtle = globalThis.crypto.subtle;
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const PRF_SALT_LABEL = 'tlbx-link/v3/passkey-prf-vault|';
const PASSKEY_META_KEY = 'tlbx-link-v3:passkey-meta';
const IDLE_PREF_KEY = 'tlbx-link-v3:idle-minutes';
const COURIER_INVITE_KEY = 'tlbx-link-v3:courier-invite';
const COURIER_TARGET_KEY = 'tlbx-link-v3:courier-target';

// --- Key Courier (Schlüssel-Wasserträger): tab-session-only zero-knowledge invite handoff ---
export async function deriveCourierAesKey(secretBytes, origin) {
  const baseKey = await subtle.importKey('raw', secretBytes, 'HKDF', false, ['deriveBits']);
  const bits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: cryptoV3.utf8(`tlbx-link/v3/courier|${origin}`) },
    baseKey,
    256,
  ));
  try {
    return await subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    bits.fill(0);
  }
}

export async function createCourierCiphertext(origin, payloadObj) {
  const secret = globalThis.crypto.getRandomValues(new Uint8Array(24));
  const key = await deriveCourierAesKey(secret, origin);
  const ciphertext = await cryptoV3.encryptOpaque(key, `tlbx-link/v3/courier|${origin}`, payloadObj);
  const secretB64 = cryptoV3.b64u(secret);
  secret.fill(0);
  return { secretB64, ciphertext };
}

export async function decryptCourierCiphertext(origin, secretB64, ciphertext) {
  const secret = cryptoV3.fromB64u(secretB64, 64);
  try {
    const key = await deriveCourierAesKey(secret, origin);
    return await cryptoV3.decryptOpaque(key, `tlbx-link/v3/courier|${origin}`, ciphertext);
  } finally {
    secret.fill(0);
  }
}

export function saveCourierInvite(item) {
  try { sessionStorage.setItem(COURIER_INVITE_KEY, JSON.stringify(item)); } catch {}
}

export function loadCourierInvite() {
  try {
    const raw = JSON.parse(sessionStorage.getItem(COURIER_INVITE_KEY) || 'null');
    if (!raw || (raw.expiresAt && raw.expiresAt <= Math.floor(Date.now() / 1000))) {
      sessionStorage.removeItem(COURIER_INVITE_KEY);
      return null;
    }
    return raw;
  } catch { return null; }
}

export function clearCourierInvite() {
  try { sessionStorage.removeItem(COURIER_INVITE_KEY); } catch {}
}

export function saveCourierTarget(target) {
  try { sessionStorage.setItem(COURIER_TARGET_KEY, JSON.stringify(target)); } catch {}
}

export function loadCourierTarget() {
  try {
    const raw = JSON.parse(sessionStorage.getItem(COURIER_TARGET_KEY) || 'null');
    if (!raw || (raw.expiresAt && raw.expiresAt <= Math.floor(Date.now() / 1000))) {
      sessionStorage.removeItem(COURIER_TARGET_KEY);
      return null;
    }
    return raw;
  } catch { return null; }
}

export function clearCourierTarget() {
  try { sessionStorage.removeItem(COURIER_TARGET_KEY); } catch {}
}

export function normalizePairingCode(raw) {
  const cleaned = String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (cleaned.length !== 8) return null;
  for (const ch of cleaned) {
    if (!CODE_ALPHABET.includes(ch)) return null;
  }
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
}

export function parsePairingInput(raw, currentOrigin) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  if (trimmed.toLowerCase().startsWith(cryptoV3.INVITE_PREFIX)) {
    return { kind: 'legacy-invite', token: trimmed };
  }
  if (trimmed.toLowerCase().startsWith(cryptoV3.RECOVERY_PREFIX)) {
    return { kind: 'recovery-kit', token: trimmed };
  }
  try {
    const url = new URL(trimmed);
    const match = url.pathname.match(/^\/p\/([A-Za-z0-9-]+)\/?$/);
    if (match) {
      const code = normalizePairingCode(match[1]);
      if (code) {
        const expectedHash = url.hash ? url.hash.slice(1).trim() : null;
        return {
          kind: 'pairing-url',
          code,
          expectedPubHash: expectedHash || null,
          originMismatch: currentOrigin && url.origin !== currentOrigin ? url.origin : null,
        };
      }
    }
  } catch { /* Not a URL */ }
  const code = normalizePairingCode(trimmed);
  if (code) return { kind: 'pairing-code', code, expectedPubHash: null, originMismatch: null };
  return null;
}

export async function generateEphemeralEcdh() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  const pubB64 = cryptoV3.b64u(pubRaw);
  const pubHash = cryptoV3.b64u((await cryptoV3.sha256(pubRaw)).subarray(0, 12));
  return { privateKey: pair.privateKey, pubRaw, pubB64, pubHash };
}

export async function verifyWaiterPubHash(waiterPubB64, expectedHash) {
  if (!expectedHash) return false;
  const pubRaw = cryptoV3.fromB64u(waiterPubB64, 128);
  const actual = cryptoV3.b64u((await cryptoV3.sha256(pubRaw)).subarray(0, 12));
  return actual === expectedHash;
}

export async function derivePairingAesKey(localPrivKey, peerPubB64, origin, code) {
  const peerPubRaw = cryptoV3.fromB64u(peerPubB64, 128);
  const peerPub = await subtle.importKey('raw', peerPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const sharedBits = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerPub }, localPrivKey, 256));
  const baseKey = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
  sharedBits.fill(0);
  const keyBits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: cryptoV3.utf8(`tlbx-link/v3/pair-key|${origin}|${code}`) },
    baseKey,
    256,
  ));
  try {
    return await subtle.importKey('raw', keyBits, 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    keyBits.fill(0);
  }
}

export async function computePairingSas(origin, code, waiterPubB64, approverPubB64) {
  const digest = await cryptoV3.sha256(cryptoV3.utf8(`tlbx-link/v3/pair-sas|${origin}|${code}|${waiterPubB64}|${approverPubB64}`));
  const num = ((digest[0] << 16) | (digest[1] << 8) | digest[2]) % 1000000;
  const digits = String(num).padStart(6, '0');
  return `${digits.slice(0, 3)} ${digits.slice(3)}`;
}

export async function computeShortFingerprint(pubB64OrBytes) {
  const bytes = typeof pubB64OrBytes === 'string' ? cryptoV3.fromB64u(pubB64OrBytes, 128) : pubB64OrBytes;
  const hash = await cryptoV3.sha256(bytes);
  const hex = cryptoV3.hex(hash.subarray(0, 6)).toUpperCase();
  return `${hex.slice(0, 4)} · ${hex.slice(4, 8)} · ${hex.slice(8, 12)}`;
}

export function renderIdenticonSvg(hexOrId, size = 36) {
  const clean = String(hexOrId || '000000000000').replace(/[^0-9a-fA-F]/g, '').padEnd(16, '0');
  const hue = parseInt(clean.slice(0, 2), 16) % 360;
  const fg = `hsl(${hue}, 72%, 62%)`;
  const bg = `hsl(${hue}, 32%, 14%)`;
  let rects = '';
  // Symmetric 5x5 grid (15 unique bits -> mirrored horizontally)
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 3; c++) {
      const idx = r * 3 + c;
      const nibble = parseInt(clean[idx % clean.length], 16);
      if ((nibble + idx) % 2 === 0) {
        rects += `<rect x="${c + 1}" y="${r + 1}" width="1" height="1" rx="0.2" fill="${fg}"/>`;
        if (c < 2) rects += `<rect x="${5 - c}" y="${r + 1}" width="1" height="1" rx="0.2" fill="${fg}"/>`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 7 7" aria-hidden="true"><rect width="7" height="7" rx="1.4" fill="${bg}"/>${rects}</svg>`;
}

export function detectDeviceName() {
  const ua = navigator.userAgent || '';
  let browser = 'Browser';
  if (/Edg\//.test(ua)) browser = 'Edge';
  else if (/Firefox\//.test(ua)) browser = 'Firefox';
  else if (/Chrome\//.test(ua) && !/Chromium/.test(ua)) browser = 'Chrome';
  else if (/Safari\//.test(ua)) browser = 'Safari';

  let os = 'Desktop';
  if (/iPhone/.test(ua)) os = 'iPhone';
  else if (/iPad/.test(ua)) os = 'iPad';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Windows/.test(ua)) os = 'Windows';
  else if (/Mac OS X|Macintosh/.test(ua)) os = 'macOS';
  else if (/Linux/.test(ua)) os = 'Linux';

  return `${browser} · ${os}`;
}

export async function isPrivateBrowsingLikely() {
  try {
    if (navigator.storage?.estimate) {
      const { quota } = await navigator.storage.estimate();
      // Chromium/Safari private windows expose a tight storage quota (< 500 MB)
      if (typeof quota === 'number' && quota > 0 && quota < 400 * 1024 * 1024) return true;
    }
  } catch { /* Ignore */ }
  return false;
}

// --- WebAuthn Passkey + PRF Zero-Knowledge Vault ---
export function isPasskeySupported() {
  return Boolean(globalThis.PublicKeyCredential && navigator.credentials?.create && navigator.credentials?.get);
}

export function getSavedPasskeyMeta() {
  try {
    return JSON.parse(localStorage.getItem(PASSKEY_META_KEY) || 'null');
  } catch { return null; }
}

export function clearSavedPasskeyMeta() {
  try { localStorage.removeItem(PASSKEY_META_KEY); } catch {}
}

async function deriveVaultKeysFromPrf(prfOutputBytes, origin) {
  const baseKey = await subtle.importKey('raw', prfOutputBytes, 'HKDF', false, ['deriveBits']);
  const encBits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: cryptoV3.utf8(`tlbx-link/v3/vault-enc|${origin}`) },
    baseKey,
    256,
  ));
  const vaultIdBits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: cryptoV3.utf8(`tlbx-link/v3/vault-id|${origin}`) },
    baseKey,
    128,
  ));
  const authSeedBits = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: cryptoV3.utf8(`tlbx-link/v3/vault-auth-seed|${origin}`) },
    baseKey,
    256,
  ));
  const encKey = await subtle.importKey('raw', encBits, 'AES-GCM', false, ['encrypt', 'decrypt']);
  encBits.fill(0);
  const vaultId = cryptoV3.hex(vaultIdBits);
  const authSeedB64 = cryptoV3.b64u(authSeedBits);
  authSeedBits.fill(0);
  return { vaultId, encKey, authSeedB64 };
}

export async function createPasskeyForVault(origin, displayName = 'tlbx Link Vault') {
  if (!isPasskeySupported()) throw new Error('Passkeys are not supported in this browser.');
  const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const userId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const prfSalt = await cryptoV3.sha256(cryptoV3.utf8(PRF_SALT_LABEL + origin));

  const cred = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'tlbx Link', id: window.location.hostname },
      user: { id: userId, name: displayName, displayName },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      timeout: 60000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  if (!cred) throw new Error('Passkey creation cancelled.');
  const ext = cred.getClientExtensionResults?.();
  if (!ext?.prf?.enabled) {
    throw new Error('This authenticator does not support the WebAuthn PRF extension required for zero-knowledge vault encryption.');
  }
  const credIdB64 = cryptoV3.b64u(new Uint8Array(cred.rawId));
  let prfBytes = ext.prf.results?.first ? new Uint8Array(ext.prf.results.first) : null;
  if (!prfBytes) {
    const assertion = await authenticatePasskeyForPrf(origin, credIdB64);
    prfBytes = assertion.prfBytes;
  }
  const derived = await deriveVaultKeysFromPrf(prfBytes, origin);
  prfBytes.fill(0);
  try {
    localStorage.setItem(PASSKEY_META_KEY, JSON.stringify({ credentialId: credIdB64, vaultId: derived.vaultId, createdAt: Date.now() }));
  } catch {}
  return { credentialId: credIdB64, ...derived };
}

export async function authenticatePasskeyForPrf(origin, optionalCredIdB64 = null) {
  if (!isPasskeySupported()) throw new Error('Passkeys are not supported in this browser.');
  const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = await cryptoV3.sha256(cryptoV3.utf8(PRF_SALT_LABEL + origin));
  const publicKey = {
    challenge,
    rpId: window.location.hostname,
    userVerification: 'required',
    timeout: 60000,
    extensions: { prf: { eval: { first: prfSalt } } },
  };
  if (optionalCredIdB64) {
    publicKey.allowCredentials = [{ type: 'public-key', id: cryptoV3.fromB64u(optionalCredIdB64, 512) }];
  }
  const cred = await navigator.credentials.get({ publicKey });
  if (!cred) throw new Error('Passkey sign-in cancelled.');
  const ext = cred.getClientExtensionResults?.();
  const first = ext?.prf?.results?.first;
  if (!first) {
    throw new Error('This passkey did not return a PRF secret. Use a PRF-capable passkey (iCloud Keychain, Google Password Manager, Windows Hello, or YubiKey).');
  }
  const prfBytes = new Uint8Array(first);
  const derived = await deriveVaultKeysFromPrf(prfBytes, origin);
  return { credentialId: cryptoV3.b64u(new Uint8Array(cred.rawId)), prfBytes, ...derived };
}

export async function verifyUserPresenceWithPasskey(optionalCredIdB64 = null) {
  if (!isPasskeySupported()) return false;
  const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const publicKey = {
    challenge,
    rpId: window.location.hostname,
    userVerification: 'required',
    timeout: 60000,
  };
  if (optionalCredIdB64) {
    publicKey.allowCredentials = [{ type: 'public-key', id: cryptoV3.fromB64u(optionalCredIdB64, 512) }];
  }
  const cred = await navigator.credentials.get({ publicKey });
  return Boolean(cred);
}

// --- Tiered Session Idle Detection ---
export function getIdleLockMinutes(isTemporary = false) {
  if (isTemporary) return 5;
  try {
    const raw = localStorage.getItem(IDLE_PREF_KEY);
    if (raw === null) return 30;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? n : 30;
  } catch { return 30; }
}

export function setIdleLockMinutes(minutes) {
  try { localStorage.setItem(IDLE_PREF_KEY, String(minutes)); } catch {}
}

export function createIdleController({
  onAdminCooldown,
  onWorkspaceLock,
  isTemporary = () => false,
  isActive = () => true,
  canLock = () => Boolean(getSavedPasskeyMeta()),
}) {
  let lastActivity = Date.now();
  let adminCooledDown = false;
  let workspaceLocked = false;
  const ADMIN_COOLDOWN_MS = 15 * 60 * 1000;

  const touch = () => {
    if (workspaceLocked) return;
    lastActivity = Date.now();
    adminCooledDown = false;
  };

  for (const evt of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    window.addEventListener(evt, touch, { passive: true });
  }

  const timer = setInterval(() => {
    if (!isActive() || workspaceLocked) return;
    const idleMs = Date.now() - lastActivity;
    if (!adminCooledDown && idleMs >= ADMIN_COOLDOWN_MS) {
      adminCooledDown = true;
      onAdminCooldown?.();
    }
    if (!canLock()) return;
    const lockMin = getIdleLockMinutes(isTemporary());
    if (lockMin > 0 && idleMs >= lockMin * 60 * 1000) {
      workspaceLocked = true;
      onWorkspaceLock?.();
    }
  }, 15000);
  timer.unref?.();

  return {
    touch,
    unlock() {
      workspaceLocked = false;
      adminCooledDown = false;
      lastActivity = Date.now();
    },
    isLocked: () => workspaceLocked,
    isAdminCooledDown: () => adminCooledDown,
    destroy() {
      clearInterval(timer);
      for (const evt of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
        window.removeEventListener(evt, touch);
      }
    },
  };
}

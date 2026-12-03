// tlbx Link v2 key hierarchy and tunnel cryptography (docs/PROTOCOL.md).
// Standard Web Crypto only: HKDF-SHA-256, HMAC-SHA-256 and AES-256-GCM.
const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const EMPTY = new Uint8Array(0);
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const KEY_PREFIX = 'tlbx-k2-';
export const TAG_SIZE = 16;

export function b64u(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let text = '';
  for (let offset = 0; offset < view.length; offset += 16384) text += String.fromCharCode(...view.subarray(offset, offset + 16384));
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function fromB64u(value, maximum = 16384) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > maximum) throw new Error('Ungültige Kodierung.');
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0));
  if (b64u(bytes) !== value) throw new Error('Ungültige Kodierung.');
  return bytes;
}
export function concat(...parts) {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}
const utf8 = value => encoder.encode(value);
async function sha256(bytes) { return new Uint8Array(await subtle.digest('SHA-256', bytes)); }

function base32(bytes) {
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { output += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) output += ALPHABET[(value << (5 - bits)) & 31];
  return output;
}
function fromBase32(text) {
  let bits = 0, value = 0;
  const output = [];
  for (const character of text) {
    const index = ALPHABET.indexOf(character);
    if (index < 0) throw new Error('Der Link-Schlüssel enthält ungültige Zeichen.');
    value = ((value << 5) | index) & 0xffff; bits += 5;
    if (bits >= 8) { output.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) throw new Error('Der Link-Schlüssel ist unvollständig.');
  return new Uint8Array(output);
}
async function checksum(root) { return (await sha256(concat(utf8('tlbx-link-key-v2'), root))).subarray(0, 2); }

/** Formats 32 random bytes as `tlbx-k2-XXXXX-...` (11 groups, checksum included). */
export async function formatRootKey(root) {
  if (!(root instanceof Uint8Array) || root.length !== 32) throw new Error('Ein Link-Schlüssel hat 32 Bytes.');
  return KEY_PREFIX + base32(concat(root, await checksum(root))).match(/.{1,5}/g).join('-');
}
/** Parses a pasted Link key. Whitespace, dashes and letter case are ignored after the prefix. */
export async function parseRootKey(text) {
  const value = String(text || '').trim();
  if (value.slice(0, KEY_PREFIX.length).toLowerCase() !== KEY_PREFIX) throw new Error('Bitte einen Link-Schlüssel im Format tlbx-k2-… einfügen.');
  const bytes = fromBase32(value.slice(KEY_PREFIX.length).replace(/[\s-]/g, '').toUpperCase());
  if (bytes.length !== 34) throw new Error('Der Link-Schlüssel hat nicht die erwartete Länge.');
  const root = bytes.slice(0, 32), expected = await checksum(root);
  if (expected[0] !== bytes[32] || expected[1] !== bytes[33]) throw new Error('Die Prüfsumme des Link-Schlüssels stimmt nicht. Bitte prüfe die Eingabe.');
  return root;
}

/** The returned HKDF key is non-extractable and can be stored in IndexedDB. */
export function importRoot(bytes) { return subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits']); }
async function hkdf(key, info, salt = EMPTY, length = 32) {
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) }, key, length * 8));
}
export function isDeviceId(value) { return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value); }
function checkScope(origin, deviceId) {
  if (typeof origin !== 'string' || new URL(origin).origin !== origin) throw new Error('Ungültige Link-Adresse.');
  if (deviceId !== undefined && !isDeviceId(deviceId)) throw new Error('Ungültige Rechnerkennung.');
}

export async function vaultToken(root, origin) {
  checkScope(origin);
  return b64u(await hkdf(root, `tlbx-link/v2/vault|${origin}`));
}

function recordAad(origin, deviceId) { return utf8(`tlbx-link/v2/record|${origin}|${deviceId}`); }
async function recordKey(root, origin, deviceId, usage) {
  checkScope(origin, deviceId);
  const bytes = await hkdf(root, `tlbx-link/v2/record|${origin}|${deviceId}`);
  try { return await subtle.importKey('raw', bytes, 'AES-GCM', false, [usage]); } finally { bytes.fill(0); }
}
export async function encryptRecord(root, origin, deviceId, value, iv = globalThis.crypto.getRandomValues(new Uint8Array(12))) {
  const key = await recordKey(root, origin, deviceId, 'encrypt');
  const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: recordAad(origin, deviceId) }, key, utf8(JSON.stringify(value))));
  return b64u(concat(iv, sealed));
}
export async function decryptRecord(root, origin, deviceId, record) {
  const bytes = fromB64u(record, 4096);
  if (bytes.length < 12 + TAG_SIZE + 2) throw new Error('Ungültiger Rechnereintrag.');
  const key = await recordKey(root, origin, deviceId, 'decrypt');
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: recordAad(origin, deviceId) }, key, bytes.subarray(12));
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
  if (typeof value?.name !== 'string' || value.name.length < 1 || value.name.length > 100) throw new Error('Ungültiger Rechnereintrag.');
  return value;
}

/** Per-device pre-shared key for the peer handshake. Only this device and the root holder can derive it. */
export async function peerSecret(root, origin, deviceId) {
  checkScope(origin, deviceId);
  const bytes = await hkdf(root, `tlbx-link/v2/tunnel|${origin}|${deviceId}`);
  try {
    const [mac, base] = await Promise.all([
      subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
      subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits']),
    ]);
    return { mac, base };
  } finally { bytes.fill(0); }
}
export async function verifyHostProof(secret, transcript, signature) {
  return subtle.verify('HMAC', secret.mac, signature, concat(utf8('tlbx-link/v2/host|'), transcript));
}
export async function hostProof(secret, transcript) {
  return new Uint8Array(await subtle.sign('HMAC', secret.mac, concat(utf8('tlbx-link/v2/host|'), transcript)));
}
export async function browserProof(secret, transcript, browserNonce) {
  return new Uint8Array(await subtle.sign('HMAC', secret.mac, concat(utf8('tlbx-link/v2/browser|'), transcript, browserNonce)));
}

/** AES-256-GCM per DataChannel direction with an implicit 64-bit message counter. */
export class FrameCipher {
  constructor(key) { this.key = key; this.counter = 0n; }
  nextIv() {
    if (this.counter >= 0xffffffffffffffffn) throw new Error('Der Datenkanal hat sein Nachrichtenlimit erreicht.');
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, this.counter++, false);
    return iv;
  }
  // The counter is assigned synchronously, so call order defines wire order.
  async seal(frame) { const iv = this.nextIv(); return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, this.key, frame)); }
  async open(frame) {
    const iv = this.nextIv();
    try { return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, this.key, frame)); }
    catch { throw Object.assign(new Error('Ein Datenpaket konnte nicht authentifiziert werden. Die Verbindung wird getrennt.'), { retryable: true }); }
  }
}
export async function channelCiphers(secret, transcript, browserNonce) {
  const salt = await sha256(concat(transcript, browserNonce));
  const key = async (label, usage) => {
    const bytes = await hkdf(secret.base, `tlbx-link/v2/channel|${label}`, salt);
    try { return new FrameCipher(await subtle.importKey('raw', bytes, 'AES-GCM', false, [usage])); } finally { bytes.fill(0); }
  };
  const [send, receive, bulk] = await Promise.all([key('c2h', 'encrypt'), key('h2c', 'decrypt'), key('h2c-bulk', 'decrypt')]);
  return { send, receive, bulk };
}

// tlbx Link v3 browser cryptography (docs/PROTOCOL.md).
// Standard Web Crypto only: P-256 ECDSA, P-256 ECDH, HKDF-SHA-256, AES-256-GCM.
const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export const INVITE_PREFIX = 'tlbx-i3-';
export const RECOVERY_PREFIX = 'tlbx-s3-';
export const TAG_SIZE = 16;

export function b64u(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let text = '';
  for (let offset = 0; offset < view.length; offset += 16384) {
    text += String.fromCharCode(...view.subarray(offset, offset + 16384));
  }
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function fromB64u(value, maximum = 65536) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > maximum) {
    throw new Error('Invalid base64url encoding.');
  }
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  if (b64u(bytes) !== value) throw new Error('Non-canonical base64url encoding.');
  return bytes;
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) { out.set(p, offset); offset += p.length; }
  return out;
}

export const utf8 = s => encoder.encode(s);

export function hex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function randomHex(byteLength) {
  return hex(globalThis.crypto.getRandomValues(new Uint8Array(byteLength)));
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

export async function computeScopeId(origin, scopePubBytes) {
  return hex(await sha256(concat(utf8(`tlbx-link/v3/scope|${origin}|`), scopePubBytes))).slice(0, 32);
}

export async function computeNodeId(origin, scopeId, nodePubBytes) {
  return hex(await sha256(concat(utf8(`tlbx-link/v3/node|${origin}|${scopeId}|`), nodePubBytes))).slice(0, 32);
}

export async function generateIdentityKeyPair(extractable = false) {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, extractable, ['sign', 'verify']);
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  return { privateKey: pair.privateKey, publicKey: pair.publicKey, pubRaw, pubB64: b64u(pubRaw) };
}

export async function importPublicEcdsa(pubBytes) {
  return subtle.importKey('raw', pubBytes, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

export async function importPrivateEcdsaFromRaw(privDBytes, pubBytes, extractable = false) {
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    d: b64u(privDBytes),
    x: b64u(pubBytes.subarray(1, 33)),
    y: b64u(pubBytes.subarray(33, 65)),
    ext: extractable,
  };
  return subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, extractable, ['sign']);
}

export async function exportPrivateScalar(privateKey) {
  const jwk = await subtle.exportKey('jwk', privateKey);
  return fromB64u(jwk.d, 64);
}

export async function signDomain(privateKey, domainPrefix, payloadBytes) {
  const msg = concat(utf8(domainPrefix), payloadBytes);
  return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, msg));
}

export async function verifyDomain(pubBytes, domainPrefix, payloadBytes, sigBytes) {
  try {
    const key = await importPublicEcdsa(pubBytes);
    const msg = concat(utf8(domainPrefix), payloadBytes);
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, msg);
  } catch {
    return false;
  }
}

export async function importMetaKey(rawBytes) {
  return subtle.importKey('raw', rawBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function encryptOpaque(metaKey, aad, jsonObj) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const pt = utf8(JSON.stringify(jsonObj));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(aad) }, metaKey, pt));
  return b64u(concat(iv, ct));
}

export async function decryptOpaque(metaKey, aad, b64) {
  const bytes = fromB64u(b64, 16384);
  if (bytes.length < 12 + TAG_SIZE + 2) throw new Error('Invalid ciphertext.');
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: utf8(aad) },
    metaKey,
    bytes.subarray(12),
  );
  return JSON.parse(decoder.decode(pt));
}

export function parseInviteToken(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed.toLowerCase().startsWith(INVITE_PREFIX)) {
    throw new Error('Paste a Link v3 invite token starting with tlbx-i3-.');
  }
  const payload = JSON.parse(decoder.decode(fromB64u(trimmed.slice(INVITE_PREFIX.length), 16384)));
  if (payload?.v !== 3 || !payload.scopeId || !payload.inviteId || !payload.scopePub) {
    throw new Error('Invalid Link v3 invite token.');
  }
  return payload;
}

export function parseRecoveryKey(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed.toLowerCase().startsWith(RECOVERY_PREFIX)) {
    throw new Error('Paste a Link v3 recovery key starting with tlbx-s3-.');
  }
  const payload = JSON.parse(decoder.decode(fromB64u(trimmed.slice(RECOVERY_PREFIX.length), 16384)));
  if (payload?.v !== 3 || !payload.scopeId || !payload.adminPriv || !payload.adminPub || !payload.metaKey) {
    throw new Error('Invalid Link v3 recovery key.');
  }
  return payload;
}

export async function verifyPeerCertChain(origin, scopeId, scopePubBytes, peer) {
  try {
    const peerPub = fromB64u(peer.nodePub, 128);
    if (await computeNodeId(origin, scopeId, peerPub) !== peer.nodeId) return false;
    const grantBytes = fromB64u(peer.grant, 8192);
    const grantSig = fromB64u(peer.grantSig, 128);
    if (!await verifyDomain(scopePubBytes, 'tlbx-link/v3/invite|', grantBytes, grantSig)) return false;
    const grant = JSON.parse(decoder.decode(grantBytes));
    if (grant.v !== 3 || grant.origin !== origin || grant.scopeId !== scopeId) return false;
    if (grant.kind !== 'any' && grant.kind !== peer.kind) return false;

    const invitePub = fromB64u(grant.invitePub, 128);
    const joinBytes = fromB64u(peer.joinProof, 8192);
    const joinSig = fromB64u(peer.joinSig, 128);
    if (!await verifyDomain(invitePub, 'tlbx-link/v3/join|', joinBytes, joinSig)) return false;
    const join = JSON.parse(decoder.decode(joinBytes));
    return join.v === 3 && join.origin === origin && join.scopeId === scopeId
      && join.inviteId === grant.inviteId && join.nodeId === peer.nodeId
      && join.nodePub === peer.nodePub && join.kind === peer.kind;
  } catch {
    return false;
  }
}

export async function verifyRevocationState(origin, scopeId, scopePubBytes, stateB64, sigB64) {
  try {
    const stateBytes = fromB64u(stateB64, 65536);
    const sig = fromB64u(sigB64, 128);
    if (!await verifyDomain(scopePubBytes, 'tlbx-link/v3/revocation|', stateBytes, sig)) return null;
    const state = JSON.parse(decoder.decode(stateBytes));
    if (state.v !== 3 || state.origin !== origin || state.scopeId !== scopeId || typeof state.epoch !== 'number') return null;
    return state;
  } catch {
    return null;
  }
}

export async function deriveScopePqPsk(metaKeyRaw, origin, scopeId) {
  const baseKey = await subtle.importKey('raw', metaKeyRaw, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(`tlbx-link/v3/pq-psk|${origin}|${scopeId}`) },
    baseKey,
    256,
  ));
}

export async function signPqMac(scopePqPskBytes, domainPrefix, payloadBytes) {
  const macKey = await subtle.importKey('raw', scopePqPskBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', macKey, concat(utf8(domainPrefix), payloadBytes)));
}

export async function verifyPqMac(scopePqPskBytes, domainPrefix, payloadBytes, macBytes) {
  try {
    const macKey = await subtle.importKey('raw', scopePqPskBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    return await subtle.verify('HMAC', macKey, macBytes, concat(utf8(domainPrefix), payloadBytes));
  } catch {
    return false;
  }
}

export async function deriveV3ChannelCiphers(localEcdhPriv, peerEcdhPubBytes, scopePqPskBytes, tbBytes, taBytes) {
  const peerPub = await subtle.importKey('raw', peerEcdhPubBytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const sharedBits = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerPub }, localEcdhPriv, 256));
  const ikm = concat(sharedBits, scopePqPskBytes);
  sharedBits.fill(0);
  const salt = await sha256(concat(tbBytes, taBytes));
  const baseKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  ikm.fill(0);

  const deriveAes = async (info, usage) => {
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) }, baseKey, 256));
    try { return await subtle.importKey('raw', bits, 'AES-GCM', false, [usage]); }
    finally { bits.fill(0); }
  };

  return {
    sendKey: await deriveAes('tlbx-link/v3/channel|c2h', 'encrypt'),
    recvKey: await deriveAes('tlbx-link/v3/channel|h2c', 'decrypt'),
    bulkKey: await deriveAes('tlbx-link/v3/channel|h2c-bulk', 'decrypt'),
  };
}

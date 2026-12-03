import * as link from './link-crypto.js?v=43';
export { b64u as encode, fromB64u as decode } from './link-crypto.js?v=43';
const decoder = new TextDecoder('utf-8', { fatal: true });

/** Parses a pasted Link key and derives the browser's vault credential for this Link origin. */
export async function importLinkKey(text) {
  const bytes = await link.parseRootKey(text);
  try {
    const root = await link.importRoot(bytes);
    return { version: 2, origin: location.origin, root, vaultToken: await link.vaultToken(root, location.origin) };
  } finally { bytes.fill(0); }
}

/** Lists this vault's computers without cookies. Records are decrypted locally; the server never sees names. */
export async function fetchVaultDevices(vault, signal) {
  const response = await fetch('/api/v2/vault', { method: 'POST', credentials: 'omit', signal,
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vaultToken: vault.vaultToken }) });
  if (!response.ok) {
    if (response.body) await response.body.cancel().catch(() => {});
    throw Object.assign(new Error('Die Rechnerliste konnte nicht geladen werden.'), { status: response.status });
  }
  const value = await response.json();
  if (!Array.isArray(value?.devices)) throw new Error('Ungültige Rechnerliste.');
  const devices = [];
  for (const device of value.devices.slice(0, 64)) {
    if (!link.isDeviceId(device?.deviceId) || typeof device.record !== 'string' || typeof device.online !== 'boolean') continue;
    try {
      const { name } = await link.decryptRecord(vault.root, vault.origin, device.deviceId, device.record);
      devices.push({ deviceId: device.deviceId, name, record: device.record, online: device.online,
        linkSlug: typeof device.linkSlug === 'string' ? device.linkSlug : null });
    } catch { /* A record that does not decrypt with this key is not ours to show. */ }
  }
  return devices;
}

export function credentialFor(vault, entry) {
  if (!(vault?.root instanceof CryptoKey) || vault.root.extractable || vault.origin !== location.origin || typeof vault.vaultToken !== 'string')
    throw new Error('Der gespeicherte Link-Schlüssel ist ungültig. Bitte füge ihn erneut ein.');
  return { data: { deviceId: entry.deviceId, name: entry.name }, record: entry.record, root: vault.root, origin: vault.origin, vaultToken: vault.vaultToken };
}

function invalidProof(message) { return Object.assign(new Error(message), { retryable: false }); }
function checkExpiry(payload) {
  const now = Date.now() / 1000;
  if (!payload || !Number.isSafeInteger(payload.expiresAt) || payload.expiresAt > now + 120 || typeof payload.nonce !== 'string' || payload.nonce.length < 32 || payload.nonce.length > 128) throw invalidProof('Die Anmeldeanfrage ist ungültig.');
  if (payload.expiresAt <= now) throw Object.assign(new Error('Die Anmeldeanfrage ist abgelaufen. Die Verbindung wird neu aufgebaut.'), { retryable: true });
}
function fingerprint(sdp) {
  const matches = [...(sdp || '').matchAll(/^a=fingerprint:sha-256 ([0-9a-f:]+)\r?$/gim)].map(match => match[1].replaceAll(':', '').toLowerCase());
  if (!matches.length || matches.some(value => value.length !== 64 || value !== matches[0])) throw invalidProof('Der Datenkanal hat keine eindeutige DTLS-Identität.');
  return matches[0];
}

/**
 * Verifies the computer's challenge (bound to both DTLS fingerprints and this connection),
 * returns the proof message and the per-direction frame ciphers.
 */
export async function provePeer(credential, message, peer, connectionId) {
  let transcript, payload, signature;
  try { transcript = link.fromB64u(message.data, 4096); payload = JSON.parse(decoder.decode(transcript)); signature = link.fromB64u(message.signature, 128); }
  catch { throw invalidProof('Der Schlüsselnachweis ist ungültig.'); }
  checkExpiry(payload);
  if (payload.kind !== 'tlbx-link-peer' || payload.version !== 2 || payload.connectionId !== connectionId || payload.deviceId !== credential.data.deviceId
    || payload.browserFingerprint !== fingerprint(peer.localDescription?.sdp) || payload.hostFingerprint !== fingerprint(peer.remoteDescription?.sdp))
    throw invalidProof('Der Schlüsselnachweis gehört nicht zu dieser Verbindung.');
  const secret = await link.peerSecret(credential.root, credential.origin, credential.data.deviceId);
  if (!await link.verifyHostProof(secret, transcript, signature)) throw invalidProof('Die Identität des Zielrechners konnte nicht geprüft werden.');
  checkExpiry(payload);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const [proof, ciphers] = await Promise.all([link.browserProof(secret, transcript, nonce), link.channelCiphers(secret, transcript, nonce)]);
  checkExpiry(payload);
  return { proof: { type: 'authProof', nonce: link.b64u(nonce), data: link.b64u(proof), binaryFrames: true }, ciphers };
}

export function readKeyInput(textInput) {
  const text = textInput.value.trim();
  if (!text || text.length > 512) throw new Error('Bitte füge deinen Link-Schlüssel ein.');
  return text;
}

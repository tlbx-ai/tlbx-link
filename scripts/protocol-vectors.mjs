// Prints deterministic tlbx Link v2 test vectors from the browser implementation.
// Usage: node scripts/protocol-vectors.mjs > docs/protocol-v2-vectors.json
import * as link from '../src/Connect.Server/wwwroot/__connect/link-crypto.js';

const hex = bytes => Buffer.from(bytes).toString('hex');
const sequence = (start, length) => Uint8Array.from({ length }, (_, index) => (start + index) & 255);
const origin = 'https://lnk.tlbx.ai';
const deviceId = '00112233445566778899aabbccddeeff';
const rootBytes = sequence(0, 32);
const root = await link.importRoot(rootBytes);
const rootText = await link.formatRootKey(rootBytes);
if (hex(await link.parseRootKey(` TLBX-K2-${rootText.slice(link.KEY_PREFIX.length).toLowerCase().replaceAll('-', ' ')}\n`)) !== hex(rootBytes)) throw new Error('Root key round trip failed.');

const record = await link.encryptRecord(root, origin, deviceId, { name: 'Test PC' }, sequence(0xa0, 12));
if ((await link.decryptRecord(root, origin, deviceId, record)).name !== 'Test PC') throw new Error('Record round trip failed.');

const transcript = new TextEncoder().encode(JSON.stringify({
  kind: 'tlbx-link-peer', version: 2, connectionId: 'conn-0123456789abcdef', deviceId,
  nonce: link.b64u(sequence(0x40, 32)), expiresAt: 1900000000,
  browserFingerprint: 'aa'.repeat(32), hostFingerprint: 'bb'.repeat(32),
}));
const browserNonce = sequence(0x20, 32);
const secret = await link.peerSecret(root, origin, deviceId);
const hostProof = await link.hostProof(secret, transcript);
if (!await link.verifyHostProof(secret, transcript, hostProof)) throw new Error('Host proof failed.');
const browserProof = await link.browserProof(secret, transcript, browserNonce);

// Re-derive the channel keys with mirrored usages to emit host-direction ciphertexts.
const hostSide = await (async () => {
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', link.concat(transcript, browserNonce)));
  const base = secret.base;
  const key = async label => {
    const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(`tlbx-link/v2/channel|${label}`) }, base, 256);
    return { raw: new Uint8Array(bits), cipher: new link.FrameCipher(await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt', 'decrypt'])) };
  };
  return { c2h: await key('c2h'), h2c: await key('h2c'), bulk: await key('h2c-bulk') };
})();
const ciphers = await link.channelCiphers(secret, transcript, browserNonce);
const frame0 = new TextEncoder().encode('hello'), frame1 = new TextEncoder().encode('world!');
const c2h0 = await ciphers.send.seal(frame0), c2h1 = await ciphers.send.seal(frame1);
if (hex(await hostSide.c2h.cipher.open(c2h0)) !== hex(frame0) || hex(await hostSide.c2h.cipher.open(c2h1)) !== hex(frame1)) throw new Error('c2h failed.');
const h2c0 = await hostSide.h2c.cipher.seal(frame0), h2c1 = await hostSide.h2c.cipher.seal(frame1);
if (hex(await ciphers.receive.open(h2c0)) !== hex(frame0) || hex(await ciphers.receive.open(h2c1)) !== hex(frame1)) throw new Error('h2c failed.');
const bulk0 = await hostSide.bulk.cipher.seal(frame0);
if (hex(await ciphers.bulk.open(bulk0)) !== hex(frame0)) throw new Error('bulk failed.');

process.stdout.write(JSON.stringify({
  origin, deviceId,
  rootKeyHex: hex(rootBytes), rootKeyText: rootText,
  vaultToken: await link.vaultToken(root, origin),
  recordIvHex: hex(sequence(0xa0, 12)), recordPlaintext: JSON.stringify({ name: 'Test PC' }), record,
  transcriptB64u: link.b64u(transcript), browserNonceHex: hex(browserNonce),
  hostProof: link.b64u(hostProof), browserProof: link.b64u(browserProof),
  channelKeysHex: { c2h: hex(hostSide.c2h.raw), h2c: hex(hostSide.h2c.raw), 'h2c-bulk': hex(hostSide.bulk.raw) },
  frames: {
    plaintext0: 'hello', plaintext1: 'world!',
    c2h0: link.b64u(c2h0), c2h1: link.b64u(c2h1), h2c0: link.b64u(h2c0), h2c1: link.b64u(h2c1), h2cBulk0: link.b64u(bulk0),
  },
}, null, 2) + '\n');

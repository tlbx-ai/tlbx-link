# tlbx Link protocol v3

tlbx Link connects browsers and self-hosted tlbx boxes inside isolated **Scopes** (e.g. `privat`, `arbeit`). The Link server provides rendezvous, presence, revocation relay, and TURN credentials only. It never receives scope admin keys, metadata keys, or node private keys, never terminates WebRTC DataChannels, and stores only public keys, signed certificates/revocations, token hashes, and ciphertext.

v3 uses standard primitives only: **P-256 ECDSA** (SHA-256, IEEE P1363 64-byte `r ‖ s`), **P-256 ECDH**, **HKDF-SHA-256**, and **AES-256-GCM** (Web Crypto and .NET). WebRTC DTLS supplies outer transport security; the inner layer supplies mutual peer authentication, scope isolation, instant revocation, and ephemeral ECDH forward secrecy.

Encoding: `b64u` is base64url without padding. Strings are UTF-8. `O` is the Link server origin serialization (e.g. `https://lnk.tlbx.ai`, lowercase scheme and host, default port omitted, no trailing slash). Public keys are uncompressed SEC1 P-256 points (`65` bytes, `0x04 ‖ X(32) ‖ Y(32)`), `b64u`-encoded. `‖` is byte concatenation.

## Scopes

A **Scope** is an independent cryptographic trust domain. Boxes belong to at most one scope and are equal peers within that scope. Browsers may join one or more scopes (e.g. a work profile joins `arbeit` only; a private profile joins `privat` and `arbeit` as a unified superstructure without ever sharing keys between scopes).

Creating a scope generates:
- **Scope Admin Keypair** `(A_priv, A_pub)`: P-256 ECDSA keypair. Only the admin holds `A_priv`; regular boxes never receive it.
- **Scope Metadata Key** `M_key`: 32 random bytes (AES-256-GCM) for encrypting box records and live presence summaries.
- `scopeId = hex(SHA-256("tlbx-link/v3/scope|" ‖ O ‖ "|" ‖ A_pub))[0..32]` (32 lowercase hex characters).

Recovery key text form (stored in a password manager):
```
tlbx-s3-<b64u(JSON { v: 3, origin: O, scopeId, adminPriv: b64u(d_32), adminPub: b64u(A_pub), metaKey: b64u(M_key), name })>
```

## Nodes

Every box (`kind = "box"`) and browser (`kind = "browser"`) generates its own P-256 ECDSA keypair `(N_priv, N_pub)` locally:
- Browsers store `N_priv` as a non-extractable Web Crypto `CryptoKey` in IndexedDB.
- Boxes store `N_priv` in protected secret storage.
- `nodeId = hex(SHA-256("tlbx-link/v3/node|" ‖ O ‖ "|" ‖ scopeId ‖ "|" ‖ N_pub))[0..32]` (32 lowercase hex characters).
- Each node generates a random 32-byte `nodeToken` (64 lowercase hex characters) for authenticating to the Link server; the server stores only `hex(SHA-256(UTF-8(nodeToken)))`.

## One-Time Invites (Enrollment)

To invite a box or browser into a scope:
1. Admin generates an ephemeral P-256 ECDSA **Invite Keypair** `(I_priv, I_pub)` and random 16-byte `inviteId` (32 lowercase hex).
2. Admin constructs `grant` (canonical UTF-8 JSON):
   ```json
   { "v": 3, "origin": O, "scopeId": "...", "inviteId": "...", "invitePub": "<b64u 65B>", "kind": "box"|"browser"|"any", "expiresAt": 1796900000 }
   ```
   and signs `grantSig = Sign(A_priv, "tlbx-link/v3/invite|" ‖ grant)`.
3. Admin registers the invite with `POST /api/v3/scopes/{scopeId}/invites` (authenticated with `A_priv` signature) so the server enforces single-use and expiry.
4. Admin shares the invite token with the joining box or browser:
   ```
   tlbx-i3-<b64u(JSON { v: 3, origin: O, scopeId, scopePub: b64u(A_pub), inviteId, invitePriv: b64u(I_priv_32), metaKey: b64u(M_key), grant: b64u(grant), grantSig: b64u(grantSig), scopeName })>
   ```
5. The joining node verifies `grantSig` against `scopePub` and `origin`, generates `(N_priv, N_pub)`, `nodeId`, and `nodeToken`, encrypts its display `record`, constructs `joinProof`:
   ```json
   { "v": 3, "origin": O, "scopeId": "...", "inviteId": "...", "nodeId": "...", "nodePub": "<b64u 65B>", "kind": "box"|"browser", "issuedAt": 1796900000 }
   ```
   signs `joinSig = Sign(I_priv, "tlbx-link/v3/join|" ‖ joinProof)`, immediately discards `I_priv`, and calls `POST /api/v3/scopes/{scopeId}/nodes/join`.
6. Any peer in the scope verifies a peer's identity using the two-step chain: `scopePub → grantSig → invitePub → joinSig → nodePub`.

## Encrypted Records & Presence

- **Node record:** `record = b64u(iv ‖ AES-256-GCM(M_key, iv, aad, UTF-8(JSON { name, os?, version?, kind })))`, 12-byte random `iv`, `aad = "tlbx-link/v3/record|" ‖ O ‖ "|" ‖ scopeId ‖ "|" ‖ nodeId`.
- **Presence summary:** `presence = b64u(iv ‖ AES-256-GCM(M_key, iv, aad, UTF-8(JSON { sessions, version?, os?, updatedAt })))`, 12-byte random `iv`, `aad = "tlbx-link/v3/presence|" ‖ O ‖ "|" ‖ scopeId ‖ "|" ‖ nodeId`. Max 8 KiB.

## Revocation

To revoke one or more nodes (e.g. a stolen laptop):
1. Admin constructs `revocationState` (monotonic `epoch >= 1`):
   ```json
   { "v": 3, "origin": O, "scopeId": "...", "epoch": 2, "revokedNodeIds": ["..."], "issuedAt": 1796900100 }
   ```
   and signs `revocationSig = Sign(A_priv, "tlbx-link/v3/revocation|" ‖ revocationState)`.
2. Admin posts `{ state: b64u(revocationState), sig: b64u(revocationSig) }` to `POST /api/v3/scopes/{scopeId}/revocations`.
3. The server verifies `revocationSig` against `scopePub` and `epoch > currentEpoch`, persists the state, deletes revoked nodes, immediately closes their signaling sockets and active connections, and broadcasts `{ type: "revocation", scopeId, state, sig }` to all online peers in `scopeId`.
4. Peers verify `revocationSig` against `scopePub`, immediately tear down any active WebRTC tunnel to a revoked `nodeId`, and reject future handshakes from revoked nodes.

## Server API

All requests use HTTPS. JSON field names are camelCase.

- `POST /api/v3/scopes` — creates a scope: `{ scopeId, scopePub, record, createProof, createSig }` where `createSig = Sign(A_priv, "tlbx-link/v3/create-scope|" ‖ createProof)`.
- `POST /api/v3/scopes/{scopeId}/invites` — registers a single-use invite: `{ grant, grantSig }`.
- `POST /api/v3/scopes/{scopeId}/nodes/join` — enrolls a node with an invite: `{ inviteId, nodeId, nodePub, nodeToken, kind, record, grant, grantSig, joinProof, joinSig }`.
- `POST /api/v3/scopes/{scopeId}/revocations` — publishes a signed revocation epoch: `{ state, sig }`.
- `POST /api/v3/scopes/{scopeId}/nodes/self-revoke` with `Authorization: Bearer <nodeToken>` — removes the calling node itself.
- `GET /ws/v3/node` — unified signaling and presence WebSocket for both boxes and browsers.
  - First frame (within 5 s): `{ type: "auth", scopeId, nodeId, nodeToken }`.
  - Server replies: `{ type: "ready", scopeId, nodeId, epoch, revocationState?, revocationSig?, peers: [...] }`.
  - Node → Server:
    - `{ type: "presence", payload }` — broadcasts encrypted presence summary to peers in `scopeId`.
    - `{ type: "record", record }` — updates the node's encrypted display record.
    - `{ type: "connect_peer", targetNodeId, relayOnly?, directOnly? }` — requests an on-demand WebRTC connection to an online peer in the same scope.
    - `{ type: "offer"|"answer"|"candidate"|"state"|"close", connectionId, ... }` — WebRTC signaling relay.
  - Server → Node:
    - `{ type: "peer_joined", peer }`, `{ type: "peer_presence", nodeId, online, payload?, record? }`, `{ type: "peer_offline", nodeId }`, `{ type: "revocation", scopeId, state, sig }`.
    - `{ type: "peer_connect", connectionId, role: "initiator"|"responder", peerNodeId, iceServers, relayOnly, directOnly }`.
    - `{ type: "offer"|"answer"|"candidate"|"state"|"close"|"error", connectionId, ... }`.
  - Signaling and tunnels have separate lifetimes. A lost or replaced signaling socket, a server restart and the 12-hour route expiry send no `close`. A `close` only follows an explicit end by a peer, or the removal or revocation of a node, also when that node's signaling was lost before.

## Peer Handshake & Hybrid Key Agreement

Every member of a scope derives a 256-bit symmetric pre-shared key locally from `M_key` (never sent to the Link server; the wire label `pq-psk` is retained for protocol compatibility):
```
scopePqPsk = HKDF-SHA-256(M_key, ∅, "tlbx-link/v3/pq-psk|" ‖ O ‖ "|" ‖ scopeId)
```

After the DataChannel `tlbx` opens between Initiator `A` and Responder `B`:

1. Responder `B` generates ephemeral P-256 ECDH `(EB_priv, EB_pub)` and 32-byte `Nb` (plus an optional ephemeral `ML-KEM-1024` encapsulation key when OS-native `MLKem.IsSupported` is true), builds `Tb`:
   ```json
   { "kind": "tlbx-link-peer", "version": 3, "scopeId": "...", "connectionId": "...",
     "initiatorNodeId": "A", "responderNodeId": "B",
     "initiatorFingerprint": "<64-hex>", "responderFingerprint": "<64-hex>",
     "responderEcdhPub": "<b64u 65B>", "nonce": "<b64u 32B>", "expiresAt": 1796900030,
     "responderMlKemAlg": "ML-KEM-1024", "responderMlKemPub": "<b64u 1568B>" }
   ```
   and sends:
   ```json
   { "type": "authChallenge", "data": "b64u(Tb)",
     "signature": "b64u(ECDSA_Sign(NB_priv, 'tlbx-link/v3/responder|' ‖ Tb))",
     "mac": "b64u(HMAC-SHA-256(scopePqPsk, 'tlbx-link/v3/pq-responder|' ‖ Tb))" }
   ```
2. Initiator `A` verifies `B`'s certificate chain, revocation status, `signature` under `NB_pub`, AND `mac` under `scopePqPsk`. It generates ephemeral P-256 ECDH `(EA_priv, EA_pub)` and 32-byte `Na`. If `Tb` offers `responderMlKemAlg = "ML-KEM-1024"` and `A` supports `ML-KEM-1024` (e.g. Chrome/Edge 155+ WebCrypto `encapsulateBits` or `.NET 11` `MLKem`), `A` encapsulates a 32-byte `mlKemShared` secret into a 1,568-byte `mlKemCiphertext` and builds `Ta`:
   ```json
   { "initiatorEcdhPub": "<b64u 65B>", "nonce": "<b64u 32B>",
     "mlKemAlg": "ML-KEM-1024", "mlKemCiphertext": "<b64u 1568B>" }
   ```
   (Omitting `mlKemAlg`/`mlKemCiphertext` cleanly falls back to classic P-256 when either peer lacks `ML-KEM-1024`.) `A` sends:
   ```json
   { "type": "authProof", "data": "b64u(Ta)",
     "signature": "b64u(ECDSA_Sign(NA_priv, 'tlbx-link/v3/initiator|' ‖ Tb ‖ Ta))",
     "mac": "b64u(HMAC-SHA-256(scopePqPsk, 'tlbx-link/v3/pq-initiator|' ‖ Tb ‖ Ta))",
     "binaryFrames": true }
   ```
3. Responder `B` verifies `A`'s certificate chain, revocation status, `signature` under `NA_pub`, AND `mac` under `scopePqPsk` (otherwise closes immediately).

## Frame Encryption

Both sides compute `sharedSecret = ECDH(E_priv, E_peer_pub)` (32 bytes), `salt = SHA-256(Tb ‖ Ta)`, and:
- **Hybrid ML-KEM-1024 + P-256** (when `Ta` carries `mlKemAlg = "ML-KEM-1024"`): `ikm = sharedSecret ‖ mlKemShared ‖ scopePqPsk` (96 bytes)
- **Classic fallback** (when either peer lacks `ML-KEM-1024`): `ikm = sharedSecret ‖ scopePqPsk` (64 bytes)

Then both sides derive:
- `K_c2h = HKDF(ikm, salt, "tlbx-link/v3/channel|c2h")`
- `K_h2c = HKDF(ikm, salt, "tlbx-link/v3/channel|h2c")`
- `K_bulk = HKDF(ikm, salt, "tlbx-link/v3/channel|h2c-bulk")`

Because both `responderMlKemPub` (`Tb`) and `mlKemCiphertext` (`Ta`) are authenticated by ECDSA + HMAC-SHA-256 and hashed into `salt`, a MITM cannot silently strip ML-KEM-1024 between two capable peers. Every DataChannel message after `authProof` is `AES-256-GCM(K, iv, frame)` with ciphertext and 16-byte tag concatenated, no AAD, and `iv = 0x00000000 ‖ uint64-big-endian(counter)`. Plaintext frames use the existing 13-byte-header `ConnectFrames` transport framing (max 65,536 bytes ciphertext).

## Session Resumption

A workspace session outlives its WebRTC tunnel. Resumption changes no cryptography: every tunnel completes the full peer handshake first, and all fields below travel over the authenticated DTLS channel. Peers without these fields keep the single-tunnel behavior.

- `authProof` adds `resume`: `""` asks for a new resumable session, a 64-hex token asks for an existing one together with `ack`, the highest contiguous sequence number received.
- `authOk` answers with `resume: token`. After a successful resumption it adds `resumed: true` and the host's own `ack`. Any other token is a new session, and the browser closes its previous sockets. An uncertain request is then reported as failed and never repeated.
- The token is a capability of one node. The host accepts it only from the node which created it, keeps a detached session for 90 seconds (at most 4 per node and 16 in total) and ends it at once on revocation, on removal from the scope or on `session-end`. The host login remains required for every request.
- Every `http*` and `ws-*` envelope carries `seq`, counted per direction from 1 across both data channels. The receiver drops numbers it already accepted, so a replayed request cannot run twice.
- `{ type: "ack", ack }` follows after 32 messages or 64 KiB. `ping` and `pong` carry `ack` too. Senders keep unacknowledged envelopes within a bounded window and replay them in order after a resumption.
- A replacement tunnel authenticates beside the current one, which stays in use until the new `authOk`.

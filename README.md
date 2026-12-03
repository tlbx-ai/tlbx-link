# tlbx Link

Control plane, signaling server and installable browser PWA for `https://lnk.tlbx.ai` (self-hostable on any HTTPS domain).

## How it works

The browser opens the real tlbx workspace through an end-to-end encrypted WebRTC DataChannel. ICE attempts a direct path through NAT; `coturn` relays encrypted packets when direct connectivity fails. The Link server handles rendezvous, presence and TURN credentials only — it never receives the Link key, never sees computer names and never terminates the WebRTC DataChannel.

Access pages use the public origin (e.g. `lnk.tlbx.ai`), the trusted tlbx UI uses the workspace origin (`workspace.lnk.tlbx.ai`), and application previews use the preview origin (`preview.lnk.tlbx.ai`). Preview requests retain route-scoped credentials and never receive a full tlbx session cookie.

## Protocol v2

See `docs/PROTOCOL.md` and `docs/protocol-v2-vectors.json` for the complete specification and deterministic test vectors.

- **Primitives:** Standard HKDF-SHA-256, HMAC-SHA-256 and AES-256-GCM only (Web Crypto and .NET). No RSA or elliptic-curve key is part of the Link protocol.
- **Link key (`tlbx-k2-…`):** 256-bit CSPRNG key generated locally in tlbx on the first computer. Stored by the user (e.g. password manager); discarded by the host after deriving per-computer keys (`psk_d`, `recordKey_d`) and stored in the browser only as a non-extractable Web Crypto `HKDF` `CryptoKey` in IndexedDB.
- **Zero-knowledge vault:** Computers register themselves during local setup (`POST /api/v2/devices`) with a `SHA-256`-hashed vault token, a `SHA-256`-hashed random host bearer token and an `AES-256-GCM`-encrypted display record. The server stores only hashes and ciphertext.
- **Peer handshake & frame encryption:** After the WebRTC DataChannel opens, host and browser perform a mutual `HMAC-SHA-256` handshake bound to both SDP DTLS SHA-256 fingerprints, connection ID and fresh 32-byte nonces. Every subsequent DataChannel frame is encrypted with per-direction `AES-256-GCM` keys (`c2h`, `h2c`, `h2c-bulk`) and implicit 64-bit counters. WebRTC DTLS supplies forward secrecy; the inner 256-bit symmetric layer supplies post-quantum confidentiality and authentication.

## Self-hosting

1. Provision three distinct HTTPS origins on your domain (e.g. `link.example.com`, `workspace.link.example.com`, `preview.link.example.com`) behind a reverse proxy with WebSocket support.
2. Run `coturn` with `use-auth-secret` and a shared secret of at least 32 characters. Open TCP 80/443 (ACME/HTTPS), TCP/UDP 3478 (STUN/TURN), TCP 5349 (TURNS) and UDP 49160–49260 (relay ports).
3. Configure environment variables:
   - `Connect__PublicOrigin=https://link.example.com`
   - `Connect__WorkspaceOrigin=https://workspace.link.example.com`
   - `Connect__PreviewOrigin=https://preview.link.example.com`
   - `Connect__DataDirectory=/var/lib/tlbx-link`
   - `Connect__StunUrls__0=stun:link.example.com:3478`
   - `Connect__TurnUrls__0=turn:link.example.com:3478?transport=udp`
   - `Connect__TurnUrls__1=turns:link.example.com:5349?transport=tcp`
   - `Connect__TurnSecret=<32+ char shared secret>`
4. In tlbx local settings (`/connect.html` on `localhost`), set the **Link server** URL to `https://link.example.com`.

## Build and verify

```powershell
pwsh scripts/verify.ps1
```

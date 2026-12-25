# tlbx Link

Zero-knowledge control plane, signaling broker and installable browser PWA for `https://lnk.tlbx.ai` (AGPL-3.0, self-hostable on any HTTPS domain).

## How it works

The browser opens your real `tlbx` workspace through an end-to-end encrypted WebRTC DataChannel. ICE prefers a direct peer-to-peer path through NAT; authenticated `coturn` relays encrypted packets only when networks prevent direct connectivity. The Link server handles rendezvous, presence, revocation broadcast and TURN credentials — it never receives private keys, never sees computer names and never terminates the encrypted tunnel.

Access pages use the public origin (e.g. `lnk.tlbx.ai`), the trusted tlbx UI uses the workspace origin (`workspace.lnk.tlbx.ai`), and application previews use the preview origin (`preview.lnk.tlbx.ai`). Preview requests retain route-scoped credentials and never receive a full tlbx session cookie.

## Link v3 Security & UX

- **Local key ownership:** Scope admin and device `P-256` keys are generated locally in the browser or host (`non-extractable` WebCrypto / OS secret storage). Zero private keys are ever sent to the server.
- **Best-match hybrid E2EE tunnel:** Negotiates `ML-KEM-1024 + P-256 ECDH ‖ 256-bit scope PSK` → `HKDF-SHA-256` → `AES-256-GCM` whenever both browser (e.g. Chrome/Edge 155+) and host OS (`.NET 11` native `MLKem`) support `ML-KEM-1024` (shown in green), and falls back automatically to classic `P-256 ECDH ‖ 256-bit scope PSK` otherwise (shown in yellow), authenticated with dual `ECDSA + HMAC-SHA-256` peer proofs.
- **Zero-knowledge QR & 8-character pairing (`/api/v3/pairing`):** Ephemeral `P-256 ECDH` rendezvous (3-minute TTL, single-use) with compact QR codes (`https://lnk.tlbx.ai/p/XXXX-XXXX#<pubHash>`), cryptographic QR binding or 6-digit SAS verification, and **Key Courier** (`/c/XXXX-XXXX#<secret>`) for phone handoff without placing an Admin key on the phone.
- **Temporary / Incognito sessions:** RAM-only browser sessions with server-enforced TTL and automatic `self-revoke` on tab close, plus instant remote termination from Trusted Devices & Sessions.
- **Passkey Vault (WebAuthn PRF) & Idle Lock:** Optional client-side encrypted vault sync for 1-tap Incognito sign-in, tiered workspace inactivity lock, and browser session visibility (User-Agent summary, last seen time, IP and cached GeoIP location).

## Self-hosting (build from source)

Build from source so you can audit the exact code running on your server (requires .NET 11 SDK):

```bash
dotnet publish src/Connect.Server/Connect.Server.csproj -c Release -o ./publish
```

1. Provision three distinct HTTPS origins on your domain (e.g. `link.example.com`, `workspace.link.example.com`, `preview.link.example.com`) behind a reverse proxy with WebSocket support (`Upgrade`/`Connection`), `X-Forwarded-For` / `X-Forwarded-Proto`, and `Cache-Control: no-cache` on `/sw.js`.
2. Run `coturn` with `use-auth-secret`, a shared secret of at least 32 characters, and `denied-peer-ip` rules blocking loopback/RFC1918/link-local ranges. Open TCP 80/443 (ACME/HTTPS), TCP/UDP 3478 (STUN/TURN), TCP 5349 (TURNS), and UDP 49160–49260 (relay ports).
3. Configure environment variables (see `deploy/connect.example.json`):
   - `Connect__PublicOrigin=https://link.example.com`
   - `Connect__WorkspaceOrigin=https://workspace.link.example.com`
   - `Connect__PreviewOrigin=https://preview.link.example.com`
   - `Connect__DataDirectory=/var/lib/tlbx-link`
   - `Connect__StunUrls__0=stun:link.example.com:3478`
   - `Connect__TurnUrls__0=turn:link.example.com:3478?transport=udp`
   - `Connect__TurnUrls__1=turns:link.example.com:5349?transport=tcp`
   - `Connect__TurnSecret=<32+ char shared secret>`
   - Optional: `Connect__KnownProxies__0=<proxy-ip>` or `Connect__KnownNetworks__0=10.0.0.0/8` if your reverse proxy is not on loopback (`127.0.0.1`/`::1`).
   - Optional: `Connect__EnableGeoIp=false` to disable best-effort public browser IP city/country lookups via `ipwho.is` (enabled by default; private/LAN IPs are never queried).
4. In `tlbx` local settings (**Settings → Link** on `localhost` or the same LAN segment), set the **Link Server URL** to `https://link.example.com`. The portal UI automatically displays your configured host everywhere.

## Build and verify

```powershell
pwsh scripts/verify.ps1
```

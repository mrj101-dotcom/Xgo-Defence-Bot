# Xgo Defence Bot v1000.0

A defensive protective proxy that stands in front of **your own** website,
built to stop autonomous probing agents (the kind that enumerate your site,
walk record IDs, harvest errors, then try to stay inside by creating API
keys, webhooks or admin users):

- **Agent Guard** — behavioural scoring of every request: rapid endpoint
  enumeration, sensitive-endpoint probing, error harvesting, sequential
  record-ID walking, query fuzzing, write-operation spread, machine-regular
  timing, scanner user-agents, SSRF callbacks to internal/cloud-metadata
  addresses, injection patterns, executable-upload attempts, sessions used
  from many IPs, and distributed agents rotating IPs behind one fingerprint
  or subnet. Score 50+ slows the source (429), 80+ blocks it (escalating
  1h → 24h, saved to disk); keeping probing through a slow-down escalates to
  a block. Five sources acted on at once raises a swarm → RED lockdown.
- **Persistence MFA** — creating API keys, tokens, webhooks, SSH keys, roles,
  users, backups, plugins etc. requires a fresh authenticator-app (TOTP)
  cookie first, so a stolen session alone cannot plant a back door.
- **Payload inspection** — small bodies on sensitive/write routes are checked
  for SSRF callbacks, injection patterns, executable uploads and privilege
  fields before they reach your site. Bodies are never logged.
- **Proxy hardening** — Host allowlist, absolute-URL rejection, spoofable
  forwarding/override headers stripped, TRACE/CONNECT refused, slow-loris
  timeouts, security headers, no-store on sensitive responses, server
  banners removed.
- Plus the original layers: rate limits, probe/trap blocking, login lockout,
  credential-stuffing detection, leaked-password rejection at sign-up,
  GREEN/AMBER/RED threat levels with lockdown, tamper-evident signed audit
  log, file + folder integrity watch (new dropped files reported), offline
  USB/network monitoring, GPS spoofing guard, quantum-ready HTTPS
  (X25519MLKEM768), safe-checkout example, generated WireGuard VPN script.

US$19 · By Joel Garland

Open `index.html` for the picture guide, or read on.

## Quick start (your server, Node 22.6+)

```bash
node --experimental-strip-types defence-bot.ts --init       # config.json + vpn-setup.sh
node --experimental-strip-types defence-bot.ts --mfa-setup  # prints your MFA secret once
```

1. Edit `config.json` — `target` is your website (e.g. `http://127.0.0.1:3000`),
   `port`/`key`/`cert` for HTTPS, `trustedIps` (allowlist your own IP first!),
   `watchFiles`, `mfaPaths`. See `config.example.json`.
2. Set secrets as environment variables — never in code or Git:
   `LOG_KEY` and `MFA_SECRET`, each 32+ characters.
3. `npm start` — then test on staging before real traffic.
4. `npm test` — 35 test groups, including live proxy + MFA + Agent Guard tests.

Optional config: `adminNetwork` (admin only from your VPN range, e.g.
`"10.8.0."`), `allowedHosts` (your real hostnames — set this), `persistenceMfa`
(default `true`; set `false` only if your API clients cannot do MFA),
`agentGuard` (`mode`: `"enforce"` or `"monitor"` to watch scores first,
`slowScore`, `blockScore`, `slowMinutes`), `watchDirectories` (folders such
as your web root — new files are reported), `gpsDevice` (NMEA serial feed),
`offline` (known USB/hosts), `blockFile`, `logFile`.

Tip: run Agent Guard in `"monitor"` mode for a day on a busy site, read the
signed log, then switch to `"enforce"` and allowlist your own IP first.

## Honest limits

- **Defensive only, own systems only.** No scanning, attacking, password
  guessing or exploits. Only protect sites/machines you own or have clear
  written permission to protect.
- Not an antivirus, penetration test, security audit or guarantee.
- Bans are real and persist in `blocks.json` — allowlist yourself first.
- Single-server state; multi-server needs shared storage (e.g. Redis).
- Agent Guard is behavioural scoring, not magic: a slow, patient agent that
  behaves exactly like a normal visitor is hard for any proxy to spot. It
  raises the cost and catches the noisy majority — keep your app patched,
  use MFA everywhere, and watch the signed log.
- Persistence MFA can break API clients that create keys/webhooks without a
  browser session; allowlist their IP or set `persistenceMfa: false` knowingly.
- Behind a CDN/proxy, client-IP handling must be configured correctly or
  bans can hit the proxy. `x-forwarded-for` is set for your site to read.
- Leaked-password (Have I Been Pwned k-anonymity: only 5 hash characters
  are sent) and Tor exit-list checks need internet and fail open offline.
- Quantum-ready key exchange needs Node built with OpenSSL 3.5+;
  unsupported visitors still connect the classical way.
- `config.json`, `*.pem`, `staff1.conf`, logs and block lists are
  git-ignored. Keep secrets out of GitHub.

## Permission rules

Ask first before coding: open an issue and wait for moelzy to agree.
No direct pushes to `main`. Pull request only, at least one approval
from moelzy, and moelzy merges himself.

All Rights Reserved — Copyright (c) Joel Garland / Xgo. No copying,
redistribution or commercial use without written permission, except
using the purchased copy as intended.

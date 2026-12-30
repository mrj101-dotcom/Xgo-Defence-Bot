# Xgo Decepticon Defence Bot — Software Design

**Version:** v1000.0 · **By:** Joel Garland / Xgo Australia
**Price design:** Premium A$20/month subscription package including
the phone app and PC/Windows, Mac and Linux software (Stripe checkout live: https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00 — pay only on the real Stripe checkout; PayPal still being set up).

This document is the software design for the bot: what the buyer receives,
how it runs on Windows, Mac and Linux, how the control panel is laid out,
and what is honestly not built yet.

## 1. What the software is

A defensive protective proxy. It stands in front of the buyer's own website
and checks every visitor request before it reaches the site:

```text
Visitors (real people + attackers)
        |
        v
+-------------------------------+
|  Xgo Decepticon Defence Bot   |  six firewall layers + AAA,
|  (this software)              |  anti-malware, OSINT, agent,
|                               |  military-style command guard
+---------------+---------------+
                |  clean traffic only
                v
        Buyer's own website
```

- **Engine:** `defence-bot.ts` — one self-contained TypeScript file,
  zero npm dependencies, runs on Node.js 22.6+.
- **Control panel / guide app:** `index.html` — installable phone/PC app
  (PWA) with 43 pages, one per defence layer, plus Setup Steps, Attack Test
  and this Software design page.
- **Configuration:** `config.json` (created by `--init`, never committed),
  secret keys only in environment variables, never in code or GitHub.
- **Proof tools:** `npm test` (232 test groups), `npm run simulate`
  (19 simulated false attacks, loopback only), `npm run doctor`
  (install health check, prints no secret values).

## 2. Cross-platform launchers (in the ZIP)

The same ZIP works on all three desktop systems. Double-click the launcher
for your system; each one checks Node.js, then shows a simple menu:
Start protection / ⚡ One-click setup / Health check (doctor) /
Run tests / Simulated attack test / Exit. **One-click setup**
(`npm run setup -- --host yoursite.com`, launcher menu, or the ⚡ panel
in the app) creates `config.json` in monitor mode, generates secret
keys into a private `.env` (never printed/committed), writes the VPN
script, and lists the owner-only last steps (DNS, certificate, start);
existing files are never overwritten.

| System  | Launcher file        | How to open |
|---------|----------------------|-------------|
| Windows | `start-windows.bat`  | Double-click |
| macOS   | `start-macos.command`| Double-click (first time: right-click → Open) |
| Linux   | `start-linux.sh`     | `bash start-linux.sh` or make executable |

Server use (the normal production way): unzip on the server, run
`npm run init`, edit `config.json`, set secret keys in the environment,
start in monitor mode, read the signed log, then enforce.
Run it under your process manager (systemd, pm2, Docker) behind HTTPS.

Honest limit: these are script launchers, not signed native installers.
A signed Windows `.exe` installer and a notarised Mac `.dmg` need
code-signing certificates in the owner's name — that is a later step,
and the software must not claim to be a signed installer until then.

### Separate program for each platform

Buyers can download one separate program for their device instead of the
all-systems ZIP:

| Program | File | Contains |
|---------|------|----------|
| Phone App | `Xgo-Defence-Bot-Phone-App-v1000.0.zip` | Installable control-panel app (PWA files + START-HERE) |
| Windows | `Xgo-Defence-Bot-Windows-v1000.0.zip` | Engine + `start-windows.bat` |
| Mac | `Xgo-Defence-Bot-Mac-v1000.0.zip` | Engine + `start-macos.command` |
| Linux | `Xgo-Defence-Bot-Linux-v1000.0.zip` | Engine + `start-linux.sh` |

Honest phone limit: the phone program is the control panel/guide app.
The protective proxy engine itself runs on the buyer's server or computer,
not inside the phone.

## 3. Control panel design (the app buyers see)

Bottom scroll-wheel icons slide left, disappear and loop back in from the
right; tap the handle to slide the wheel in/out. Separate pages:

- **Start:** Guide, Setup Steps (point by point, with picture), Software
  (this design), Attack Test (19/19 simulated attacks blocked).
- **Defend:** one page per guard — Agent, Accounts, Image, VPN, Dropbox,
  AI + Kill Switch, Legacy/DDoS, Sentinel, Secret/Shell, AD Paths,
  Exploit, SQL, OSINT Privacy, Subdomains, Censys, Malware, Static,
  Scam, Video Tools, WhatsApp, Defence Tools, BlackTrace, Agent Swarm,
  User Access, Mobile, Deep-HLR, Anon Eye, Flipper, Firewall Settings,
  ARTEX, Military, Eagle OSINT, Anti-Malware, 2FA + Email, Layers.
- **Set up / Safety:** Setup (commands), Safety, Limits (honest limits).
- **Front page:** professional hero and one Premium A$20/month
  Stripe/PayPal Premium subscription button (no Buy Now button), trust stats,
  smaller wrapping phone text.

Design rules: smaller clear font on phone, big transparent realistic 3D
picture behind the title (labelled AI-generated, not a photograph),
different cyber icon + transparent background picture on every page,
everything in line, no fake claims.

## 4. Security design

- Fail-closed, least-privilege, zero-trust — military-grade *style* only,
  **not** a military certification or government approval.
- Six firewall layers + AAA must all pass; critical actions can require
  the two-person rule with signed orders (Military Command Guard).
- Secrets only in environment variables; doctor/health checks report
  whether keys are present, never their values.
- Signed, hash-chained audit log; owner kill switch; VPN-only admin;
  user 2FA + emailed codes; phone biometric passkey (phone only).
- Own-website / written-permission use only. No scanning, attacking,
  tracking or looking up other people.

## 5. Packaging and selling design

- One ZIP per package works on Windows/Mac/Linux (Node.js 22.6+).
- After confirmed Stripe/PayPal payment the buyer receives the ZIP; subscription members receive
  updates while subscribed. Payout/bank/tax setup is the owner's own
  Stripe/PayPal account step — never share bank details, secret keys or passwords in chat or in the app.
- GitHub stays the protected source: public repos, All Rights Reserved,
  pull-request only, at least one approval from moelzy, moelzy merges.
  Public code can be viewed/downloaded — copyright and the licence are
  the protection, plus branch protection stops anyone changing the code
  without moelzy's permission.

## 6. Roadmap (not built yet — do not claim)

1. Signed Windows installer + notarised Mac app (needs certificates).
2. One-click cloud deploy buttons (needs owner cloud accounts).
3. Hosted dashboard with live charts (needs a server + accounts).
4. Stripe Payment Links + PayPal subscription live; test buy/cancel/refund.
5. "Decepticon" trademark check before commercial sale.

Phone app: see `PHONE-APP-DESIGN.md` for the phone-sized app design
and Google Play packaging/listing design (designed only, not submitted).

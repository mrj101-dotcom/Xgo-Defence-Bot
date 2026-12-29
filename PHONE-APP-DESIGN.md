# Xgo Decepticon Defence Bot — Phone App Design

v1000.0 · By Joel Garland · Xgo Australia

The designed phone app for the Defence Bot: a phone-sized control panel
for the buyer's own website protection. This document is the design —
screens, Google Play packaging, store listing, privacy answers and
pricing. **Designed only: not submitted to Google Play, not on Google
Play yet. Stripe checkout is live (https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00); PayPal is still being set up (`PAYMENTS-DESIGN.md`).**

Honest limits up front:

- The phone app is the **control panel / guide**. The protection engine
  (`defence-bot.ts`) runs on the buyer's server/computer, **not inside
  the phone**.
- Sample numbers in the design mockup are **sample data**, labelled as
  such. The design screen does not monitor a real site.
- Military-grade *style* engineering only — not a military
  certification, accreditation or government approval.
- "Decepticon" name: trademark check still needed before any store
  listing. No affiliation is claimed with any film, toy or other
  project of a similar name.
- Publishing needs moelzy's own Google Play developer account, his
  signing key, and store review. Those steps are his; nothing here
  submits anything.

## Phone-sized design

- Portrait, designed at **360–430 px wide** (typical Android phone),
  scales to tablet/PC without a separate layout.
- One-thumb **bottom tab bar**, 56 px touch targets, safe-area padding
  so tabs clear Android gesture buttons.
- Smaller, clear font that wraps; no text clipped at the right edge;
  long words/code wrap.
- Same look as the software package: dark navy, gold accent, spacey
  3D-style icon buttons, transparent realistic bot picture behind the
  title (original AI-generated artwork, not a photograph, no copied
  logo).
- Works offline as the guide/control panel (installable PWA shell:
  `manifest.webmanifest` + `sw.js` + icons). The service worker caches
  only this package's own static files — never API, admin, account,
  login or checkout responses.
- Accessibility: labelled tabs (`aria-pressed`), visible focus rings,
  reduced-motion support, text labels with every icon (never icon-only
  meaning).

## Screens (four tabs)

### 🏠 Home
- Posture card: GREEN / AMBER / RED / LOCKDOWN, site name, fail-closed
  state. (Sample data in the mockup.)
- Today card: attacks blocked, normal visits allowed, admin logins
  checked, last signed audit entry.
- Attack Test card: simulated false attacks 19/19 blocked, 4/4 normal
  visits allowed, link to run it.
- Set-it-up card: 7 buyer-friendly steps, monitor mode first.

### 🚨 Alerts
- Only real blocks and approvals — no spam, no visitor tracking.
- Each alert: what was blocked/allowed, which layer, HTTP status,
  signed audit entry reference.
- Admin step-up alerts (fresh 2FA requested) shown as CHECK, not
  blocked.

### 🧱 Layers
- Six firewall layers + AAA top layer, on/off state per layer.
- Critical-change rule: two-person approval before firewall settings
  change; break-glass needs a reason and raises an alert.

### 🛒 Buy / Subscribe
- **Standard app — $10:** half the app features (Home protection
  status, basic alerts, six layers + AAA overview, setup steps,
  Attack Test summary, 1 website). Premium features show locked 🔒.
- **Premium — A$20/month subscription:** full access to everything
  in the app, plus the subscription extra features below.
- **Complete software package — included with Premium:** engine +
  PC/Windows, Mac and Linux launchers + phone app.
- Stripe + PayPal buttons in the web/PWA version (pay only on the real
  Stripe/PayPal checkout; design only, not live yet, no fake link).
- A Google Play version must sell through **Google Play Billing** —
  no outside checkout link inside the Play build.

## Standard half / Premium full access (A$20/month design)

**Standard app ($10) gets half the app features. Premium
subscription (A$20/month) gets full access to everything in the
app.** Subscription extra features for Premium subscribers are below. These
activate once the subscription listing is live; tier locking and
billing are **design only, not live yet**, and are not promised
before then.

| Feature | Standard app $10 (half) | Premium A$20/month (full) |
|---|---|---|
| Home status, basic alerts, layers overview, setup | ✓ half access | ✓ full access |
| All 43 defence pages + detailed audit history | 🔒 locked | ✓ unlocked |
| Windows / Mac / Linux launchers | ✓ | ✓ |
| Simulated Attack Test | ✓ | ✓ + updated attack cases as new ones are added |
| Future updates & new defence layers | — | ✓ included while subscribed |
| New guide/control-panel pages | — | ✓ included while subscribed |
| Priority support (email, owner replies) | standard | ✓ priority queue |
| Setup check (config review, secrets stay yours) | — | ✓ one setup check included |
| Monthly security report template | — | ✓ fill-in report from your signed audit log |
| Websites covered | 1 website | up to 3 websites |
| Early access to new Xgo security pages | — | ✓ before public release |

Subscription rules (design):

- Cancel any time with Stripe/PayPal (or Google Play, for a Play subscription)
  once live; no payment is taken in the app itself.
- Cancelling returns the app to Standard half access and stops
  future updates, new layers and priority support — the copy already
  downloaded **keeps working**; there is no remote kill switch on a
  buyer's own server.
- No fake urgency, no hidden fees: price, renewal and cancel path are
  shown before purchase.
- Support never asks for passwords, secret keys, bank details or ID.
  A setup check reviews config shape only, with secrets redacted.

## Google Play packaging design

- **Android App Bundle (AAB)** wrapping the installable app as a
  **Trusted Web Activity (TWA)** pointed at the live HTTPS site, so
  the Play app and the web app stay the same software.
- **Digital Asset Links** (`/.well-known/assetlinks.json`) proving the
  site and the app belong to the same owner — required for a TWA to
  open full-screen without a browser bar.
- **Signing:** owner-held upload key; Play App Signing for the
  distribution key. Keys are moelzy's to create and keep — never in
  GitHub, never in chat.
- **Developer account:** moelzy's own Google Play developer account
  (one-time registration fee is his step). Nothing is submitted by
  this design.
- **Release path:** internal test → closed test with named testers →
  production, only after the trademark check and moelzy's approval.
- **Target API / policy:** meet Google Play's current target-API and
  policy requirements at submission time; re-check then, as they
  change.

## Store listing design

- **App name:** Xgo Defence Bot (final name after trademark check)
- **Short description (draft):** "Defensive security control panel for
  your own website — six firewall layers, alerts, signed audit log."
- **Full description (draft points):** what it is, four screens,
  six layers + AAA, Attack Test 19/19 simulated blocks, setup steps,
  Standard $10 / Premium A$20/month pricing, honest limits (engine runs on your
  server; simulated testing; style, not certification).
- **App icon:** 512×512 PNG (from `icon.svg` artwork, original).
- **Feature graphic:** 1024×500.
- **Phone screenshots:** 1080×1920 — Home, Alerts, Layers, Buy,
  Attack Test (sample data labelled in captions).
- **Category:** Tools (or Business — decide at submission).
- **Content rating:** questionnaire at submission; expected Everyone /
  PEGI 3 style outcome for a defensive utility with no user content —
  the store decides, not this document.

## Data safety / privacy design (draft answers)

- **Account:** none required in the control panel.
- **Data collected by the app itself:** none by design — no ads, no
  analytics SDK, no visitor tracking, no location, no contacts.
- **Data on the buyer's server:** the signed audit log and block
  records belong to the buyer and stay on their server; hash-only
  logging, secrets in environment variables, never in the app.
- **Payments:** Stripe + PayPal independent checkout (web version, design only) or Google Play Billing (Play
  version) handle payment; the app never sees card details.
- **Privacy policy:** a public privacy URL is required for Play;
  draft it from this section before submission and keep it accurate.

## Pricing design

- **Standard app $10** — half the app features.
- **Premium A$20/month subscription** — full access to everything
  in the app, plus the extra features table above.
- **Complete software package** — included with the Premium
  A$20/month subscription (no separate one-time Buy Now offer).
- Web/PWA version: Stripe + PayPal Premium subscription checkout
  (being set up; see `PAYMENTS-DESIGN.md`).
- Google Play version: Google Play Billing for the same offers;
  prices shown in the buyer's local currency by the store.

## Navigation — hidden icon bar, swipe pages

- The app starts with the **icon bar hidden** (only the small
  **Show icons** handle and a page pill, e.g. “Guide · 1 of 43 ·
  swipe”, stay visible) so the page fills the phone screen.
- **Swipe left** = next page, **swipe right** = previous page,
  looping around all 43 pages, with a short slide-in in the swipe
  direction (off with reduced motion). Arrow keys do the same on PC.
- Only clear sideways swipes count (56px+, mostly horizontal, under
  700ms): up/down scrolling still works, and swipes starting on
  buttons, links, inputs or the phone mockup never change the page.
- Tap **Show icons** to bring the looping icon bar back; tap
  **Hide icons** (or swipe the handle down) to hide it again.

## Proof / tests

- Preview Phone App page (43rd page) with the tappable phone-sized
  mockup; every tab has a matching screen (tested).
- `npm test` — **232 test groups** passing, including phone-app design,
  Google Play honest-limits, manifest shortcut, buy/subscribe inside
  the phone with no fake listing link and no card fields.
- `npm run simulate` — 19/19 simulated attacks blocked, 4/4 normal
  visits allowed (loopback only, fresh bot per case).
- No phone screenshot check in this design pass — moelzy's tap-through
  of the preview Phone App page is the visual check.

## Roadmap (design only, in order)

1. moelzy tap-through of the Phone App preview page; wording/look fixes.
2. Trademark check on the name.
3. Create Stripe Payment Links + PayPal A$20/month subscription (owner-only bank/tax setup inside those accounts)
   (moelzy's payout/bank setup is his own step) and point the
   Premium button at the exact listing.
4. Google Play developer account (moelzy), signing key, AAB/TWA build,
   Digital Asset Links, listing assets, privacy URL.
5. Closed test with named testers, then production on moelzy's say-so.

All Rights Reserved — Copyright (c) Joel Garland / Xgo. Pull request
only, at least one approval from moelzy, and moelzy merges himself.

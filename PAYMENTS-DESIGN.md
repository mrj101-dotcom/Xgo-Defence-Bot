# Xgo Defence Bot — Independent Payments Design (Stripe + PayPal)

**Status: Stripe live, PayPal still being set up.** Live Stripe Payment Link: https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00 (A$20/month). No
payment is taken in the app, and no secret key, bank detail, tax ID or
password belongs in this package, in chat, or in the app. moelzy chose
independent payments (Stripe, plus PayPal) instead of relying on
Gumroad; `GUMROAD-LISTING.md` is kept as history only.

## What buyers pay

- **Standard app $10** — half the app features, 1 website.
- **Premium A$20/month subscription** — full access to everything in
  the app, complete package included (phone app + PC/Windows, Mac and
  Linux software), updates/new layers while subscribed, priority
  support, one setup check, monthly report template, up to 3 websites,
  early access. Cancel any time once live; the app returns to Standard
  half access and the downloaded copy keeps working (no remote kill
  switch on a buyer's server).

## Option 1 — Stripe (recommended main checkout)

- moelzy creates his own Stripe account (Australia), verifies identity,
  and links his own bank account for payouts **inside Stripe only** —
  never in chat, never in the app, never in this repo.
- Create Product "Xgo Decepticon Defence Bot — Premium", recurring
  Price **A$20/month** (AUD), and a Standard $10 price.
- Simplest launch: a **Stripe Payment Link** for each price. The app
  button then links straight to Stripe's hosted checkout
  (`buy.stripe.com/...`) — card details are entered only on Stripe,
  never in the app. No code and no secret key in the package.
- Buyers manage/cancel through the **Stripe Customer Portal** link.
- Payouts go from Stripe to moelzy's linked bank account on Stripe's
  payout schedule, minus Stripe fees (check current AU pricing in the
  Stripe dashboard before launch; fees/GST handling are moelzy's to
  confirm with Stripe/accountant — this design is not tax advice).
- Later upgrade (optional): Stripe Checkout + Billing with a small
  server that verifies webhooks (`checkout.session.completed`,
  `customer.subscription.updated/deleted`, `invoice.payment_failed`)
  using a webhook signing secret held **only** in that server's
  environment variables, then issues the buyer's licence/download.
  Secret keys (`sk_...`) never go in the app, repo or chat; only a
  publishable key (`pk_...`) may ever appear in web code, and Payment
  Links need neither.

## Option 2 — PayPal (second choice at checkout)

- moelzy uses his own PayPal business account and links his own bank
  account **inside PayPal only**.
- Create a PayPal subscription plan **A$20/month** (and Standard $10),
  then add the PayPal subscribe/checkout button or link beside Stripe.
  Buyers pay on paypal.com; no PayPal password or bank detail ever
  touches the app.
- Payouts withdraw from PayPal to moelzy's linked bank account, minus
  PayPal fees (check current AU merchant fees before launch).
- Later upgrade (optional): PayPal Subscriptions API with webhooks
  verified on a small server; client secret stays server-only in
  environment variables.

## How delivery + Premium access work (design)

1. Buyer taps **Premium — A$20/month** and chooses Stripe or PayPal.
2. Payment happens on the provider's hosted page only.
3. Buyer receives the download ZIPs (phone app, Windows, Mac, Linux,
   all-systems) by email/link after payment is confirmed — manually at
   first, automatically via verified webhooks later.
4. Premium extras stay active while the subscription is paid;
   cancelling returns the app to Standard half access. The downloaded
   copy keeps working — no remote kill switch.
5. Refunds/cancellations are handled in Stripe/PayPal by moelzy under
   a plain refund policy he approves before launch.

## Safety rules

- Pay only on the real provider checkout (Stripe/PayPal) — never by
  bank transfer, gift card or code sent to a stranger.
- No card fields, no bank fields, no secret keys in the app or repo.
- Test mode first (Stripe test mode / PayPal sandbox), one real A$20
  test purchase + cancel + refund before announcing.
- Google Play version, if published, must use Google Play Billing for
  in-app digital subscriptions — Stripe/PayPal buttons are for the
  web/PWA version only.
- Honest limits unchanged: military-grade *style*, not a military
  certification; engine runs on the buyer's server/computer, not
  inside the phone; script launchers, not signed native installers;
  no guarantee against every attack; "Decepticon" trademark check
  still needed before sale.

## Owner-only setup checklist (moelzy)

1. Create/verify Stripe account; link bank for payouts inside Stripe.
2. Create Premium A$20/month + Standard $10 prices; make Payment Links.
3. Create/verify PayPal business account; link bank inside PayPal.
4. Create PayPal A$20/month subscription plan + $10 option.
5. Send only the public checkout links (never keys/passwords) to be
   added to the app buttons; test buy/cancel/refund; then go live.

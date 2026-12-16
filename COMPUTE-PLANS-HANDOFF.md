# Handoff to the implementation developer: compute plans, built before the merge

*2026-12-15. For the developers who build the compute balance and the gateway (M12a), the apps' purchase sheets, server's store, Stripe and crypto paths, ur.io's products page (M13a), the enclaves (M14) and custom domains (M9). The design is entry 23 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#23-compute-plans-tiers-that-include-pro-5-credits-pay-as-you-go-and-a-month-reserved-co-118). It adds DESIGN-COMPUTE.md §48 and changes §9, §11, §14, §15 and the registers. Six Appendix D amendments carry its changes to DESIGN.md: storage, Team billing, custom domains and storage's transfer. Like entries 10 and 17, it is built now, before the merge. Part of M12a's balance is already built to the current §9, and changes here. The end-to-end tests are the integration test developer's: [COMPUTE-PLANS-E2E-HANDOFF.md](COMPUTE-PLANS-E2E-HANDOFF.md).*

## What was decided

On 2026-12-15 the owner set the compute plans (CO-118 to CO-128) and answered the entry's 24 questions one at a time (CO-124, CO-129), nineteen with the recommended option, and later the products page's three copy questions (CO-129): credits for enclaves and models, and local and self-hosted, on every plan (Q-TIER-25), the "Mail and indexing enclave" (Q-TIER-26), and "Local islands" kept (Q-TIER-27). No question is open. Then the owner put custom domains (CO-130) and the TLS edge, mail, IP routing and connected harnesses (CO-131) on every plan. Q-TIER-19, "Before the merge (Recommended)", is why this is built now. The decisions are D-TIER-1 to D-TIER-27 ([§48.21](DESIGN-SECOND-PASS.md#4821-decisions)), all decided; in short:

- **Six plans, in one order:** Community, Pro, Compute Mini, Compute Pro, Compute Ultra, Team (D-TIER-10).
- **Three monthly tiers:** $14.99, $29.99 and $99.99, one price in every app, store and on Stripe, no yearly (D-TIER-1). Each includes Pro (D-TIER-2). Each month grants the mail enclave's month on `cpu-1` plus 5, 15 or 70 compute credits (D-TIER-12).
- **Credits:** $5 steps at one price, by card or crypto, only through URnetwork's own checkout (D-TIER-3, D-TIER-13, D-TIER-14).
- **Pay as you go:** a metered Stripe subscription, set up on the web, replacing §9.8's threshold top-up (D-TIER-9, D-TIER-19).
- **A Team:** one shared balance, optionally billed by usage with its seats (D-TIER-8, D-TIER-20).
- **Storage:** Community and Pro keep it on local islands. The compute plans and Team keep it hosted, at charge kind 7 `storage`, $0.05 a GB-month. Its transfer counts against the transfer balance, and unpaid storage is deleted 30 days after suspension (D-TIER-11, D-TIER-25).
- **Enclaves:** the month reserve (D-TIER-6, D-TIER-15). `cpu-1` and `cpu-2s`, with the indexer's default on `cpu-1` (D-TIER-7, D-TIER-16).
- **Selling it:** the upsell (D-TIER-4, D-TIER-17), compute after onboarding (D-TIER-5), the one price list (§48.12, D-TIER-24) and the products page with its stack (D-TIER-21).
- **Every plan:** custom domains and the network's other features (D-TIER-26, D-TIER-27).

## Read first

1. Entry 23's Summary and "When it lands".
2. [§48.4](DESIGN-SECOND-PASS.md#484-the-plans-six-in-one-order) to [§48.12](DESIGN-SECOND-PASS.md#4812-the-price-list): the plans and what each includes, the tiers and their grant, Pro, credits, crypto, pay as you go, Team, storage and the price list.
3. [§48.13](DESIGN-SECOND-PASS.md#4813-the-month-reserve) to [§48.19](DESIGN-SECOND-PASS.md#4819-who-sees-what): the month reserve, the shapes, the upsell, onboarding, the ledger and routes, the surfaces, who sees what.
4. [§48.21](DESIGN-SECOND-PASS.md#4821-decisions) and [§48.22](DESIGN-SECOND-PASS.md#4822-questions): D-TIER-1 to D-TIER-27, Q-TIER-1 to Q-TIER-27.
5. The entry's change items 7 to 43 (DESIGN-COMPUTE §9, §11, §14, §15) and 50 (Appendix D, DESIGN.md's amendments); its DESIGN-UI.md items for the screens.
6. The entry's Tests: TIER-1 to TIER-22, and PAY-1 and PAY-3 as they now read. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code | Milestone |
|---|---|---|---|---|
| 1 | Custom domains on every plan: TXT verification, certificates by the CSR proxy and DNS-01, owner decision 39's CAA pin and entry 11's mail records checks on every plan's domains. Each host counts within its plan's `dns_entries` and `tls_endpoints`. Community's custom-domain mail stays under 5 connections a day, after a verified account. A downgrade withholds hosts only past the new quotas | §48.4; D-TIER-26, D-TIER-27; item 50 | the api's `network_domain` routes and their Team check (DESIGN §7.6, §12.8), certs, tlsedge, smtpedge; tls_api.go's and smtp_dkim_keys.go's "Team custom" rows keep their logic and lose the Team limit | M9 |
| 2 | The store products: `compute.mini.monthly`, `compute.pro.monthly` and `compute.ultra.monthly`, in URnetwork Pro's subscription group as its higher levels (Pro, then Mini, Pro, Ultra). Pro's yearly stays; Team is its own product. No consumables, no yearly, no regional price | §48.5, §48.6; D-TIER-1, D-TIER-18; items 12 to 14 | compute_products.go, today `compute.credits_<n>` and `compute.monthly_<n>` in a group of their own; compute_client.go's `registerComputeStoreProducts` and `ComputePack`; App Store Connect, Play Console, each app's purchase sheet | M12a |
| 3 | Pro through a tier: each tier period writes a supporter `subscription_renewal` row, market `compute_tier`, with `paid_end_time`. The store notifications grant Pro for `compute.*`. On Stripe a tier replaces the network's Pro subscription, prorated. Pro grants no credits | §48.6; D-TIER-2, D-TIER-18; item 13 | server: model/pro_grant_cycle_model.go, model/store_notification_flow_model.go, the Stripe webhook's compute branch; server/PRO-GRANT-CYCLE.md | M12a |
| 4 | The month's grant: one kind-2 lot, the cheapest verified `cpu-1` for 730 hours plus 5, 15 or 70 credits, read from the catalog at each renewal, the mail enclave's month reserved from it first | §48.5; D-TIER-12; item 19 | controller/compute_auto_renew.go's monthly mode becomes the tiers; controller/compute_lot.go | M12a, the reserve M14 |
| 5 | Credits by card: $5 steps, $5 to $500, Checkout in payment mode; §9.11's limits as they are | §48.7; D-TIER-3, D-TIER-13; items 11, 12, 37 | controller/compute_checkout.go, today §9.5's packs | M12a |
| 6 | Crypto credits: `item_id` `compute_credits` with `quantity` 1 to 20 on `POST /pay/crypto/intent`. Each credited invoice is one purchase lot, market 6 `crypto`, `market_ref` the invoice id. An orphaned payment reverses its lot. No new-account limits; the daily load and the $10,000 cap stay; refunds are credits. x402: market 7, an agent's own network only, $5 steps within its daily budget | §48.8; D-TIER-14; items 9, 24, 25 | server: controller/crypto_pay_controller.go, controller/crypto_pay_credit.go, server/docs/CRYPTO-PAY-API.md; here controller/compute_lot.go and controller/compute_payer.go | M12a |
| 7 | Pay as you go: a metered Stripe subscription that only ur.io's signed-in page sets up, by Checkout in setup mode. Below T ($5) one $5 block: a kind-5 lot credited at once and recorded as usage. Stripe's billing threshold ($50, no higher until the first invoice is paid) and the month's cap ($200). A failed invoice suspends it; a final failure reverses its blocks. §9.8's threshold mode goes | §48.9; D-TIER-9, D-TIER-19; items 9, 10, 19, 20, 37 | controller/compute_auto_renew.go (threshold mode out), controller/compute_checkout.go, a `compute_paygo` table in model/compute_schema.go; routes `GET` and `POST api/compute/paygo` | M12a |
| 8 | Team usage billing: pay as you go as a metered item on the Team's own subscription, invoiced with its seats. A tier is allowed too, its grant drawn first | §48.10; D-TIER-8, D-TIER-20; item 50 | server's Team subscription (DESIGN §20.9), `config/<env>/stripe.yml` | M12a |
| 9 | Storage: charge kind 7 `storage`, hourly from evs's report of each network's logical stored bytes, at 0.05 ÷ 730 credits a GB, no budget, a Storage line in the spend view. Its transfer counts by §20.6's evs usage batches: headers and bodies after TLS, ciphertext as it crosses. At suspension it goes read-only with the wizard offered, and is deleted 30 days later after warnings at 14, 7 and 1 days. Pro's stores go local, under owner decision 816's rules | §48.11; D-TIER-11, D-TIER-25; items 16, 21, 26, 50 | controller/compute_book.go and the settle path (a new kind), model/compute_schema.go, evs's stored count and usage batches | M12a |
| 10 | The month reserve: the `compute_reserve` table, made at create or start and drawn by that enclave's intervals alone. An early end returns the rest to the balance, to the second. It follows incarnations and renews with a 3-day warning. It is on by default for the indexer and kept enclaves, and the projection's `available` leaves it out. It replaces `compute_account`'s indexer reserve | §48.13, §48.17; D-TIER-6, D-TIER-15; items 10, 17, 18, 22, 33 to 36, 39, 42 | model/compute_schema.go and model/compute_rows.go (`indexer_reserve_nano_usd` goes), model/compute_book.go, controller/compute_state.go, the orchestrator | M14 |
| 11 | The shapes: `cpu-1` (1 vCPU, 2 GiB, 10 GiB) and `cpu-2s` (2 vCPU, 4 GiB, 10 GiB) in the catalog. Cathedral's rooms `sealed-1x2` at $0.005 and `sealed-2x4` at $0.01 an hour. The indexer defaults to `cpu-1`, and the setup offers `cpu-2s` past 5 mailboxes. The fit test (TIER-12) | §48.14; D-TIER-7, D-TIER-16; items 32 to 36 | computeservice/provider_enclave_cathedral.go's `Templates`, today `cpu-2` on `sealed-4x8` and `cpu-4` on `sealed-8x16`; sidecartest/computetest/enclave_provider.go's shapes | M14 |
| 12 | The upsell: `Compute().Upsell(action)` and the `compute_needed` SidecarEvent. Only an action whose hold or reserve the balance can't cover opens a sheet. The sheets are T63 to T67, and Ask your admin goes through `POST api/compute/request`. The gateway's answers name the fix. A dismissed sheet stays away a day | §48.15; D-TIER-4, D-TIER-17 | compute_client.go, compute_events.go, the gateway's `insufficient_quota` and `billing_error` text, the apps | M12a |
| 13 | Onboarding and the first suggestions: no plan during onboarding; T68's three suggestions | §48.16; D-TIER-5, D-TIER-21 | the apps | M12a |
| 14 | The CLI and sdk: `ur compute plan [--prices]`, `buy <usd> [--crypto <coin>]` and `paygo`, and `ur enclave reserve`. `Compute()` gains `Tiers`, `Subscribe`, `BuyCredits`, `Paygo`, `Reserve`, `Request` and `Upsell`; `Packs` and `AutoRenew` go | §48.18; items 41 to 43 | compute_client.go, compute_client_api.go, the CLI | M12a, the reserve M14 |
| 15 | The price list and the products page: `GET api/compute/tiers` serves the plans, grants and every price from the catalog, and the page, the apps and `ur compute plan --prices` read them live, hardcoding none. ur.io/products follows design/mocks/ui-products-compute.html, and design/mocks/ui-products-final.html once built, which combines both mocks: the hero (badge, "Privacy Super App", one sentence), the six cards in one row with Compute Pro recommended, the row on credits, pay as you go, and local and self-hosted on every plan, "Compare plans" with the owner's encryption line, the scoped audit link, the mail and indexing enclave's row, Community's and Pro's "Self-service cloud, or on credits" and "Local islands", and the note that every plan can buy credits, What credits buy, its line "Cached input costs a tenth of input" shown only for models whose seller's bill confirms it (entry 25, D-CACHE-25), and the two new plan questions. Its stack follows design/mocks/ui-products-stack.html: ExplodedConnect's three app layers on top, the six infrastructure decks L8 to L3, the SDK at L2 right above IP routing at L1, the network reveal and the privacy rings, the selected layer opening like an accordion, the lime beam rising from the base at the bottom, captioned "Privacy with no bounds", with new strings and parity baselines, the tab bar lifted by `translateZ(1px)` and PageHero's `text-wrap: balance` | §48.4, §48.12 (the one price list); D-TIER-10, D-TIER-11, D-TIER-21, D-TIER-24; the DESIGN-UI.md items on the products page and its stack; Q-TIER-25 to Q-TIER-27, decided (CO-129) | mmm: ur.io's Products.jsx, en.json and ExplodedConnect.jsx; both mocks | M13a |

The order:
1. Item 1 with M9.
2. Items 2, 3, 5 and 6, what is sold; then items 7 and 8; then items 4, 9, 12, 13 and 14. All with M12a.
3. Item 15 with M13a.
4. Items 10 and 11 with M14.

Each milestone's exit adds its TIER tests passing.

## What changes in code already built

- **compute_products.go** (BAL-M12-09): the consumables and `monthly_<n>` go. It holds the three tier products in Pro's group, and they grant Pro, so its rule "a compute.* product never grants Pro" goes.
- **controller/compute_checkout.go** (BAL-M12-08): packs become $5 steps; a tier is Checkout in subscription mode, replacing Pro.
- **controller/compute_auto_renew.go** (BAL-M12-11): the threshold mode becomes pay as you go, and the monthly mode becomes the tiers.
- **compute_client.go**: `ComputePack` and `Packs` become `Tiers`.
- **The model:** `compute_account.indexer_reserve_nano_usd` becomes the `compute_reserve` table. Lot kind 5 and markets 6 and 7 are new, and so is charge kind 7.
- **Cathedral's templates and the fake enclave provider** gain `cpu-1` and `cpu-2s`.
- **Tests:** PAY-1 and PAY-3 change now. The E2E note gives their text.

## What follows the current documents until the fold

- DESIGN-COMPUTE.md and DESIGN.md stay as they are until the second pass folds entry 23. Build these parts from the entry, as entries 10 and 17 are built.
- Where they disagree, the entry governs these points alone:
  - §9.5's packs and consumables, §9.8's modes, §9.9's 7-day reserve, §11.5's shapes and §11.10's indexer;
  - DESIGN §20.4's storage, §20.6's evs row for a compute plan's storage, §20.9's Team billing;
  - the "Team only" lines on custom domains (R-CTX-20, R-DNS-3, R-TLS-6, D-DNS-9, owner decision 39).
- Everything else follows the current documents.

## What waits, and on whom

- **Counsel** reads Apple's guideline 3.1.3(b) and Play's virtual-currency rule before the store products are submitted (§19.2). If either bars web credits from being spent in a store build, the store builds sell the tiers alone (§48.7).
- **Two measurements before launch,** neither blocking a build:
  - Pro's monthly cost for each subscriber, a note for the owner (Q-TIER-12);
  - the storage cost per GB stored against $0.05 (Q-TIER-20).
- **Cathedral's gate** (G-PROV-cathedral) before `cpu-1` sells at its price. Until a provider passes, the mail enclave is offered as today's design allows.
- Appendix K gains no row: no piece of the entry holds a person's call while it waits.

## Rules that are easy to miss

- **One price.** No regional tier for compute, and no store-priced credit.
- **No credits in a store.** A store build shows them only through a link to web checkout, where its store allows one.
- **Pay as you go is set on the web alone.** No app and no `ur` command sets it; they show its state.
- **A reserve returns to the balance, never to a card.** Running time is per second, so the return is exact to the second.
- **Storage transfer is ciphertext.** Count what crosses evs, headers and bodies after TLS. Never a plaintext size, and never the `storage` charge's bytes at rest.
- **Community's custom-domain mail keeps Community's caps,** with a verified account before the first send.
- **Plan contents in credits.** UI copy names what each plan includes in compute credits, never dollars, and private models per 10 million tokens.
- **Names.** "Compute Mini", "Compute Pro", "Compute Ultra"; "Pro" alone is the network plan, "UR Pro" on the site.
- **No agent buys,** but by x402 for its own network within its daily budget.
- **The encryption line** is the owner's, word for word. The audit is only its own scoped link (Q-OB-29).

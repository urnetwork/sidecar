# Handoff to the integration test developer: compute plans

*2026-12-15. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Twenty-two tests joined: TIER-1 to TIER-22. Two existing tests changed: PAY-1 and PAY-3. The design is entry 23 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#23-compute-plans-tiers-that-include-pro-5-credits-pay-as-you-go-and-a-month-reserved-co-118), whose Tests section holds every test's text. The implementation developer's note is [COMPUTE-PLANS-HANDOFF.md](COMPUTE-PLANS-HANDOFF.md).*

## What changed

- The owner set the compute plans: Compute Mini, Pro and Ultra at $14.99, $29.99 and $99.99 a month, each with Pro (CO-118 to CO-123). The rest of what was set:
  - credits in $5 steps by card or crypto;
  - pay as you go, a metered Stripe subscription (CO-124);
  - hosted storage at $0.05 a GB-month for the compute plans and Team, local islands for Community and Pro (CO-125, CO-126);
  - the tables' wording (CO-127, CO-128);
  - custom domains and the network's features on every plan (CO-130, CO-131).
- The owner answered the entry's 24 questions (CO-129). Q-TIER-19, "Before the merge (Recommended)", builds it now.
- So the TIER tests gate version 0, like entry 10's TEEP, entry 17's UPD and HIMP-12. Their milestones are the current design's:
  - TIER-22 at M9, in wave 4;
  - TIER-1 to TIER-8, TIER-13 to TIER-17 and TIER-19 to TIER-21 at M12a, in wave 5;
  - TIER-18 at M13a, in wave 5;
  - TIER-9 to TIER-12 at M14, in wave 6.
- Once all twenty-three entries are folded, section 10 plans 499 tests: 213 P0, 267 P1 and 19 P2. Version 0's gate grows from 162 tests to 184.
- Fourteen are P0: TIER-1 to TIER-3, TIER-5 to TIER-12, TIER-16, TIER-19 and TIER-21. Each guards what a person pays for and trusts: the right sheet, the right price, Pro included, credit given once, a month kept, and storage and its transfer charged as said.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [TIER-1](DESIGN-SECOND-PASS.md#tier-1) | With no plan, an action the balance can't cover opens the tier sheet, the smallest covering plan chosen; local models never do | FakeStores; FakeInferenceProvider; FakeEnclaveProvider |
| [TIER-2](DESIGN-SECOND-PASS.md#tier-2) | On a plan, the next one, prorated in the store or on Stripe that sold it; elsewhere, where to change it | FakeStores with upgrades, downgrades and a doubled report |
| [TIER-3](DESIGN-SECOND-PASS.md#tier-3) | At Ultra, credits where the build and storefront can buy them, else the renewal date | FakeStores; builds and storefronts of each kind |
| [TIER-4](DESIGN-SECOND-PASS.md#tier-4) | Only what the balance can't cover opens a sheet: never a budget or `held`; once a day after Not now | FakeInferenceProvider |
| [TIER-5](DESIGN-SECOND-PASS.md#tier-5) | Credits in $5 steps at one price; limits; Ask your admin for a member who can't buy | FakeStores; live: Stripe test mode |
| [TIER-6](DESIGN-SECOND-PASS.md#tier-6) | A crypto invoice credits once, at most $100; no new-account limits; the daily load holds; an orphan reverses; x402 within budget | **a fake crypto rail** (new) |
| [TIER-7](DESIGN-SECOND-PASS.md#tier-7) | Each store and Stripe sell exactly the three monthly plans, in Pro's group, at one price | FakeStores; live: the App Store sandbox, Play's test track |
| [TIER-8](DESIGN-SECOND-PASS.md#tier-8) | Every plan includes Pro through its cycle chain; Pro bought elsewhere runs on; Pro grants no credits | FakeStores; Pro's chain on the stack |
| [TIER-9](DESIGN-SECOND-PASS.md#tier-9) | A reserved month: model use can't touch it; an early stop returns the rest to the second | FakeEnclaveProvider; FakeInferenceProvider; a test clock |
| [TIER-10](DESIGN-SECOND-PASS.md#tier-10) | The reserve follows a restart, renews, and warns 3 days ahead | FakeEnclaveProvider; a test clock |
| [TIER-11](DESIGN-SECOND-PASS.md#tier-11) | A renewal reserves the mail enclave's month first; the rest carries over; the grant follows the cheapest `cpu-1` | FakeStores; FakeEnclaveProvider; a test clock |
| [TIER-12](DESIGN-SECOND-PASS.md#tier-12) | The indexer fits `cpu-1` for five mailboxes of five years; `cpu-2s` past that | FakeEnclaveProvider with `cpu-1` and `cpu-2s`; the MX world |
| [TIER-13](DESIGN-SECOND-PASS.md#tier-13) | A Team's one balance under budgets; Ask your admin reaches only those who may buy | FakeInferenceProvider; FakeStores |
| [TIER-14](DESIGN-SECOND-PASS.md#tier-14) | Codex and Claude Code get their own answers naming the fix; the apps show the sheet | recorded harnesses |
| [TIER-15](DESIGN-SECOND-PASS.md#tier-15) | No plan in onboarding; Burner, Bot, then compute | the apps' sdk |
| [TIER-16](DESIGN-SECOND-PASS.md#tier-16) | Pay as you go's blocks, its $50 threshold and first-invoice limit, the cap, a failed invoice; set only on the web | FakeStores with metered usage and billing thresholds; a test clock; live: Stripe test mode |
| [TIER-17](DESIGN-SECOND-PASS.md#tier-17) | A Team's usage billing with its seats, a plan's grant first | FakeStores; a test clock |
| [TIER-18](DESIGN-SECOND-PASS.md#tier-18) | Six plans in one order everywhere; the hero, the owner's encryption line, the audit apart, the comparison's rows; the stack's eleven layers and its network, the selected layer's gaps widening, the beam at the bottom, settled exploded under reduced motion | Node; a headless browser; the /products parity baselines, re-taken |
| [TIER-19](DESIGN-SECOND-PASS.md#tier-19) | Storage charged hourly on logical bytes; Community and Pro local; read-only at suspension, deleted 30 days later after warnings at 14, 7 and 1 days | a test clock |
| [TIER-20](DESIGN-SECOND-PASS.md#tier-20) | The price list is each provider's price × 1.20, models per 10 million tokens, read from the catalog | FakeInferenceProvider; FakeEnclaveProvider; a test clock |
| [TIER-21](DESIGN-SECOND-PASS.md#tier-21) | Hosted storage's transfer debits the transfer balance by ciphertext at evs; a local island's counts once, as network transfer | a test clock; a recorder of evs's transfer counts |
| [TIER-22](DESIGN-SECOND-PASS.md#tier-22) | Community has custom domains as Team does, with certificates, CAA, records checks and Community's send caps; TLS edge, IP routing and connected harnesses on every plan | the fake DNS host; Pebble; the MX world |

## The changed tests

- **PAY-1** buys Compute Mini in the App Store and $10 of credits on the web by card and $5 by crypto, in place of packs. Its holds name the plan's grant and the credits, and its statement lists each month reserved and returned. Its uses gain `Tiers`, `Subscribe` and `BuyCredits`, and its outside parties a fake crypto rail.
- **PAY-3** has pay as you go on, its cap $15, and an indexer with its month reserved. A block comes at each fall below T, none past the cap; the failed invoice suspends pay as you go and reverses its blocks. Past the grace every enclave with no month reserved stops, the indexer running on its month.
- Both read in full in the entry's block "PAY-1 and PAY-3, changed now". Test them as they read there from now, not as INTEGRATION.md reads.

## patch33, and how to render it

- `patch33_tier.py` goes into e2e-plan when the entry is folded. It runs only after `patch32_himp.py`, whose words it anchors on, and so after patches 14 to 32 in order.
- On a copy: apply patches 14 to 32, then run `python3 patch33_tier.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses before patch32, a second time, and without `--into`, writing nothing.
- It adds `specs24.txt`, which spec.py reads after `specs23.txt`. CO-124 and CO-129, the owner's answers, stay outside the check's universe.
- Never run e2e-plan's `insert.py`.
- Until the fold, build the tests from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

[INTEGRATION-SECOND-PASS.md](INTEGRATION-SECOND-PASS.md#4-what-the-harness-needs) lists these for TIER-1 to TIER-22; the new ones are marked as it marks them.
- **FakeStores** (`computetest.NewFakeStores`), grown to sell:
  - the three compute products in Pro's subscription group, with upgrades and their proration and the stores' billing retries;
  - Stripe Checkout for a tier and for credits in $5 steps;
  - a metered subscription with usage records, billing thresholds, a failed and a finally failed invoice, and Team seats.
- **A fake crypto rail** (new): it takes `compute_credits` with a quantity, and credits an invoice, credits it twice, and orphans one at its final depth.
- **FakeEnclaveProvider** with `cpu-1` and `cpu-2s` at Cathedral's room prices, and a recorder of each reserve's draws.
- **FakeInferenceProvider**, whose price a test can raise, for the catalog's daily read.
- **The fake DNS host** and **Pebble**, for TIER-22's custom domain on Community, and **the MX world** for TIER-12's and TIER-22's mail.
- **A recorder of evs's transfer counts**, for TIER-21.
- **A test clock**; recorded harnesses; Node and a headless browser for the products page.
- **Live legs:** Stripe's test mode for TIER-5 and TIER-16, the App Store's sandbox and Play's test track for TIER-7.

## Rules

- **Stores and Stripe are fakes on `stack`.** Live legs use test accounts and test mode only, never a production product or price.
- **One price.** Assert that no store, storefront or Stripe price differs from the plan's, and that no consumable or yearly compute product exists.
- **Credits are given once.** Every replayed webhook, notification or invoice credits nothing more.
- **A reserve returns to the balance.** Assert no card refund, and the return exact to the second.
- **Transfer is ciphertext.** Assert that evs's counts match the sealed bodies and framing, and that nothing reports a plaintext size.
- **No agent buys,** but x402 within its budget; assert refusals elsewhere.
- **Copy.** Plan contents in compute credits, never dollars; the encryption line word for word; "audited" only in its scoped link.
- **The gate.** TIER-1 to TIER-22 gate version 0 at their milestones (10.7). A failing test is never weakened, skipped or retried into a pass.

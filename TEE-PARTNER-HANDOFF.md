# Handoff to the implementation developer: TEE inference at launch, Partner P and Chutes

*2026-12-07, amended 2026-12-08. For the developer who builds the compute service, the attestation verifier and the remote inference path. The design is entry 10 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#10-tee-inference-at-launch-partner-p-and-chutes-paid-in-gamma-co-82-co-84-co-85-co-97). It changes DESIGN-COMPUTE.md §2 to §6, §9, §10, §14, §18, §19 and the registers. Unlike the second pass's other entries, it is built now, with the current build, before the merge. No code has changed. The end-to-end tests are the integration test developer's: [TEE-PARTNER-E2E-HANDOFF.md](TEE-PARTNER-E2E-HANDOFF.md).*

## What was decided

On 2026-12-07 the owner asked to get a partner's TEE models ready for launch (CO-82): "I also want to give a partner called [Partner P] the ability to get their tee models ready in time for our launch." The partner has no Bittensor subnet, so the owner added: "[Partner P] doesn't have a subnet so drop the gamma requirement for them". The owner then asked for Chutes too (CO-84): "can we add chutes also for lajunch?". Later the same day came the first decision on how to pay Chutes (CO-85): "we can pay chutes with usdc. unblock it".

On 2026-12-08 that changed (CO-97). Chutes' own pages say gamma went live on Chutes on 2026-11-27, and none of them names USDC. The owner chose "Gamma first, USDC fallback (Recommended)": "Return to the original gamma route now that SN64 has it: pay Chutes in gamma from the compute balance, as every Bittensor provider. Keep USDC as the fallback, used only if Chutes confirms it in writing (wait K-112)."

The partner's name is withheld until it agrees to be named. The design calls it **Partner P**, and its slug `partner-p`. Never put either in anything a person sees (below).

The owner's answers (CO-83, CO-97):
- **Built before the merge.** "Yes, build before the merge (Recommended)": the TEE path, the attestation checks and Partner P's adapter move from M15 to M12b, and the TEEP tests gate launch.
- **Launch waits for a TEE provider.** "Keep the gate as it is: launch holds until Partner P or Chutes passes, even if that moves the merge by months."
- **Chutes' adapter now.** "Build it now (Recommended)": it is built with the shared TEE path, so Chutes joins the day its gate passes.
- **Chutes, paid in gamma, under its public terms.** Chutes is paid in gamma from the compute balance, as every Bittensor provider is (CO-97). USDC is a fallback: it is used only once Chutes confirms in writing that it takes USDC from us, and only while gamma can't pay it. Chutes needs no signed agreement: "No, launch under their public terms". Its use counts as embedding under its terms' §9.1, with its DPA. The owner accepted what those terms don't promise: notice before suspension, a rate on the evidence endpoint, and an SLA. Paying in gamma changes none of that.
- **AP is fine.** "Yes, launch at AP (Recommended)": if Partner P's evidence proves only its base image, its models launch at AP, labeled so.
- **No audit hold.** "Launch now, audit after (Recommended)": no TEE provider's models wait for the external audit of the attestation code. The audit follows the merge, and the disclosures say it is pending until it passes.
- **Naming is required.** "No, naming is required (Recommended)": Partner P's models reach no one until it agrees to be named.

## What Chutes' gamma service offers (read 2026-12-08)

- Its service document, `api.chutes.ai/gamma/services.json`, names SN64's publisher hotkey, a gamma payment signed by btauth/1, and a balance endpoint, `/gamma/balance`.
- The first gamma our hotkey spends at Chutes' service hotkey opens our account there. There is no sign-up and no API key. Chutes credits 1 gamma as $1, within a few finalized blocks.
- A request the balance can't cover gets a 402, and no work is done.
- Its gamma API documents only the OpenAI-compatible routes, `/v1/chat/completions` and `/v1/completions`. A TEE model never takes those (D-TEEP-4). So the gate must show that the E2E routes, `/e2e/instances` and `/e2e/invoke`, are paid from the same balance: by btauth/1 under our hotkey, or by an API key on the account the spend opened. Check this early with a small test spend. If they aren't, that is K-112's case: the owner hears, and only Chutes' written word on USDC lets the fallback pay meanwhile.

## Read first

1. Entry 10's Summary and "When it lands".
2. §4's items:
   - E5 and E5d: gamma for Chutes, and direct payment for Partner P in US dollars and Chutes' USDC fallback (items 22 to 24);
   - Chutes' gamma and verdict in §4.4 (items 25 and 27), Partner P's row (item 28), and §4.4's items 2, 6 and 7 (items 31 to 33);
   - the adapter's `Payment()` (items 36, 37);
   - Chutes' gate and Partner P's, G-PROV-chutes and G-PROV-partner-p (items 38 to 43);
   - D-TEEP-1 to D-TEEP-10 and Q-TEEP-1 to Q-TEEP-14 (items 49, 54); Q-TEEP-12 says when the fallback is used.
3. §5's items 58 to 72: Partner P's evidence block, the checks for every TEE provider, the policy's providers line and codenames, the `partner-p-e2e-v1` scheme, beacon nonces at M12b, the tunnel.
4. §6.6's items 75 to 79: one TEE path for every provider, only TEE routes, Partner P's instance, the usage inside the ciphertext.
5. §10's items 83 to 98: Chutes in gamma on 10.4's jobs, its credential, its rate, a spend not credited; then §10.10's items 94 to 96: paying Partner P in US dollars, Chutes' gamma service and its USDC fallback, and `compute_direct_topup`.
6. §19's items 107 to 133: M12b's scope and exit, M15, the gates, the order and the effort.
7. Appendix K's K-104 to K-112 (items 160, 161): what waits on Partner P, the audit, and Chutes' written word on USDC.
8. The entry's Tests: TEEP-1 to TEEP-11, and MODEL-4 at M12b. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | One TEE path for every provider: the policy's provider line names the evidence and instance-list endpoints, the provider id each model is pinned to, the binding scheme, the E2E envelope, the headers and the TEE invoke route | §6.6 (items 75 to 79); §5.4 (item 62) | the remote path's TEE half, registered as `infer_provider.go`'s direct halves are; the policy types in `attest_policy*.go` |
| 2 | The device's checks: TDX quotes, SEV-SNP reports, the binding schemes, and GPU evidence through NRAS, with the broker forwarding so NVIDIA sees URnetwork's address | §5.3, §5.5 (items 58 to 61, 64, 65) | new `attest_*` files beside the policy's, on google/go-tdx-guest and google/go-sev-guest, vendored and pinned |
| 3 | Beacon nonces: the broker fetches evidence per instance per 2-minute window on a drand round, which the device checks; a refused fetch backs off, and a call with no verified instance fails `capacity` with a retry time | §5.6 (item 66); D-TEEP-10 | the broker's evidence fetch and the device's verifier |
| 4 | The broker's TEE half: the tunnel's allowlist entries, `prepare` with the instances' keys and one-use nonces, the relayed invoke, holds settled from the clear usage | §5.7 (items 67, 68); §6.6; §9.7 | `computeservice`: the `ComputeProvider` interface's `InstanceKeys`, `Evidence`, `Invoke` and `Usage` (computeservice/provider.go) |
| 5 | Chutes' adapter: its evidence wrapper (the per-VM certificate, whose key the quote names, and its RSA signature), `chute_id` pins, its ML-KEM-768 envelope, `/e2e/instances` and `/e2e/invoke`, each relayed call authorized by btauth/1 under our hotkey, or by an API key on the gamma account if the E2E routes ask one; a development account, paid by a test hotkey's gamma, for CI and staging until its gate passes | §4.4; §6.6; §10.10 (item 96); D-TEEP-5 | an adapter beside `provider_engy.go`; its device half for the slot `infer_provider.go` names for PROV-M15-01, now built at M12b |
| 6 | Partner P's adapter: its evidence, scheme, envelope, invoke and usage, as its answers give them | §4.7 (item 42); §5.5; §6.6 | a second adapter on item 1's path, started once Partner P commits in writing |
| 7 | Chutes in gamma: `Payment()` in its gamma form for SN64, with Chutes' service hotkey read from its service document at each gate, never a constant; §10.4's mint, spend and forecast for it; `/gamma/balance` read hourly; a 402 or a hold the balance can't cover answered `capacity`, the spend job running at once; the day reconciled against `GammaSpent` and the balance | §10.4 to §10.7, §10.10 (items 84 to 96); G-PROV-chutes (item 39) | `ComputeProviderPaymentGamma` (computeservice/provider.go:499); `compute_gamma.yml`'s triple for SN64; `compute_gamma_mint`, `compute_gamma_spend` and `compute_reconcile` |
| 8 | Direct payment: `Payment()`'s direct form, the hourly balance read, `compute_direct_topup`, the reconciliation, `capacity` when an account can't cover a hold, and the stop. Partner P is paid in US dollars by its agreement's rail. Chutes' USDC fallback runs on the same code, from the treasury's Coinbase Prime account to the one deposit address Chutes names. Build it and test it on NewFakeBase, but switch it on only once K-112 clears, and only while gamma can't pay Chutes | §10.10 (item 96); §10.7; §14.5; Q-TEEP-12 | `ComputeProviderPaymentApiKey` (computeservice/provider.go:502); a new taskworker job; `compute_reconcile` |
| 9 | Disclosures: `inference:partner-p`'s draft; the audit line in it and in Chutes' text, with Chutes' terms line; the production signer refusing a codename; each release's strings scanned | §2.8 (items 13 to 17); §5.4 (item 63) | the policy pipeline (`attest_policy_build.go`); the disclosure registry |
| 10 | The catalog: both providers' `tee` entries under their slugs, a codename refused by §6.3's slug rule | §6.3 | `infer_catalog*.go`, `infer_name.go` |

Everything is M12b, before the merge. The order:
1. Items 1 to 4, on Chutes' formats and FakeInferenceProvider's TEE half.
2. Items 5 and 7, with the path. A small test spend at Chutes' service shows early whether its E2E routes take gamma. Chutes can pass its gate as soon as they do and the technical checks pass.
3. Items 8, 9 and 10, beside them.
4. Item 6, once Partner P commits in writing.

Paying Chutes in gamma rather than USDC changes no estimate: its deposit, mint and spend are §10's jobs configured for SN64, and btauth/1 on its routes is part of its adapter.

M15 keeps GPU enclaves, the local GPU verifier, custody lists and A2. M12b's exit adds TEEP-1 to TEEP-11.

## What waits, and on whom

Each is a row of Appendix K, of cause `outside`: it holds only what it names, and the rest of the build goes on. At a deadline, that provider's models wait, and so does the merge, until Partner P or Chutes passes (CO-83). The owner hears.

| Wait | What it holds | Needed by |
|---|---|---|
| K-104: Partner P's platform and models | its catalog entries and model pins | 8 weeks before the merge |
| K-105: attestation | the `partner-p-e2e-v1` layout, its profiles and roots, A1 or AP | 8 weeks before the merge |
| K-106: encryption | its envelope, tunnel entry and rate | 8 weeks before the merge |
| K-107: API and capacity | its invoke and error mapping | 8 weeks before the merge |
| K-108: usage, prices and payment | its prices, `Payment()`, the top-up's rail | 8 weeks before the merge |
| K-109: terms and naming | its disclosure, E6, its name everywhere | the merge |
| K-110: testing | its vectors and the live legs | 8 weeks before the merge |
| K-111: the external audit | the disclosures' audit line | 90 days after the merge |
| K-112: Chutes' written word that it takes USDC from us (a deposit address, a test top-up credited), asked now; with it, if the test spend shows the E2E routes can't be paid from gamma, whether they will be | the USDC fallback alone; Chutes' models only where gamma can't pay its TEE routes | 8 weeks before the merge, where gamma can't pay Chutes' TEE routes; else none |

## Rules that are easy to miss

- **No codename reaches a person.**
  - "Partner P" and `partner-p` live in the staging policy alone.
  - The production signer refuses any line, text, translation or name holding one.
  - Its name and slug go in by one rename once it agrees, and the slug has no hyphen.
- **The device chooses the instance.** It reads the instance list and evidence over its own TLS through the tunnel, takes keys only from instances whose evidence binds them, and refuses a `prepare` that covers fewer than half the listed instances.
- **Only TEE routes.** A TEE request goes only to the invoke route the policy pins. An answer from anywhere else is `tee_unverified`, and nothing falls back to another route, model or provider. Chutes' gamma API lists only its plain routes; never send a TEE model's request there.
- **Chutes stays out of production until its gate passes.** That means gamma that credits our hotkey and pays its TEE routes, and the gate's technical checks; no agreement.
- **No USDC without Chutes' word.** Until K-112 clears, no USDC is sent to Chutes and no deposit address is whitelisted. Moving Chutes to its fallback and back is configuration, with no release. The chain stop halts both rails.
- **Chutes' public terms.**
  - We read them as embedding. If Chutes objects, a policy takes its line out at once, and the gate runs again if terms are agreed later.
  - It may suspend us without notice. Partner P, local and other models, each with its label, carry on.
- **The audit line.** It stays in both disclosures until the audit after the merge passes. A new version then drops it.
- **Usage inside the ciphertext.** The device checks it against the charge. A difference over 2% or 50 tokens raises `charge_mismatch`.

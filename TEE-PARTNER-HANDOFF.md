# Handoff to the implementation developer: TEE inference at launch, Partner P and Chutes

*2026-12-07. For the developer who builds the compute service, the attestation verifier and the remote inference path. The design is entry 10 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#10-tee-inference-at-launch-partner-p-and-chutes-when-sn64-takes-gamma-co-82-co-84). It changes DESIGN-COMPUTE.md §2 to §6, §9, §10, §14, §18, §19 and the registers. Unlike the second pass's other entries, it is built now, with the current build, before the merge. No code has changed. The end-to-end tests are the integration test developer's: [TEE-PARTNER-E2E-HANDOFF.md](TEE-PARTNER-E2E-HANDOFF.md).*

## What was decided

On 2026-12-07 the owner asked to get a partner's TEE models ready for launch (CO-82): "I also want to give a partner called [Partner P] the ability to get their tee models ready in time for our launch." The partner has no Bittensor subnet, so the owner added: "[Partner P] doesn't have a subnet so drop the gamma requirement for them". Then the owner asked for Chutes too (CO-84): "can we add chutes also for lajunch?"

The partner's name is withheld until it agrees to be named. The design calls it **Partner P**, and its slug `partner-p`. Never put either in anything a person sees (below).

The owner's answers (CO-83), each as recommended:
- **Built before the merge.** "Yes, build before the merge (Recommended)": the TEE path, the attestation checks and Partner P's adapter move from M15 to M12b, and the TEEP tests gate launch.
- **Chutes' adapter now.** "Build it now (Recommended)": Chutes' adapter is built with the shared TEE path, so Chutes can join the day SN64 turns on gamma and its agreement is signed.
- **Chutes still waits for gamma.** "Wait for gamma": Chutes joins only once SN64 takes gamma, which may be after launch. Partner P alone is paid directly.
- **AP is fine.** "Yes, launch at AP (Recommended)": if Partner P's evidence proves only its base image, its models launch at AP, labeled so.
- **No audit hold.** "Launch now, audit after (Recommended)": its models don't wait for the external audit of the attestation code. The audit follows the merge, and the disclosure says it is pending until it passes. Chutes follows the same rule.
- **Naming is required.** "No, naming is required (Recommended)": its models reach no one until it agrees to be named.

## Read first

1. Entry 10's Summary and "When it lands".
2. §4's items: E5d, the direct payment rule (items 21 to 23); Partner P's row in §4.4 (item 25); its gate, G-PROV-partner-p, and Chutes' (items 35 to 38); the adapter's `Payment()` (items 33, 34); D-TEEP-1 to D-TEEP-8 and Q-TEEP-1 to Q-TEEP-10 (items 42, 45).
3. §5's items 47 to 59: Partner P's evidence block, the checks for every TEE provider, the policy's providers line and codenames, the `partner-p-e2e-v1` scheme, the tunnel.
4. §6.6's items 62 to 66: one TEE path for every provider, only TEE routes, Partner P's instance, the usage inside the ciphertext.
5. §10.10's items 77 and 78: paying Partner P directly, and `compute_direct_topup`.
6. §19's items 89 to 112: M12b's scope and exit, M15, the gates, the order and the effort.
7. Appendix K's K-104 to K-112: what waits on Partner P, the audit and SN64.
8. The entry's Tests: TEEP-1 to TEEP-11, and MODEL-4 at M12b. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | One TEE path for every provider: the policy's provider line names the evidence and instance-list endpoints, the provider id each model is pinned to, the binding scheme, the E2E envelope, the headers and the TEE invoke route | §6.6 (items 62 to 66); §5.4 (item 51) | the remote path's TEE half, registered as `infer_provider.go`'s direct halves are; the policy types in `attest_policy*.go` |
| 2 | The device's checks: TDX quotes, SEV-SNP reports, the binding schemes, and GPU evidence through NRAS, with the broker forwarding so NVIDIA sees URnetwork's address | §5.3, §5.5 (items 47 to 50, 53, 54) | new `attest_*` files beside the policy's, on google/go-tdx-guest and google/go-sev-guest, vendored and pinned |
| 3 | The broker's TEE half: the tunnel's allowlist entries, `prepare` with the instances' keys and one-use nonces, the relayed invoke, holds settled from the clear usage | §5.7 (items 55, 56); §6.6; §9.7 | `computeservice`: the `ComputeProvider` interface's `InstanceKeys`, `Evidence`, `Invoke` and `Usage` (computeservice/provider.go) |
| 4 | Chutes' adapter: its evidence wrapper (the per-VM certificate under `sek8s-vm-root-ca`, the RSA signature), `chute_id` pins, its ML-KEM-768 envelope, `/e2e/instances` and `/e2e/invoke`; a development account for CI and staging, never a user's call | §4.4; §6.6; D-TEEP-5 | an adapter beside `provider_engy.go`; its device half for the slot `infer_provider.go` names for PROV-M15-01, now built at M12b |
| 5 | Partner P's adapter: its evidence, scheme, envelope, invoke and usage, as its answers give them | §4.7 (item 37); §5.5; §6.6 | a second adapter on item 1's path, started once Partner P commits in writing |
| 6 | Paying Partner P directly: `Payment()`'s direct form, the hourly balance read, `compute_direct_topup`, the per-request reconciliation, `capacity` when the account can't cover a hold, and the stop | §10.10 (item 78); §10.7; §14.5 | `ComputeProviderPaymentApiKey` (computeservice/provider.go:500-502), with no netuid; a new taskworker job; `compute_reconcile` |
| 7 | Disclosures: `inference:partner-p`'s draft and the audit line in it and in Chutes' text; the production signer refusing a codename; each release's strings scanned | §2.8 (items 13 to 16); §5.4 (item 52) | the policy pipeline (`attest_policy_build.go`); the disclosure registry |
| 8 | The catalog: both providers' `tee` entries under their slugs, a codename refused by §6.3's slug rule | §6.3 (items 60, 61) | `infer_catalog*.go`, `infer_name.go` |

Everything is M12b, before the merge. The order:
1. Items 1 to 3, on Chutes' formats and FakeInferenceProvider's TEE half.
2. Item 4, with the path.
3. Items 6, 7 and 8, beside them.
4. Item 5, once Partner P commits in writing.

M15 keeps GPU enclaves, beacon nonces, the local GPU verifier and A2. M12b's exit adds TEEP-1 to TEEP-11.

## What waits on Partner P, and on others

Each is a row of Appendix K, of cause `outside`: it holds only what it names, and the rest of the build goes on.

| Wait | What it holds | Needed by |
|---|---|---|
| K-104: platform and models | its catalog entries and model pins | 8 weeks before the merge |
| K-105: attestation | the `partner-p-e2e-v1` layout, its profiles and roots, A1 or AP | 8 weeks before the merge |
| K-106: encryption | its envelope, tunnel entry and rate | 8 weeks before the merge |
| K-107: API and capacity | its invoke and error mapping | 8 weeks before the merge |
| K-108: usage, prices and payment | its prices, `Payment()`, the top-up's rail | 8 weeks before the merge |
| K-109: terms and naming | its disclosure, E6, its name everywhere | the merge |
| K-110: testing | its vectors and the live legs | 8 weeks before the merge |
| K-111: the external audit | the disclosures' audit line | 90 days after the merge |
| K-112: SN64's gamma and Chutes' agreement | Chutes' models | none: Chutes joins whenever its gate passes |

At a deadline, Partner P's models wait, and the owner hears. Version 0 waits for one provider of models in verified hardware, so the owner decides whether the merge waits too.

## Rules that are easy to miss

- **No codename reaches a person.** "Partner P" and `partner-p` live in the staging policy alone. The production signer refuses any line, text, translation or name holding one. Its real name and slug go in by one rename once it agrees, and the slug has no hyphen.
- **The device chooses the instance.** It reads the instance list and evidence over its own TLS through the tunnel, takes keys only from instances whose evidence binds them, and refuses a `prepare` that covers fewer than half the listed instances.
- **Only TEE routes.** A TEE request goes only to the invoke route the policy pins. An answer from anywhere else is `tee_unverified`, and nothing falls back to another route, model or provider.
- **Chutes stays out until its gate passes.** Its adapter is built and tested now, but no production policy lists Chutes until SN64 takes gamma and its agreement is signed.
- **The audit line.** It stays in both disclosures until the audit after the merge passes. A new version then drops it.
- **Usage inside the ciphertext.** The device checks it against the charge. A difference over 2% or 50 tokens raises `charge_mismatch`.

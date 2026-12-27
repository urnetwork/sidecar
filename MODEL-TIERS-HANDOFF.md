# Handoff: privacy tiers for models and providers, for the implementer

2026-12-24. The design was entry 6 of the third pass. **It is in version 1,** all but §56.7 (remote models that earn the top tier).

**The design is folded, and its numbers changed (2026-12-25).** It is [DESIGN-COMPUTE.md §59](DESIGN-COMPUTE.md#59-privacy-tiers-for-models-and-providers) now, each part under the number it had: §56.3 is §59.3. CO-196 to CO-201 are CO-202 to CO-207, and the page, T73 below, is DESIGN-UI.md's T86. Below, the note keeps the numbers it was written with. Code and tests use the new ones.

## In short

1. **Every model and provider wears one pill:** Enterprise privacy, Privacy light or Not private.
2. **One page explains them,** shown once before the first use of anything off the person's device. Continue is the permission. After it, no model or provider asks, web search included (CO-201).
3. **One setting** switches each tier on or off. All start on.

| Pill | Version 1 |
|---|---|
| Enterprise privacy | local models; an enclave in the person's own Google Cloud on Intel TDX |
| Privacy light | Chutes, Partner P, Cathedral, Hippius, Lium; an enclave in the person's own cloud on AMD; web search by Brave (owner decision 1557) |
| Not private | engy, SayGM; plans; models in attached harnesses; web search by Parallel |

## Steps

| # | Step | Starts from (`origin/sidecar` unless named) |
|---|---|---|
| 1 | Each provider's highest tier, in the signed policy | `attest_policy.go`, beside the providers' labels. Partner P's line goes in with its gate |
| 2 | The pill for each catalog entry, enclave and finished call, by §56.2's rule | the label, and `infer_tee_placement.go`'s custody check. The device lowers and never raises |
| 3 | `tiers` in the person's `models` key and the network's `compute` block, enforced at the model gate | `models_gate.go`: a new rule beside `tee_only`. `acl_compute_block.go:204` for the network's side |
| 4 | One disclosure, `models:tiers`, in place of the asks of `inference:*`, `harness:*`, `enclave:*` and `search:parallel` | `compute.disclosures`, the `disclosure` request of §7.6, `cli/cmd_disclosures.go`. Those ids keep their texts, which the page links to |
| 5 | `anonymous_private` retired: Privacy light on is enough for a run marked `private` | `infer_tee_placement.go:155`. **Leave the `anonymous_eu` case under it as it is** |
| 6 | The page, the pills and the switches in the apps, the console and `ur` | DESIGN-UI.md T1, T3, T4, T49, T62; T73 is new and not drawn yet. Android's badge is `BotThreadRows.kt:556` (`ui-parity/android-next`) |

Do 1 to 5 together. Retiring a prompt before the page and the switch exist would send data with neither.

## Easy to miss

- **Enforce the switch where a call is admitted, not in the picker.** Children, schedules, programs, mentors, reviewers, alternates and hedges all choose models without it.
- **"Not private" off is all of today's `tee_only`,** including what §47.6 keeps from connected harnesses and support.
- **Cathedral has no TEE label,** so a rule on labels alone would call it Not private. Its tier comes from the policy's list, by the owner's word (CO-198). The page must say that Cathedral and URnetwork can run commands inside.
- **An enclave's creation still asks,** as an approval, because it costs money. Only its disclosure goes.
- **The page is needed even if every remote tier but one is off.** It is the permission, and the App Store requires one before personal data goes to a third party's AI (5.1.2(i)).
- **Web search is a provider like any other** (CO-201): "Brave · Privacy light" or "Parallel · Not private" on each search card, and each engine asked only while its own tier is on (owner decision 1557): with "Not private" off Brave alone, and nothing for Parallel. Tell the agent why there is no search, so it doesn't retry. The check goes in the search tool itself (`cli/cmd_websearch.go`, and §21.6's tool), since it isn't a model call.
- **Continue doesn't cover** a plan's sign-in, listeners, support or imports.
- **A run nobody is attached to** waits with "Needs you". An enclave's runs use their sponsor's answer, tagged sidecars the network's.
- **The EEA and the UK** keep their rule. Show why Chutes is off there.
- **Never color alone.** The words are always in the pill.

## Open

Nothing. The last two were decided on 2026-12-24 (CO-202): someone who accepted an old prompt still sees the page once (Q-PMT-5), and a run may move between named holders within Enterprise privacy, each named under its answer (Q-PMT-6).

## Done when

PMT-1 to PMT-5 in entry 6 pass, on a network outside the EEA and the UK and on one inside.

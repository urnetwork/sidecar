# Handoff to the implementation developer: the prompt cache's core and the TEE pin, built before the merge

*2026-12-15. For the developers who build the Harness (M11), the compute balance, the catalog, the bench and the gateway (M12a), the remote models and the TEE path (M12b), and the gateway's Messages front (M13b). The design is entry 25 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#25-the-prompt-cache-maximized-to-minimize-cost-co-135-co-136). It adds DESIGN-COMPUTE.md §50 and changes §6, §7.4, §8.3, §9, §15.1, §31.6, §31.11, §48.12 and the registers. It also brings forward one piece of entry 21: D-TEE-8's per-run instance pin. Like entries 10, 17 and 23, its core is built now, before the merge. The research is [design/reports/Harness prompt cache utilization.md](design/reports/Harness%20prompt%20cache%20utilization.md), with its notes in research_notes/Harness prompt cache utilization/. The end-to-end tests are the integration test developer's: [PROMPT-CACHE-E2E-HANDOFF.md](PROMPT-CACHE-E2E-HANDOFF.md).*

## What changed on 2026-12-16 (since 22182d72)

- **Entry 23's price list no longer says cached input costs a tenth of input.** It lists each model's cached price from Chutes' catalog and shows input blended. So D-CACHE-25's check now makes those cached prices, and the blend, follow the seller's bill once confirmed (build row 18; CACHE-20).

## What was decided

On 2026-12-15 the owner asked that the prompt cache be maximized to minimize cost (CO-135, CO-136). The owner then answered all eighteen of the entry's questions one at a time, each with the recommended option (CO-137). Q-CACHE-4, Q-CACHE-9 and Q-CACHE-15 were answered as the research revised them. No question is open.

Two answers are why this is built now:
- Q-CACHE-16, "Core before the merge (Recommended)";
- Q-CACHE-18, "Pin before the merge (Recommended)".

The decisions are D-CACHE-1 to D-CACHE-32 ([§50.16](DESIGN-SECOND-PASS.md#5016-decisions)), all decided. The ones built now, in short:

- **The TEE pin** (D-CACHE-20, D-CACHE-21). A TEE run keeps the instance its first call takes, through idle gaps. It moves only on a failed check, a refusal, a changed key or a delisting. The device fetches the kept instance's one-use nonces as each response ends. On Chutes, pinning took one prefix's hit rate from 43% to 100%.
- **One hit rate, shown and guarded** (D-CACHE-1 to D-CACHE-3, D-CACHE-23, D-CACHE-24).
  - h is cache reads over all input, token-weighted. The meter reads `(cached 0.94M, 78%)`.
  - The goal is 95%. Alarms fire under an 80% floor, on a 5-point bench drop and on a 10-point fleet drop.
  - The device labels each miss: a planned break, an unplanned change or a provider miss.
- **The prefix contract** (D-CACHE-4 to D-CACHE-7, D-CACHE-22, D-CACHE-27, D-CACHE-28).
  - A request is a head, a body and a tail, byte-identical up to planned breaks, with nothing that varies in the head.
  - Settings that break a prefix are fixed for the run or changed in-band.
  - Each compaction summary is a fork of the agent's own request.
  - Long tool output goes to a file.
  - A release test guards all of it.
- **Affinity** (D-CACHE-8, D-CACHE-9 for children, D-CACHE-10, D-CACHE-17, D-CACHE-29).
  - Retries, fresh attempts, children, summary calls and a mentor's consults go to their instance.
  - A gateway call is placed by run handle, else session, else the hash of its head.
  - A per-user opaque routing key goes to every provider that takes one.
  - Children take their root run's salt.
  - A model change for price waits until it pays for its cache.
- **Markers and prices** (D-CACHE-5, D-CACHE-14 to D-CACHE-16, D-CACHE-25, D-CACHE-26, D-CACHE-30, D-CACHE-31).
  - Markers go where a provider needs them, and none goes where a write can't pay.
  - On OpenAI the head is a leading developer message, never `instructions`.
  - On Messages and Responses, children get the parent's full tool list, held by the guardrail or `allowed_tools`.
  - Write prices are per lifetime, with writes on their own line.
  - Each TEE model's cached price is checked against the seller's bill.
  - The gateway passes markers and `defer_loading` through and never adds or moves text in the head.

## Read first

1. Entry 25's Summary and "When it lands".
2. [§50.4](DESIGN-SECOND-PASS.md#504-the-prefix-contract) to [§50.6](DESIGN-SECOND-PASS.md#506-affinity-every-call-where-its-prefix-is-warm): the prefix contract, measuring the hit rate, and affinity with the TEE pin.
3. [§50.10](DESIGN-SECOND-PASS.md#5010-markers-provider-forms-and-the-gateway) to [§50.14](DESIGN-SECOND-PASS.md#5014-who-sees-what): markers, provider forms and the gateway; prices and charges; the mentor, the reviewer and other calls; the surfaces; who sees what.
4. [§50.16](DESIGN-SECOND-PASS.md#5016-decisions) and [§50.17](DESIGN-SECOND-PASS.md#5017-questions): D-CACHE-1 to D-CACHE-32, and Q-CACHE-1 to Q-CACHE-18 with the owner's labels.
5. The entry's change items:
   - 6 to 14: §4's D-TEE-8, §6.3, §6.4, §6.6, §6.6.1;
   - 15 to 26: §7.4, §8.3, §9.4, §9.6, §15.1, §31.6, §31.11, §48.12;
   - its DESIGN-UI.md items for T7, T49 and the products page.
6. The report's "What entry 25 should change" and its provider table, for each provider's numbers.
7. The entry's Tests. The twenty that gate version 0 are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code | Milestone |
|---|---|---|---|---|
| 1 | The prefix contract. A request is a head, a body and a tail. The head holds the salt's line, the Harness's prompt, the skill, teacher packs and the tool list in a fixed order. An agent's instructions and memory entries open its first message. The meter ends the last tool result, and reminders are new messages at the tail; neither is edited later. Nothing that varies goes in the head. Serialization is deterministic, with canonical tool schemas and `tool_use` inputs and no Go map order | §50.4; D-CACHE-4, D-CACHE-5; items 15 to 17 | harness.go (`HarnessAgentSpec.Instructions`), harness_turn.go, harness_pi_message.go and harness_pi_json.go, harness_turn_meter.go, infer_router.go | M11 |
| 2 | Compaction. The summary call is a fork of the agent's own request: the same bytes, on the same instance, plus one compaction message. Each summary is appended after the last and never edited. Summaries merge once they pass a quarter of the working budget | §50.4 rules 5 and 7; D-CACHE-6, D-CACHE-22; item 24 | harness_compact.go | M11 |
| 3 | Long output to a file. A result over the model's cap goes to a file with a pointer, and its head and tail go in the turn; `result_read` returns the rest. Clearing follows the working budget and the cache's expiry, never cost alone | §50.4 rule 6; D-CACHE-28 | harness_tool*.go, harness_context_projection.go | M11 |
| 4 | The meter's share: `in 1.21M (cached 0.94M, 78%) out 41K`, from one h | §50.5, §50.13; D-CACHE-1; items 16, 17 | harness_turn_meter.go (its `(cached %s)` line) | M11 |
| 5 | The release test. It renders every model, strength and profile's head twice, under two clocks, run ids, locales and hosts. A scripted 20-turn run with a compaction and a clearing must match each prior request up to a planned break. A moved head fails unless the release notes name it. The bench also probes each model's template across a person's reply | §50.4; D-CACHE-7 | a golden test beside the Harness's tests; the bench | M11 |
| 6 | Usage and one h. Per call, count fresh input, cache reads, cache writes by lifetime, output and reasoning. Messages' total input is its three fields summed. 128-token reporting steps are allowed for. h is reads over all input | §50.5; D-CACHE-1, D-CACHE-24; item 8 | infer_types.go (`InferUsage`), infer_provider_openai.go and the other adapters, infer_record.go, infer_charge.go | M12a |
| 7 | Miss labels. Each call compares the bytes it shares with the last request against the cached tokens served, and labels any miss: a planned break by type, an unplanned change or a provider miss. Labels stay in the run's record on the device, and the latest shows on the run's usage | §50.5; D-CACHE-23 | infer_router.go, infer_record.go, harness_event.go | M12a |
| 8 | The bench and the alarms. The bench records h and its computed ceiling per model, task type and strength, and the signed policy carries h. Placement's E and the picker read it. A release is held on a 5-point fall, or a fall from above the 80% floor to below it. A fleet page fires on a model's daily share in `compute_charge_day` under 80%, or 10 points under its 7-day median, read as sums per model | §50.5; D-CACHE-2, D-CACHE-3, item 14 | the bench; the policy build; infer_catalog.go; model/compute_rollup.go and an alert job beside it | M12a |
| 9 | The surfaces: each model's cached share in T7 and `ur compute spend --by model`, and on the device in Settings › Models over 30 days | §50.13; item 23; DESIGN-UI items 1 and 2 | compute_client.go (`Spend`), the CLI, the apps | M12a |
| 10 | Model changes. The Harness changes a run's model for price only when the price gap over the remaining input exceeds the new model's write of the context. A person's switch shows its cache cost first. A quick question to another model goes to a sub-agent with a short brief | §50.6; D-CACHE-29 | harness_agent.go (`SetModel`), the picker | M12a |
| 11 | The TEE pin. Keep the instance the run's first call takes, through idle gaps; move only on a failed check, a refusal, a changed key or a delisting. Fetch the kept instance's one-use nonces as each response ends. Before entry 21's fold, the first call picks as §6.6's step 3 does today | §50.6; D-CACHE-20, D-CACHE-21; items 6, 9, 11 to 13 | the TEE path in infer_router.go and its remote calls, attest_chutes.go | M12b |
| 12 | Affinity in the Harness. Retries, fresh attempts, children on the same model, compaction's summary calls and a mentor's consults go to their instance. A mentor keeps its own consult conversation. On Messages and Responses a child gets its parent's whole tool list, held by the guardrail or `allowed_tools`; on automatic caches it gets its own subset in the parent's order | §50.4 rule 9, §50.6, §50.12; D-CACHE-5, D-CACHE-8, D-CACHE-10, D-CACHE-17, D-CACHE-31 | harness_retry.go, harness_launch.go, harness_guard.go, harness_compact.go, the mentor's consult path | M12b |
| 13 | Gateway affinity and keys. A gateway call keeps its instance by run handle, else session, else the hash of its head through its first marker. Send a per-user opaque `prompt_cache_key`, `HKDF-SHA256(S_m, "urnetwork-sidecar-v1/compute-cache-key" ‖ run_id)`, to every OpenAI model and to any provider's documented key. On shared accounts it replaces a harness's own key. Children take their root run's salt and key | §50.6; D-CACHE-8, D-CACHE-9 (children); items 10, 12 | gateway_run.go, gateway_responses.go, infer_cache_salt.go, infer_provider_openai.go, infer_direct_send.go | M12b |
| 14 | Markers. Where a provider takes them, mark the end of the head, the latest summary, the tail and, past the 20-block lookback, the previous tail, within the provider's limit. Calls known to end their conversation (the reviewer's first check, the classifier, titles) go unmarked where a write costs more. Kimi marks every call. From 2027-01-12, Gemini 4's one-shot calls opt out | §50.10; D-CACHE-14, D-CACHE-30 | the provider adapters, infer_provider_*.go | M12b |
| 15 | OpenAI's head as a leading developer message, never `instructions`, both for the Harness and through the gateway's translation | §50.10; D-CACHE-26 | infer_provider_openai.go, gateway_translate.go | M12b |
| 16 | Settings fixed per run: tools, `tool_choice`, effort, thinking, service tier, fast mode, output schema, verbosity, parallel tool calls, images, web search and citations. Change them in-band where offered (Messages' mid-conversation system message, Responses' `configuration_update`, `allowed_tools`); elsewhere a change is a planned break | §50.4 rule 2; D-CACHE-27 | harness_run.go, harness_settings.go, the adapters | M12b |
| 17 | Prices and charges. The catalog carries each model's cache: automatic or marked, minimum and step, lifetimes, a write price per lifetime, the read price and the routing key. For a TEE seller it also records salt, affinity and billing. Kind 1 charges count cache-write tokens by lifetime, and `compute_charge_day` and `compute_charge_total` gain `cache_write_tokens`. Statements show writes on their own line. On Chutes a write is plain input | §50.11; D-CACHE-16; items 7, 19 to 23 | infer_catalog_remote.go, computeservice/broker_catalog.go and provider_prices.go, infer_charge.go, model/compute_schema.go, model/compute_rollup.go, computeservice/broker_settle.go | M12b |
| 18 | The cached-price check. Each month the broker compares each TEE model's served cached tokens with the seller's bill, and the catalog takes the billed price. The price list's cached prices and blended input follow the billed price once the check confirms it | §50.11; D-CACHE-25; item 26; DESIGN-UI item 3 | computeservice's settle and reconcile jobs, broker_catalog.go; mmm's products page | M12b |
| 19 | Until the second pass: buy no longer lifetime, send no keep-alive ping, and ask every provider for its shortest retention (`prompt_cache_retention: in_memory` to OpenAI's models before GPT-5.6) | §50.9; D-CACHE-13, D-CACHE-18 | infer_provider_openai.go, the adapters | M12b |
| 20 | The gateway's Messages front. Pass Claude Code's `cache_control` and `defer_loading` untouched to a Messages upstream. Map markers to Responses' explicit breakpoints on the same blocks, and drop them for automatic caches. Never add, move or reorder head text. On a shared account, drop a marker that falls before the salt in `tools`. The translation is a pure function. The record keeps requests without markers | §50.10; D-CACHE-15, D-CACHE-31; item 18 | gateway_messages.go (today it accepts and ignores both), gateway_translate.go, gateway_record.go | M13b |

The order:
1. Items 1 to 5 with M11.
2. Items 6 to 10 with M12a.
3. Item 11 first with M12b's TEE path, then items 12 to 19.
4. Item 20 with M13b.

Each milestone's exit adds its CACHE tests passing.

## What changes in code already built

- **harness_turn_meter.go:** the meter's `(cached %s)` gains the share, `(cached %s, %d%%)`, from the one h.
- **harness_compact.go:** the summary call becomes a fork of the agent's request on its instance. Summaries are appended, never rewritten.
- **gateway_messages.go:** `cache_control` and `defer_loading` stop being accepted and ignored. They pass through, are mapped or are dropped, as item 20 says.
- **infer_router.go's TEE path:** a draw per call, weighted by the load hint, as §6.6's step 3 has it; it becomes the pin.
- **infer_cache_salt.go:** a run's children take their root run's direct-path salt.
- **model/compute_schema.go and model/compute_rollup.go:** `cache_write_tokens` joins `cached_tokens`.
- **Tests:** entry 21's TEE-1 loses its 10-idle-minute step when entry 21 folds in. The E2E note gives its text.

## What follows the current documents until the fold

- DESIGN-COMPUTE.md stays as it is until the second pass folds entry 25. Build these parts from the entry, as entries 10, 17 and 23 are built.
- Where they disagree, the entry governs these points alone:
  - §6.6's step 3, which draws per call;
  - §6.3's three prices;
  - §6.4's usage;
  - §7.4's place for `Instructions` and its meter line;
  - §8.3's Claude Code row;
  - §9.4's and §9.6's charges;
  - §15.1's spend;
  - §31.6's compaction;
  - §48.12's cached prices, now listed per model and blended (entry 23's amendment).
- D-ATTEST-4 holds: the salt stays first in every remote request (Q-CACHE-17).
- From entry 21, only the pin comes now. The two-instance draw, holders, custody and hedges to the run's second stay in the second pass.

## What waits, and on whom

- **The second pass:**
  - warm-then-fan-out (K-140, item 4);
  - program heads and a program's burst of runs (item 5);
  - longer lifetimes, keep-alive pings and Settings' "Longer cache where it pays" (item 6).
- **The burst cap:** 30 minutes, a signed-policy value, as the owner decided (CO-137: "30 minutes (Recommended)"). It only matters once program bursts are built.
- **Entry 20's frontier routes** for the Messages and Responses forms. Build the forms in the adapters now; their legs run once a route exists.
- **The cached-price check's first month:** until then, the list shows each TEE model's cached price as billed.
- **Partner P's cache answers** (K-106): whether it honors a salt, how it keeps affinity, and what it bills.
- **The bench's measurements:** what a shared public head would save (Q-CACHE-17), and whether a ping holds a TEE seller's cache (Q-CACHE-9, for the second pass).

## Rules that are easy to miss

- **The salt is the isolation.** A routing key is a hint, not a namespace. Send the key, but never rely on it to separate customers.
- **Privacy before the cache.** A redaction rewrites history at once, whatever it costs. Taint, refusals and approvals never wait for a cache.
- **No new server-visible data.** Miss labels stay on the device. The fleet alert reads sums per model, never a network's rows. `cache_write_tokens` is a count within compute-3's units.
- **Never `instructions` on OpenAI** for reusable text; it is billed uncached on GPT-6.2 and later.
- **One h everywhere.** Reads over all input, writes counted as misses, Messages' three fields summed. The meter, the bench, the gates and the fleet use it alike.
- **No price promised before the bill.** The price list carries Chutes' catalog prices until the bill confirms each, and no line claims cached input is a tenth of input.
- **Children on Messages and Responses get the parent's whole list.** A subset there reads nothing of the parent's cache.
- **The pin moves only for cause:** a failed check, a refusal, a changed key or a delisting. An idle gap never draws a new instance.

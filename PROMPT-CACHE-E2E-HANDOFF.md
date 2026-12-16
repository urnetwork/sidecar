# Handoff to the integration test developer: the prompt cache's core and the TEE pin

*2026-12-15. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Twenty-five tests joined, CACHE-1 to CACHE-25. Twenty of them gate version 0 now; five wait for the second pass. One test of entry 21 changes: TEE-1. The design is entry 25 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#25-the-prompt-cache-maximized-to-minimize-cost-co-135-co-136), whose Tests section holds every test's text. The implementation developer's note is [PROMPT-CACHE-HANDOFF.md](PROMPT-CACHE-HANDOFF.md). The research behind it is [design/reports/Harness prompt cache utilization.md](design/reports/Harness%20prompt%20cache%20utilization.md).*

## What changed

- The owner asked that the prompt cache be maximized to minimize cost (CO-135, CO-136), and answered all eighteen questions with the recommended option (CO-137). The answers that matter most for testing:
  - a 95% goal on agent runs, with alarms under an 80% floor, on a 5-point bench drop and on a 10-point fleet drop (Q-CACHE-2);
  - children on Messages and Responses get the parent's whole tool list, held by the guardrail or `allowed_tools` (Q-CACHE-4);
  - each compaction summary is a fork of the agent's own request (Q-CACHE-13);
  - the salt stays first (Q-CACHE-17).
- Q-CACHE-16, "Core before the merge (Recommended)", and Q-CACHE-18, "Pin before the merge (Recommended)", build the core now. The core is the meter and its alarms, the prefix contract and its release test, affinity with entry 21's TEE pin, and the markers.
- So twenty CACHE tests gate version 0, in wave 5, with M11's to M13b's tests, last in each priority. They join entry 10's TEEP, entry 17's UPD, HIMP-12 and entry 23's TIER tests. Their milestones are the current design's:
  - CACHE-1 to CACHE-3, CACHE-18 and CACHE-23 at M11;
  - CACHE-4 to CACHE-6, CACHE-19 and CACHE-24 at M12a;
  - CACHE-7, CACHE-8, CACHE-10, CACHE-12, CACHE-17 and CACHE-20 to CACHE-22 at M12b;
  - CACHE-11 and CACHE-25 at M13b.
- CACHE-9 and CACHE-13 to CACHE-16 gate the second pass, in wave 8 after entry 24's IREV tests. They cover program bursts and heads, the fan-out, and pauses, lifetimes and pings.
- Once all twenty-five entries are folded, section 10 plans 543 tests: 235 P0, 287 P1 and 21 P2. Version 0's gate grows from 191 tests, with entry 23's amendment, to 211.
- Eleven are P0: CACHE-1 to CACHE-4, CACHE-7, CACHE-8, CACHE-10, CACHE-11, CACHE-17, CACHE-18 and CACHE-22. Each guards a cost every run pays from its first call: the head's bytes, the release test, planned breaks, the meter's hit rate, affinity, the pin, the summary fork, markers, OpenAI's developer-message head and the gateway's pass-through.

## The tests that gate version 0

| Test | What it proves | Pri. | Milestone |
|---|---|---|---|
| [CACHE-1](DESIGN-SECOND-PASS.md#cache-1) | Turn by turn, each request starts with the bytes of the one before, up to its last planned break, and nothing that varies enters the head. | **P0** | M11 |
| [CACHE-2](DESIGN-SECOND-PASS.md#cache-2) | The release test renders each head twice and a scripted run turn by turn, and fails a build that moves a byte unplanned. | **P0** | M11 |
| [CACHE-3](DESIGN-SECOND-PASS.md#cache-3) | A compaction appends its summary after the last and edits none, and clearings come in batches. | **P0** | M11 |
| [CACHE-4](DESIGN-SECOND-PASS.md#cache-4) | Every call's usage counts cache reads and writes; the meter shows the cached input and its share by one definition of h; T7, Settings and `ur compute spend` show each model's. | **P0** | M12a |
| [CACHE-5](DESIGN-SECOND-PASS.md#cache-5) | The bench records each model's hit rate by task type and strength, with its computed ceiling; the signed policy carries it, and a run with no history is priced with it. | P1 | M12a |
| [CACHE-6](DESIGN-SECOND-PASS.md#cache-6) | Against a 95% goal, alarms fire under the 80% floor, on a 5-point bench drop and on a 10-point fleet drop; nothing new reaches the server. | P1 | M12a |
| [CACHE-7](DESIGN-SECOND-PASS.md#cache-7) | A retry, a fresh attempt, an agent's child on the same model and a mentor's consults go to the pinned instance, and a child's tools follow the API. | **P0** | M12b |
| [CACHE-8](DESIGN-SECOND-PASS.md#cache-8) | A gateway call keeps its instance by run handle, else session, else the hash of its head; every provider that takes a routing key gets a per-user opaque one. | **P0** | M12b |
| [CACHE-10](DESIGN-SECOND-PASS.md#cache-10) | Where a provider takes markers, the Harness marks the head's end, the latest summary and the tail within its limit, and leaves out marks that can't pay. | **P0** | M12b |
| [CACHE-11](DESIGN-SECOND-PASS.md#cache-11) | The gateway passes a harness's markers through untouched, maps them or drops them by the upstream, and never moves text in the head. | **P0** | M13b |
| [CACHE-12](DESIGN-SECOND-PASS.md#cache-12) | A kind 1 charge counts cache writes by lifetime at the catalog's write prices, and a statement adds up to the provider's bill. | P1 | M12b |
| [CACHE-17](DESIGN-SECOND-PASS.md#cache-17) | A TEE run's calls stay on the instance its first call takes, through idle gaps, moving only on a failed check, a refusal, a changed key or a delisting; its nonces are fetched as each response ends. | **P0** | M12b |
| [CACHE-18](DESIGN-SECOND-PASS.md#cache-18) | The summary call sends the agent's own head, body and tail, on its instance, with the compaction instruction as one new message, so its only fresh tokens are that instruction. | **P0** | M11 |
| [CACHE-19](DESIGN-SECOND-PASS.md#cache-19) | The device compares the bytes a request shares with the last one against the cached tokens served, and labels each miss: a planned break by type, an unplanned change, or a provider miss. | P1 | M12a |
| [CACHE-20](DESIGN-SECOND-PASS.md#cache-20) | The broker compares each TEE model's served cached tokens with the seller's bill, the catalog takes the billed price, and the price list's cached price and blended input follow it. | P1 | M12b |
| [CACHE-21](DESIGN-SECOND-PASS.md#cache-21) | Every setting a provider counts in the prefix is set at the run's start and kept, or changed in-band where the provider allows; `tool_use` inputs serialize canonically. | P1 | M12b |
| [CACHE-22](DESIGN-SECOND-PASS.md#cache-22) | The Harness's head goes to Responses as a leading developer message, so no reusable text is billed uncached in `instructions`. | **P0** | M12b |
| [CACHE-23](DESIGN-SECOND-PASS.md#cache-23) | A tool result over the model's result cap is written to a file with a pointer, and the model reads the rest back when it needs it. | P1 | M11 |
| [CACHE-24](DESIGN-SECOND-PASS.md#cache-24) | The Harness changes a run's model mid-run for price only when the price gap over the remaining input exceeds the new model's write of the context; a person's switch shows its cache cost first. | P1 | M12a |
| [CACHE-25](DESIGN-SECOND-PASS.md#cache-25) | A Messages upstream gets Claude Code's deferred tool definitions as Claude Code sent them, so a tool it loads later keeps the cached prefix. | P1 | M13b |

**Messages and Responses legs.** CACHE-7, CACHE-10, CACHE-11, CACHE-21, CACHE-22 and CACHE-25 test the Messages and Responses forms: markers, developer messages, in-band settings, `allowed_tools` and `defer_loading`. Write each against FakeInferenceProvider's form now. In the current build, a leg runs only for the forms a provider uses: the TEE path and the direct path's Chat Completions sellers, plan models through Responses, and the gateway's Messages front. The frontier labs' Messages and Responses routes come with entry 20 in the second pass, and those legs join then. Until a route exists, a form's leg is skipped by the build's catalog, never by the test.

## The tests that wait for the second pass

| Test | What it proves | Pri. | Milestone |
|---|---|---|---|
| [CACHE-9](DESIGN-SECOND-PASS.md#cache-9) | A program's next run within the window keeps its instance and its salt and key, under the owner's cap | P1 | second pass, on M13a |
| [CACHE-13](DESIGN-SECOND-PASS.md#cache-13) | Calls over a shared 4,096-token head wait for the first's first token, at most the p95 and 30 s (K-140) | P1 | second pass, on M14 |
| [CACHE-14](DESIGN-SECOND-PASS.md#cache-14) | A program's head stays the same from run to run | P1 | second pass, on M13a |
| [CACHE-15](DESIGN-SECOND-PASS.md#cache-15) | A pause accepts the miss; a longer lifetime and pings only where the arithmetic pays | P1 | second pass, on M12b |
| [CACHE-16](DESIGN-SECOND-PASS.md#cache-16) | Settings' Off buys nothing and enforces in-memory retention; its line names what each provider keeps | P2 | second pass, on M12b |

The owner's burst cap is 30 minutes, a signed-policy value (CO-137: "30 minutes (Recommended)"). CACHE-9 reads it from the policy, never as a constant.

## The changed test

- **TEE-1** (entry 21's, second pass). Its step "The test clock moves 11 minutes with no call: the next call draws a fresh pair." reads "The test clock moves 25 minutes with no call: the next call keeps the run's instance, and the provider's cache serves its prefix." Its holds keep the instance through idle gaps, with a fresh pair only on a failed check, a changed key, a refusal or a delisting.
- In its **Also:**, a gateway call with no handle or session keeps its instance by the hash of its head, and only a head under the provider's minimum draws per call.
- The pin itself is tested now, by CACHE-17. TEE-1 still gates the second pass, for the two-instance draw and hedges.

## patch35, and how to render it

- `patch35_cache.py` goes into e2e-plan when the entry is folded. It runs only after `patch34_irev.py`, and so after patches 14 to 34 in order.
- On a copy: apply patches 14 to 34, then run `python3 patch35_cache.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses before patch34, a second time, and without `--into`, writing nothing.
- It adds `specs26.txt`, which spec.py reads after `specs25.txt`. It also changes TEE-1's idle step. CO-137, the owner's answers, stays outside the check's universe.
- Never run e2e-plan's `insert.py`.
- Until the fold, build the tests from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

[INTEGRATION-SECOND-PASS.md](INTEGRATION-SECOND-PASS.md#4-what-the-harness-needs) lists these for CACHE-1 to CACHE-25. The new ones are marked as it marks them.
- **FakeInferenceProvider with a prefix cache of its own** (new to CACHE).
  - It records each request's bytes and keeps cache entries per instance or per account.
  - A test sets its lifetimes, write and read prices, minimums, markers and their 20-block lookback, reporting steps, routing keys and eviction.
  - It speaks Messages, Responses and Chat Completions, and reports reads and writes by lifetime the way each provider does: Messages' three input fields, Responses' `cached_tokens` and `cache_write_tokens`, 128-token steps.
  - It can bill `instructions` uncached.
- **Its TEE half** with FakeTeeEvidence: instances whose one-use nonces expire in about a minute, one that fails its check, one that leaves the list, and load-driven eviction.
- **A fake seller bill** (new), for CACHE-20's cached-price check.
- **A golden render of every head** (new), for CACHE-2's release test.
- **ScriptedModel**, as worker, children and mentor; **recorded harnesses**, Codex and Claude Code, with their markers, keys and `defer_loading`.
- **A test clock**, and the charge rollups for CACHE-6's alert sums.

## Rules

- **Bytes, not shapes.** CACHE-1, CACHE-2, CACHE-11, CACHE-18 and CACHE-21 compare request bytes. A test that compares parsed JSON misses the key order the contract guards.
- **The salt is the isolation.** Assert the salt's line heads every remote request, and never treat a routing key as separating customers.
- **Nothing new reaches a URnetwork server.** Assert miss labels stay on the device, that the fleet alert reads sums per model, and that the price check asks the seller nothing.
- **No price before the bill.** Assert the list's cached prices follow the bill once confirmed, and that no line claims cached input is a tenth of input.
- **The pin moves only for cause.** Assert no idle gap draws an instance.
- **The gate.** The twenty tests gate version 0 at their milestones, and the other five the second pass (10.7). A failing test is never weakened, skipped or retried into a pass. A form's leg waits only for its route, as above.

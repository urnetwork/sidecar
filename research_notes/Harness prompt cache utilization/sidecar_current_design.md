# Sidecar Harness: what its own design already says about prompt caching

Scope: local reading only of /Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md (11,305 lines, the folded first-pass design) and /Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md (53,602 lines, the addendum), read 2026-12-15. Line numbers are those files' as of that date. Sources are given as file links with line numbers. "DC" = DESIGN-COMPUTE.md, "SP" = DESIGN-SECOND-PASS.md.

Status note: entries 23, 24 and 25 of SP are uncommitted working-tree text on branch `sidecar` (`git diff --stat` shows +4,932 lines in SP; `git show HEAD:DESIGN-SECOND-PASS.md` has no "CO-135"). Entry 25 (§50) is drafted, not folded into DC. Every D-CACHE item is "(proposed)" — [SP L52521–52557](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md).

Naming note: entry 14 renames §7.4's modes. "Guided" becomes the **strong harness** (more structure, for weaker models). "Lean" becomes the **weak harness** (less structure, for frontier models) — [SP L27273–27276](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). Entry 24 renames §31.10's paired "reviewer" to the **mentor** (`reviewer_ask` becomes `mentor_ask`). "Reviewer" then means only §49's independent delivery check — [SP L51252](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md).

---

## Q1. What does the current DESIGN-COMPUTE.md (first pass) say about the cache?

### Takeaway
The first-pass design has five cache-aware rules:
- a fixed system prompt, skill and tool list, with the meter appended at the tail;
- batched clearing, and deferred tool definitions where offered;
- a cache salt at the head of the system text: per member on the TEE path, per run on the direct path;
- cached-input tokens counted and charged at a third catalog price;
- a gateway that accepts and ignores Claude Code's `cache_control`.

It has no hit-rate measurement or target, no byte-stability contract, and no cache-write price. Its TEE path still draws an instance per call.

### Cited Findings

**D-HARN-30 and the meter (§7.4)**
- D-HARN-30 (proposed): "Every model sees the meter after each turn: the turn, the context in use of its window, tokens and cost so far, the budget left and the time elapsed, in one trusted line that never says what to do (7.4)." Why: Q-HARN-28 — [DC L2563](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The meter's placement: "In both modes, after each turn that called a tool, the Harness adds one line to the turn's last tool result, which the model reads before its next request." Example: `[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min`. It is "about 30 tokens", and "The record keeps it with the result it ends (§24.4)" — [DC L2019–2026](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Q-HARN-28 (owner, CO-57, 2026-12-04): "Every model (Recommended)". The line "costs about 30 tokens a turn" — [DC L2633](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Later entries make the meter longer, still at the tail. Entries 1 and 3 add the clock, the first pass, CPU, waits, parallel and hedges, e.g. `... | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)` — [SP L3597, L4318](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). Entry 14 adds `turn 12 of 100`, `no progress 4 of 10` and `(cost stop)` — [SP L27576–27590](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**§31.6: R-AMP-12 and D-AMP-8 (Wave 1, M11)**
- R-AMP-12: "Context management keeps the prompt cache where it can, and the record whole" (CO-58; R-CTXH-1) — [DC L9489](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §31.6's prompt-cache bullet, verbatim in substance: "Most of an agent's cost is input that a cache can serve at about a tenth of the price, so a run keeps its system prompt, skill and tool list fixed, and the meter goes last (D-HARN-30)." It continues: "Clearing and `context_edit` run in batches: a clearing runs only when it frees at least a quarter of the working budget, or once the provider's cache has expired." And: "`tools_load` uses a provider's deferred tool definitions where it offers them, which keep the cached prefix; elsewhere a load sends the tool list again once, and lean mode's prompt asks the model to load what it needs together." — [DC L9531](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- D-AMP-8 (proposed): "Compaction clears older tool results to stubs first and runs a fixed-section summary only if the context is still over; clearing is batched for the prompt cache, and `tools_load` uses a provider's deferred tool definitions where it offers them (31.6)." Why: R-AMP-12, and "clearing matched summaries at half the cost" — [DC L9647](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Compaction's two stages:
  - Clearing replaces older tool results with one-line stubs, which `result_read` can reread. It keeps the last 5 results and every error under 1 KiB.
  - Only if the context is still over does an LLM summary run, in fixed sections: goal and intent fields; constraints and approvals verbatim; the person's messages verbatim up to 4 KiB; decisions; files and commands; open items.
  - "A new summary carries the last one's constraints forward and never summarizes a summary." — [DC L9529](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The trigger is "the model's working budget (31.8) once the bench sets one, and §7.4's threshold until then" — [DC L9530](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). The working budget for "a cheap open model with a 128K window, often 16K to 32K" — [DC ~L9549 (§31.8)](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §7.4's compaction threshold:
  - It runs "when context > window - r, r being 16,384 tokens or a quarter of the window, whichever is less", or when a provider refuses a request as too large.
  - It "keeps the last 20,000 tokens or a quarter of the window, whichever is less"; "never splits a call from its result".
  - "in lean mode the agent also trims its own context with `context_edit`". — [DC L1987](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- `context_edit(op, ids?, summary?)` (lean/weak only):
  - `drop` replaces results with a one-line stub; `shorten` keeps the first and last lines; `summarize` replaces finished turns with the agent's own summary.
  - It never edits "the system prompt, the skill, the person's messages or an approval's outcome".
  - Each edit is a new branch of the record. — [DC L2053](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- `tools_load(names)` (lean/weak only) adds tools "from the next turn". "the record keeps the tool list's change as a patch message" — [DC L2054](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Research the design cites (§31.3): "Clearing old tool outputs matched an LLM summary at half the cost on SWE-bench Verified: 54.8% at $0.61 a task against 53.4% at $1.29 (The Complexity Trap, 2508.21433)" — [DC ~L9500](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**§6.6: the cache salt (Q-INFER-3, D-INFER-8, D-ATTEST-4)**
- TEE path:
  - The device writes the salt as the first line of the system text: `[ur:<32 hex>]`. The hex is 16 bytes of `HKDF-SHA256(S_m, info "urnetwork-sidecar-v1/compute-cache-salt" ‖ provider_id)`.
  - Reason: "Chutes' prompt cache is shared across all its accounts and ignores a client's `cache_salt` (issue #78)".
  - Effect: "A prompt prefix shared with anyone else then never matches theirs in the shared cache, while the member's runs, on each of their devices, keep their cache hits." — [DC L1745](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- `S_m` is 32 random bytes in an owner-bound `secret` repo, sealed to each of the member's consented devices (their agents' enclaves included). It is drawn anew when a device leaves; "each new secret costs one round of cache misses, so an agents' enclave's restart costs the member's TEE calls one". "A device with no copy yet salts with a secret of its own ... at the cost of cache misses until its copy arrives." — [DC L1746–1747](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- A tagged sidecar (CI runner, cloud agent) draws its own 32 bytes. "its runs sharing cache hits with each other and with no one else, an ephemeral one starting cold each time" — [DC L1748](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- What the provider sees: "its cache matches only identical prefixes, so different salts never share an entry". Chutes' code inside the TEE boundary reads the salt, "so Chutes could link one member's requests to each other while one `S_m` stands, never to the member". "a salt per run would cost every new run its cache to hide a link from a party AP already trusts with the plaintext" — [DC L1749](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Direct path (no TEE):
  - The salt is "per run, not the member's": `HKDF-SHA256(S_m, info "urnetwork-sidecar-v1/compute-cache-salt-direct" ‖ run_id)`. Reason: "every user shares URnetwork's account at the provider and engy bills cached input".
  - A gateway call takes the run §8.9 records it in, else the session its headers name, "else a fresh salt per call".
  - Result: "so cache hits stay within a conversation, a new `S_m` costing a run one round of misses, and no value the device adds links one run to the next". — [DC L1795](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Q-INFER-3 answer (peer review): "(c) on the TEE path, and (d) on the direct path". Option (c) is a per-member random secret only the member's devices open; (d) is per run.
  - Rationale: a `K_sock`-derived salt "keep[s] out other customers of the provider but not the member's own Team, whose members could put the member's salt before a guessed prompt and time the answer".
  - On the direct path the provider reads the salt in plaintext, "where a member's salt would link all of that member's conversations". — [DC L1876](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- D-INFER-8 — [DC L1858](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). D-ATTEST-4: "A cache salt heads every remote request: per member on the TEE path, per run on the direct path" — [DC L1379](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Threat table:
  - "Other customers of the provider | timing of shared prompt-cache hits, closed by the cache salt (§6.6)" — [DC L342](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - Chutes: "Cross-account prompt cache | yes (issue #78, open): the KV cache is shared across all accounts; `cache_salt` ignored" — [DC L1049](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- First-pass instance choice on the TEE path: step 3 of the prepare flow says "pick one at random, weighted by its load hint", i.e. per call, with no run affinity — [DC L1717–1718](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). Entry 21 confirms: "where a new draw per call, as the design draws today" — [SP L44492](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**§8.3 and §8: the gateway and Anthropic `cache_control`**
- Claude Code row: the gateway must "accept and ignore the fields it sends for unknown model ids (`thinking.type=adaptive`, `output_config`, `context_management`, `cache_control`, `defer_loading`, `strict`, `role: "system"` mid-conversation)" — [DC L2701](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). So today `cache_control` is accepted and ignored, and so are `defer_loading` and `context_management`.
- "**Unknown fields** are accepted and ignored, never rejected, since a rejection makes Claude Code retry without each field one by one" — [DC L2749](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Codex sends "stateless full-history requests with `store: false`". `previous_response_id` stays refused (D-GW-2), so every call resends the full history and relies on the provider's prefix cache — [DC L2700, D-GW-2 L2859](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Reasoning across turns: Codex `encrypted_content` and Claude Code thinking signatures are replaced by a gateway-sealed blob, "so a later turn can give the model its earlier reasoning where the model's template wants it" — [DC L2749](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**§24.8 (external harnesses and the gateway) and §24.4**
- The gateway records each request's items "without the hints whose place moves from call to call (Messages' cache_control)" — [DC L6884–6886](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Matching: `chain_sha256` over the input items; "the longest prefix the run holds is the parent, so a harness's rewrite of its context (a cleared tool result) branches at its first changed item". "a change of instructions or tools writes a new system node, outside the chain, so a tool that appears mid-session does not break matching" — [DC L6887–6893](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). This is record deduplication, not provider caching, but it uses the same prefix idea.
- Sessions opened in one directory "share their first items (Codex's environment context and AGENTS.md)" — [DC L6897](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §24.4: the Harness's system message records "every section, the sidecar skill, the cache salt line (§6.6) and each tool's schema; a patch message whenever any of them changes" — [DC L6766](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "'Exact' means the `InferRequest` the router took ... The tokens a provider's chat template made of it are the provider's, and out of reach." — [DC L6841](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Where reminders, skills, instructions, memory and compaction sit**
- System prompt order:
  - Guided/strong: "Pi's system message with its tool rules, then the sidecar skill".
  - Lean/weak: "the short description below, then the sidecar skill's core" — [DC L2000](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- `HarnessAgentSpec.Instructions`: "after the sidecar skill and before the person's prompt". Today that is part of the system text, so it differs per agent — [DC L1968](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). Entry 25 moves it (Q-CACHE-3).
- Skills (§20.9): "`sidecar` comes first in every agent's system prompt ...; the area skills it has follow as a list of names and descriptions, and an area's body enters a run through `skill_read(name)` (R) when a task needs it". So skill bodies arrive as tool results in the body, not the head — [DC L5687](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). Skills are "rendered from the release's own template", never from network content — [DC L5685](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Summary reminders (§20.6): "When a summary is due the Harness puts a reminder into the agent's next turn". "A model in lean mode (§7.4) gets no reminders" — [DC L5507](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - Q-HARN-33 (owner): reminders in guided mode only. In Freehand's audit "Claude Code adds 38 to 199 reminders a task, about doubling its turns" — [DC L2643](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - The code today queues a 15-minute summary reminder "as a steer" to every model (`agents_status.go`), i.e. a message after the current turn — [SP L27783–27795](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Guardrail notes go at the tail:
  - A loop note is added "to the last result". At a second detection the Harness "restores the context to the turn before the loop began, as a new branch" — [DC L9523](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - A failed check goes back "as a trusted note with the evidence" — [DC L9542](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - The enclave environment note goes in "An agent's first turn" — [DC L9566](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Memory (§31.12): "A guided run gets the 3 entries most like its task, between markers naming them as memory, within its working budget". Where in the request is not stated — [DC L9592](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Teacher packs (§31.10): per-model workflow notes, 2–3 worked examples and at most three curated skills; "notes on tool pitfalls that the Harness shows only after the matching tool error". They ship only in the signed policy or release — [DC L9571](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Retries (§31.9 as first written): a fresh attempt is "a new branch of the record from the run's start, carrying the task, the failed attempt's evidence, its check's output and the files it touched, and nothing else" — [DC L9563](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). §7.4: transport/capacity retries are "3 tries, 2 s base ... never to another model" — [DC L1989](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Mentor consults (§31.10): "Each sends the run's context to the reviewer's provider through the router", capped at 5 a run — [DC L9576](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Parallel attempts (§31.11): 2–4 sub-runs, "each a sub-run in its own copy of the workspace" — [DC L9583](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**How charges record cached tokens (§6.3, §6.4, §9.6, §9.7)**
- §6.3 catalog, remote entries: "the network's three prices per million tokens (input, output, cached input)". There is no cache-write price — [DC L1471–1472](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §6.4 `InferUsage`: "input, output, cached, reasoning tokens; charge (remote)" — [DC L1519](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §9.6 kind 1 `inference`: units are "input tokens, output tokens (reasoning included), cached-input tokens", at "the catalog model's three per-million-token prices (§6.3)", written "when the request ends, from the usage the provider reports" — [DC L3044](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §9.6 Prices: "the provider's price for the same unit, in gamma, times the compute markup, rounded up: per-million-token prices to $0.001"; markup 1.20 on every model — [DC L3055](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §9.7 hold and settle:
  - "hold = the model's worst case: its context window × in_price + its maximum output × out_price". The hold ignores the cache.
  - The provider returns "a clear usage trailer (input, output, cached tokens)".
  - "charge = usage × prices of the named catalog version" — [DC L3066–3074](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Charge rows store `units jsonb` "inference: input, output, cached tokens" — [DC L2974](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Goodput (entry 12, §40.5) weighs "a model token times its cost weight: its price as charged, by class (fresh input, cache write, cache read, output)" over Qwen3.8-27B-TEE's blended reference price — [SP L22905–22906](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Entry 23's price list: "Cached input costs a tenth of input." Qwen3.8 27B costs 0.47 credits input and 15.00 output per 10 million tokens; one credit is $1 — [SP L48999–49011, L48745](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

### Inferences
- Every first-pass placement rule already follows "stable head, appended tail":
  - the meter is appended to the last tool result;
  - reminders are queued as steers after the turn;
  - skill bodies arrive as `skill_read` results;
  - guardrail notes go on the last result.

  The exception is `Instructions`, which sits in the system text and so differs per agent. Entry 25 fixes that.
- The current folded TEE path draws per call weighted by load hint (DC L1717). On a seller whose cache is per instance (Chutes), a multi-call run therefore mostly misses unless calls land on the same instance by chance. Entry 21 (second pass) is what fixes this, not the first-pass design.
- The first pass counts cached tokens but has nothing that would show a regression: no hit-rate metric, target or gate.

### Gaps
- §7.4 and §20.9 differ slightly on order: "Pi's system message ..., then the sidecar skill" vs "`sidecar` comes first in every agent's system prompt" (DC L2000 vs L5687). R-SKILL-1 says the skill loads "before any other instruction" (DC L5405). Either order is stable within a run. The text is ambiguous about what sits between the salt line and the skill.
- Where memory entries (§31.12) and teacher-pack text (§31.10) sit relative to the head is unspecified in DC. If memory sits in the system text it varies per task and breaks a shared head.
- "once the provider's cache has expired" (§31.6) is undefined for Chutes, whose per-instance cache has "no lifetime stated or sold" (SP L52439). How a `context_edit` the model requests is deferred until a batch threshold, and what the model is told, is not specified.

---

## Q2. What do second-pass entries 21, 14, 22 and 24 add that bears on the cache?

### Takeaway
- **Entry 21** adds per-run instance affinity on the TEE path (D-TEE-8), mainly for security (a 2/N harvest cap) and secondarily for the cache. It also adds a price formula with the cached share h, and the principle "a run stays where it started".
- **Entry 14** makes the weak harness retry in the same context, keeping the cache; the strong harness retries fresh.
- **Entry 22** changes prompts only in signed releases and turns refined runs into separate heads.
- **Entry 24**'s independent reviewer reads a small, fixed-shape input once.

### Cited Findings

**Entry 21 (§6.6.1 placement, CO-113, decided CO-116; all second pass)**
- Principle 4: "**A run stays where it started.** Moving a run throws its prompt cache away, so a run changes instance or seller only when it must, never for price mid-run." — [SP L44582](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- One instance per run (D-TEE-8; Q-TEE-3) — [SP L44595–44602](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md):
  - At the run's first call the device draws two verified instances at random, from different holders where named.
  - It keeps the one with the lower time to first token "for every call that agent makes on that model in the run"; the other is "the run's second".
  - "A hedge (§34.9) goes only to the run's second. A rate or capacity refusal moves the run to its second, then to a fresh pair, within §6.4's 3 tries."
  - A fresh pair is drawn on a failed verification, a key change or a delisting, "and after 10 minutes in which the run made no call on it, when the provider's cache has lapsed anyway".
  - "A gateway call keeps its instance by its run handle (§8.9), else by the session its headers name, else draws per call."
  - "The provider's load hint no longer weighs the draw."
- D-TEE-8's register line says "a hedge or a retry goes to the run's second, then to a fresh pair" — [SP L44955](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). The §6.6.1 body says only refusals move — [SP L44599](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). Entry 25 follows the body: "the same instance, to the run's second only on a refusal" — [SP L52404](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Security rationale (Q-TEE-3): "at 10 instances and 30 calls, a draw per call lets any one instance see part of 96% of runs, where (a) caps it at 20%, 2 in N". It "also keeps the run's prompt cache, 2.8 to 5.4 times cheaper per call at Chutes' prices" — [SP L44983](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Research cited: "most input tokens are reused across turns ..." (Yuan et al., IISWC 2026, p.1), at 12 to 62 turns a task. "When the cache thrashed, prefill rose from 0.51 s to 2.24 s (Table II)". "a 100,000-token turn with 95,000 cached costs 2.8 to 5.4 times more on a fresh instance (our arithmetic, from its prices)" — [SP L44517](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- The price formula: "E = p_in × (1 − h) × I + p_cached × h × I + p_out × O".
  - h is the run's expected cached share, taken "from the run's own history, else its program's last run, else the model's defaults".
  - "For agents h is high: input runs 54 to 560 times output, new input only 1.5 to 7.3 times (Yuan et al., p.7)".
  - "A run changes seller only at its start or at a fresh pair, never mid-run for price: what it would save over its remaining calls rarely passes the cache it would lose, C × (p_in − p_cached) for a cached context C." — [SP L44627](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Energy is a small lever. "The levers that move a person's bill by multiples are elsewhere: keeping a run's prompt cache, worth 2.8 to 5.4 times per call at Chutes' prices" — [SP L44490](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Q-TEE-5 (owner, CO-116: "After launch", over "Ask now (Recommended)"): asking TEE sellers for "cached-input prices on the encrypted path, and an instance kept for a run" waits until after launch — [SP L44635, L44987](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Test TEE-1 (second pass, on M12b) expects the "second call on the provider reports at least 90% of input tokens cached", and a fresh pair after 11 idle minutes — [SP L45778–45797](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Partner P (entry 10): the questionnaire asks "how its prompt cache keeps tenants apart" (K-106). The disclosure line about the cache shows only "where its answers show its cache keeps them apart or the salt does" — [SP L17576, L17762](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**Entry 14 (strong and weak harness, CO-95/96, §42)**
- Strong harness: Pi's system message plus the taught paragraphs, then the sidecar skill; typed tools up front; summary, plan, batching and deadline reminders; "retries from a fresh start"; 100 turns a prompt.
- Weak harness: a prompt of at most 300 words (42.8), then the skill's core; `ur` plus `bash` in an enclave; the model's own `context_edit`; no reminders; 1,000 turns as a backstop. — [SP L27356–27376](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Q-HSTR-9 (peer review): "(a) per model: a fresh attempt from the run's start, or the same context with the evidence, the weak harness defaulting to the second". "A fresh attempt throws away a strong model's working state and its prompt cache; a weaker model may do better from a clean start." — [SP L27896](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- §31.9 as amended: a strong harness by default retries with a fresh attempt; a weak harness by default retries "in the same context, with the evidence, keeping the model's working state and its prompt cache" — [SP L28634](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). The rejected alternative: "Retries that always start afresh | ... a strong model loses its working state and its prompt cache" — [SP L27827](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Reminders (42.17): "Reminders, summary, plan, batching and deadline, go only to a model in a strong harness". The skill's status line is rendered differently per strength — [SP L27730–27732](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- The weak prompt budget is ≤300 words (293 as drafted), counted outside the skill core and the person's and program's instructions — [SP L27464–27476](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**Entry 22 (Harness2 improvement loops, CO-114, decided CO-117)**
- "Everything the Harness gives every person, its prompts, tool descriptions, skill text, settings, packs and code, changes only in a signed release, after the bench." So heads change only at releases — [SP L46400](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- "a pack's skills reach the model as one line each, naming when to use it, and packs prefer them to text the model reads on every call" — [SP L46402](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Refined runs (a metered opt-in per program) edit "that run's instructions, skills and memory". Entry 25 treats each prompt variant as "a head of its own, which the eval suite's runs of it share" — [SP L46398, L52435](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**Entry 24 (independent reviewer, CO-133/134, §49): what it sends**
- The reviewer's one call is built from three things and nothing else (D-IREV-2; Q-IREV-1, owner: "Task, result, evidence (Recommended)") — [SP L51256–51263](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md):
  - the task: the person's request as the run's first message holds it, plus the program's goal;
  - the result: the answer, and each file written, whole;
  - the evidence: diff, test command and output, build result, cited sources re-fetched, and the preview of each outward action.
- It never sends "the transcript, the run's reasoning, its plan, its tool calls, the mentor's advice or criteria, its memory notes".
- It runs once, at delivery. A fail gets one retry, within §31.9's three attempts — [SP L51190–51200](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Q-IREV-7 (owner): "On for all unattended runs" — [SP L51182–51184](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- With a reviewer set, the mentor's delivery consult is skipped (D-IREV-10) — [SP L51254](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

### Inferences
- D-TEE-8 picks per-run affinity, not per-member affinity. A new run draws 2 instances at random, so a member's warm head from an earlier run is reused on Chutes only if the new draw lands on a warm instance, or within a program burst under entry 25's Q-CACHE-6. This is deliberate: preferring a warm instance across runs would weaken the 2/N harvest cap. The member's per-provider salt therefore mainly buys cross-device hits within reach of the same instance.
- The reviewer's input is small and read once, mostly unique per run. Its cache value lies only in a retry's check (entry 25 §50.12).

### Gaps
- Whether Chutes (or Partner P) bills cached input at a tenth on the E2E encrypted invoke path is not confirmed in the design. Q-TEE-5 lists "cached-input prices on the encrypted path" as an ask deferred until after launch (CO-116). Yet entry 23's price list says "Cached input costs a tenth of input".
- Partner P's cache isolation between tenants is unanswered (K-106).

---

## Q3. Entry 25 (§50, CO-135/136): every proposal, precisely

### Takeaway
Entry 25 proposes seven additions under the code CACHE: R-CACHE-1..7, D-CACHE-1..19, Q-CACHE-1..16, tests CACHE-1..16. All are drafted 2026-12-15 and uncommitted:
1. measure and show the hit rate, with a target and release and field gates;
2. a byte-level prefix contract with a release test;
3. affinity for every call that shares a prefix;
4. warm once, then fan out;
5. stable program heads;
6. arithmetic for pauses, longer lifetimes and keep-alive pings;
7. explicit markers where providers need them, gateway pass-through, and cache-write prices.

### Cited Findings

**Owner's words and framing** — [SP L52280–52310](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- CO-135: "I see that model pricing for cached tokens is much cheaper. How can our harness maximize cached token usage?" (2026-12-15)
- CO-136: "`I can write these seven up as entry 25 in the design addendum.` go ahead. we need to maximize cache efficiency to minimize cost" (2026-12-15)
- Why it pays: "its input runs 54 to 560 times its output, and new input only 1.5 to 7.3 times (Yuan et al., p.7)". "input costs 1 − 0.9h of its uncached price at hit rate h: a run at 90% pays 0.19 of it, a run at 50% pays 0.55, nearly three times as much." — [SP L52294](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Phasing (Q-CACHE-16 recommendation): items 1–3 and 7 before the merge, 4–6 in the second pass. "Until the owner answers, the entry follows the addendum's rule: all of it in the second pass", with CACHE tests gating after entry 24's IREV tests in wave 8 — [SP L52312–52316](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Scope: the Harness's own calls and every gateway call, to local, TEE, direct and plan models. "It changes no privacy line" — [SP L52320–52324](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**Requirements R-CACHE-1..7** — [SP L52330–52336](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- R-CACHE-1: serve as much input from cache as possible, to minimize cost.
- R-CACHE-2: measure the hit rate per run, model and task type, and show it.
- R-CACHE-3: "A release can't break the cache without saying so".
- R-CACHE-4: no cache rule widens who sees prompts or links runs the design keeps apart, unless the owner chooses it.
- R-CACHE-5: "Privacy and correctness come before the cache: a redaction breaks it when it must".
- R-CACHE-6: cache charges are the provider's, as it bills them.
- R-CACHE-7: "A run a person attends waits for the cache no longer than one first token".

**50.3 What exists and what's missing** — [SP L52338–52349](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- It restates D-HARN-30, §31.6, the salt, D-TEE-8, the price E, Q-HSTR-9, §8.3's accept-and-ignore of `cache_control`, and the counts (meter, `InferUsage`, charge rows, goodput classes).
- "What's missing: no one measures or targets the hit rate; nothing stops a release from adding a byte that varies to the head; affinity covers a run's calls to its instance, but not its fresh attempts, children, mentor consults, a gateway caller without a session, or a program's next run; parallel calls each write the same prefix; nothing decides what a pause costs; and providers that price writes, or need markers, are treated as if they did neither."

**Item 1, the meter's hit rate and the targets (50.5; D-CACHE-1..3; Q-CACHE-1, -2)** — [SP L52381–52394, L52521–52525](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Counted per call: fresh input, cache reads, cache writes by lifetime, output and reasoning, from each API's own fields:
  - Messages' `cache_read_input_tokens` and `cache_creation_input_tokens`, split by 5-minute and 1-hour lifetimes;
  - Responses' `cached_tokens` and `cache_write_tokens`;
  - Chat Completions' cached `prompt_tokens_details`;
  - a local engine's reused prefix.
- Definition: "The hit rate h is cache reads over all input, so a cache write counts as input the cache didn't serve."
- Shown on the meter as `in 1.21M (cached 0.94M, 78%) out 41K`; in §7.6 `usage`; in T7 and `ur compute spend --by model`; and in Settings › Models (30 days on the device).
- The bench records h per model, task type and strength "from its runs' calls after their first", and the signed policy carries it. Placement's E uses the run's own history, else its program's last run, else the bench's h. The picker's cost per task uses it via goodput.
- Target as drafted: "80% on agent runs of 10 calls or more". Where a model falls under it, the bench names the cause: compactions, tool loads, clearings, or misses after gaps.
- Release gate: a release whose bench h falls ≥5 points for any model and task type is held until fixed or explained.
- Field alert: on-call is paged when a model's daily cached share in `compute_charge_day`, summed over all networks, falls ≥10 points below its 7-day median. "nothing new reaches the server ... never a network's rows."

**Item 2, the prefix contract (50.4; D-CACHE-4..7; Q-CACHE-3, -4, -13)** — [SP L52351–52379, L52527–52533](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Three parts:
  - **head**: "the cache salt's line; the Harness's prompt for the model's strength; the sidecar skill, or its core; the program's fixed text ...; the tool list, in the profile's order". It is "The same bytes for every agent of a run on one model and profile, and for every call they make".
  - **body**: "each agent's own: its instructions, which open its first message (Q-CACHE-3); then the conversation, each message written once: the person's words, the model's turns, tool results ending in the meter, reminders, compaction summaries".
  - **tail**: "the newest message, the only part a call adds".
- Rule 1, byte-identical: each request starts with the previous request's bytes up to its last planned break. Planned breaks: a compaction; a batched clearing or `context_edit`; a tool load without deferred definitions; a redaction (§37); a model change; "a change of effort, thinking or `tool_choice`". "Nothing else may change a written byte."
- Rule 2, deterministic serialization: fixed JSON key order, canonical tool schemas, one form for numbers and whitespace, images encoded once and kept, no map iteration order. "The gateway's translation between APIs ... is a pure function of its input".
- Rule 3, nothing that varies in the head: "No time or date; no run, request or session id; no nonce, temporary path, host state, budget, meter, reminder, file list or git status." Those go in the first message or at the tail.
- Rule 4, written once: the meter is never rewritten. Strong-harness reminders (summary, plan, batching, deadline) "are new messages at the tail, never edits of earlier text or of the system text".
- Rule 5, compaction summaries (Q-CACHE-13): keep the head, append the new summary after the last summary, then the kept tail; never edit an earlier summary. Once the summaries pass ¼ of the working budget, the next compaction merges them once (a planned break).
- Rule 6, the salt holds: per member on TEE. On direct it is per run, "a run's children taking their root run's", and a program's run may continue its last run's salt (Q-CACHE-5).
- Rule 7, children's tools (Q-CACHE-4): "its own subset, in its parent's order, so its head matches its parent's up to the first tool it lacks".
- Privacy first: "A redaction rewrites the history the model sees at once, whatever it costs the cache (§37)."
- Release test (D-CACHE-7):
  - A golden test renders every model, strength and profile head twice, under two clocks, run ids, locales and hosts.
  - It then runs a scripted 20-turn run with a compaction and a clearing, checking each request against the last.
  - An unplanned head move fails the release unless the notes name it.

**Item 3, affinity (50.6; D-CACHE-8..10; Q-CACHE-5, -6, -14)** — [SP L52396–52421, L52535–52539](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- "A seller like Chutes serves a prefix from the GPU memory of the instance that computed it. The frontier labs keep it per organization, routed by a hash of the request's head and the client's key."
- Where each call goes:
  - retry within 3 tries: same instance, to the run's second only on a refusal;
  - retry after a failed check with the same context: same instance;
  - fresh attempt (shares head plus first message): same instance;
  - child on the same model and profile: parent's instance;
  - mentor consults: one instance per mentor in the run;
  - gateway call: by run handle, else session, else "the hash of its head through its first marker, or through its system text and tools";
  - a program's next run starting within 10 minutes of its last call: the last run's instance and, on direct, its salt;
  - hedge (§34.9): "the run's second, at the uncached price, which the meter shows".
  - A gateway head under the provider's minimum draws per call.
- Direct providers get a routing key: Responses' `prompt_cache_key` "on models before GPT-5.6, where it steers routing", or any other documented conversation key.
  - It is opaque: `HKDF-SHA256(S_m, info "urnetwork-sidecar-v1/compute-cache-key" ‖ run_id)`.
  - On a URnetwork-shared account a harness's own key (e.g. Codex's) is replaced; on a plan (the person's own account) it passes untouched.
- Q-CACHE-5, the direct salt: children take the root run's salt. A program run within 10 minutes continues the salt, "counted as one run"; a later one draws its own. The provider can link a program's runs within one burst, "but never a day's run to the next".
- Q-CACHE-6, the TEE instance: a program's next run within 10 minutes keeps its instance, counted as one run for D-TEE-8's fresh-pair rule.
- Q-CACHE-14, retries: Q-HSTR-9's per-model setting stands, and the bench weighs the cache through goodput. "A fresh attempt still reads the head and the run's first message from the cache."

**Item 4, warm then fan out (50.7; D-CACHE-11; Q-CACHE-7; K-140)** — [SP L52423–52429, L52541](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Parallel attempts, children launched together, and a judge's calls over one result share a head. Where ≥2 calls go together over a shared prefix of ≥4,096 tokens (and at least the provider's minimum), the router sends the first, and the rest when its first token arrives, to its instance.
- The wait is K-140: bounded by the catalog's p95 time to first token for the size band, and at most 30 s. It applies on attended and unattended runs alike.
- Worked example: "For three attempts over a 60,000-token head, at a tenth for cached input, the step's input falls from 180,000 tokens' worth to 72,000, 60% less." This assumes no write premium.

**Item 5, program prefixes (50.8; D-CACHE-12)** — [SP L52431–52435, L52543](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- A program's fixed text, template instructions and agents' tools go in the head, after the skill. The date, trigger, inputs and run id open the first message.
- A new template version or manifest means a new head and one rewrite. Each Harness2 refined-run variant is its own head.

**Item 6, pause and expiry arithmetic (50.9; D-CACHE-13; Q-CACHE-8, -9)** — [SP L52437–52446, L52545](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Lifetimes as the entry states them:
  - Anthropic: 5 minutes, or 1 hour at a higher write price;
  - OpenAI "from GPT-5.6": 30 minutes, or 12 hours at a higher write price;
  - a TEE seller's instance: "until load evicts it, with no lifetime stated or sold".
- The default is to accept the miss: one rewrite after a long wait.
- A longer lifetime is bought for a marker when `w_long − w_short < n × (w_short − r)`, with n the expected uses after the short lifetime and within the long one.
  - n comes from the run's own gaps, else the program's last runs, else the bench's task type.
  - At Anthropic's 1.25 / 2 / 0.1 it pays when n > 0.65; at OpenAI's 1.25 / 2.5 / 0.1, when n > 1.09.
  - "The head's marker is the one usually worth lengthening."
- Keep-alive pings pay while `k × r < w − r`: "up to 11 at the prices above".
  - A wait of known length gets the cheaper of pings and a rewrite.
  - A wait of unknown length (a person's answer) gets pings only where this device's history says they cost less on average, "and none without history".
  - No pings on per-instance caches like Chutes'.
- Settings' "Longer cache where it pays" turns both off.

**Item 7, markers and the gateway (50.10; D-CACHE-14, -15; Q-CACHE-10, -11)** — [SP L52448–52470, L52547–52549](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- "Most caches match prefixes by themselves: Chutes' and other models served by vLLM or SGLang, by token blocks, and OpenAI's models before GPT-5.6."
- Markers are needed or rewarded by:
  - Messages' `cache_control`: "up to 4 a request, each looking back at most 20 blocks";
  - "from GPT-5.6, Responses' `prompt_cache_breakpoint` in explicit mode, up to 4 writes a request, none in `instructions`".
- The Harness places markers at:
  1. the end of the head, with the longer lifetime where 50.9 says it pays;
  2. after the latest compaction summary;
  3. the tail, moving each call;
  4. the previous request's tail, where a turn added more blocks than the lookback reaches.
- Lifetimes fall from earlier markers to later ones.
- Write premiums (Q-CACHE-11): "Anthropic charges 1.25 times input for a 5-minute write, and OpenAI's GPT-5.6 does too, so a write pays only if about 0.28 reads or more follow it." Calls known to end their conversation go unmarked: the reviewer's first check, a classifier call, a title or a one-shot summary.
- The gateway (Q-CACHE-10):
  - passes a harness's markers through untouched to a same-API upstream;
  - maps them where the upstream has another explicit form (`cache_control` to Responses breakpoints);
  - drops them where the upstream caches by itself;
  - "never adds, moves or reorders text in a harness's head. The one line it adds, the salt's, is the same for every call of the session and the run";
  - on a URnetwork-shared account, drops a marker that falls before the salt, "in Messages' `tools`, which come before the system text: an entry ending there would hold no salt, and another customer could time it".
- §8.3's Claude Code row changes to "carry `cache_control` as §50.10 says ...; accept and ignore the other fields ... (`thinking.type=adaptive`, `output_config`, `context_management`, `defer_loading`, `strict`, ...)" — [SP L52769–52780](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

**Prices and charges, the write premiums (50.11; D-CACHE-16; Q-CACHE-12)** — [SP L52472–52476, L52551](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- §6.3's catalog gains per-provider cache facts: `automatic` or `marked`, minimum prefix, lifetimes and whether a read renews them, a write price per lifetime, and the routing key.
- Kind 1 charges gain cache-write tokens by lifetime. `compute_charge_day` and `compute_charge_total` gain `cache_write_tokens`, "so a statement adds up to what the provider billed".
- "Where a seller has no write price, as Chutes, a write is charged as plain input, as now."

**The Chutes per-instance cache (across items)**
- It is served "from the GPU memory of the instance that computed it" — [SP L52400](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- No pings or longer lifetimes apply: "a ping can't hold memory that load reclaims" — [SP L52445](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- There is no write premium — [SP L52476](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Affinity is by instance (D-TEE-8 plus 50.6).

**The mentor and the reviewer (50.12; D-CACHE-17)** — [SP L52478–52482, L52553](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Mentor: "keep a conversation of their own: the mentor's fixed text, then the run's transcript laid out the same way each time, then the question". The next consult appends the transcript's new part and its question. There is one instance per mentor per run, and "its up to 5 consults a run often fall within a lifetime".
- Independent reviewer: "Its fixed text and the task go first, the result after, so a retry's check reads the first check's head". The first check goes unmarked where writes cost more.
- Classifier, titles and summaries: no marker where writes cost more; fixed text first.

**Surfaces (50.13; D-CACHE-18; Q-CACHE-15)** — [SP L52484–52493](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- The meter, as above. `InferUsage` and `usage` gain reads and writes by lifetime. T7 and `ur compute spend --by model` show each model's cached share.
- Settings › Models (T49): "Longer cache where it pays", Auto or Off, with the line "Keeps a cached prompt at a provider up to an hour, or 12 hours, where that saves money".
- `harness.cache_longer`; the sdk's `Models()` gives the measured h.

**Who sees what, risks and costs (50.14, 50.18–50.20)** — [SP L52495–52611](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- A direct provider newly sees a program's runs within 10 minutes under one salt and key. TEE sellers and URnetwork see nothing new beyond the cache-write token counts.
- Risks: a provider changes cache rules or prices (high likelihood); a prompt change moves the head (medium); multi-agent heads diverge (medium); a redaction breaks the cache (low).
- Cost claims: raising h from 50% to 80% cuts input cost from 0.55 to 0.28 of uncached, about half; at 90%, 0.19. "A program's burst, an eval suite's six runs over one head, reads the head five times instead of writing it six."
- Effort by inference: about 1–1.5 engineer-months, split as:
  - contract and release test 0.3–0.4;
  - usage, meter, bench h and alert 0.2–0.3;
  - affinity 0.15–0.25;
  - markers, gateway and write prices 0.2–0.3;
  - fan-out, program heads and pauses 0.15–0.25.
- Phasing: item 1 on M11/M12a; item 2 on M11; item 3 on M12a's TEE path and gateway; item 7 on M12b/M13b; item 5 on M13a; item 4 on M14; item 6 on M12b.

**Alternatives rejected (50.15)** — [SP L52505–52517](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- a member salt on the direct path;
- a program's instance or salt kept across all its runs;
- loaded tools sent at the tail;
- a child given its parent's full tool list;
- pings through every wait;
- marking every call;
- rewriting one summary in place;
- fanning out at once on attended runs;
- a new telemetry field.

**Tests CACHE-1..16** (SP test table [L53009–53024](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)). All are second pass at the milestone shown, in `user_cache_test.go`.

| Test | Priority, milestone | What it checks |
|---|---|---|
| CACHE-1 | P0, M11 | byte-identical head and body. Details: a 14-turn run with two reminders and a 7-minute approval wait; two agents on two devices share head bytes including the salt line; renders are identical under another clock, locale and host — [SP L53030–53060](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md) |
| CACHE-2 | P0, M11 | a release that moves the head fails |
| CACHE-3 | P0, M11 | compaction and clearing break the cache only where planned |
| CACHE-4 | P0, M12a | meter, T7, Settings and CLI show the hit rate |
| CACHE-5 | P1, M12a | the bench measures h; placement and the picker use it |
| CACHE-6 | P1, M12a | a hit-rate fall holds the release and pages. Details: a reordered tool list drops bench h ≥5 points; the alert fires on a day 12 points under its median, from sums of `cached_tokens` and `input_tokens`, naming no network — [SP L53179–53204](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md) |
| CACHE-7 | P0, M12a | retries, children and mentor consults stay warm |
| CACHE-8 | P0, M12a | the gateway keeps a harness's calls warm |
| CACHE-9 | P1, M13a | a program burst keeps its instance and salt |
| CACHE-10 | P0, M12b | markers where needed, none that can't pay |
| CACHE-11 | P0, M13b | the gateway passes markers and adds nothing to the head |
| CACHE-12 | P1, M12b | cache writes are charged as billed |
| CACHE-13 | P1, M14 | warm then fan out |
| CACHE-14 | P1, M13a | a program's head is stable run to run |
| CACHE-15 | P1, M12b | pauses |
| CACHE-16 | P2, M12b | "Longer cache where it pays" off means none |

**Edits entry 25 makes to DC (selected)** — [SP L52613–52860](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- §6.3: adds write prices, cache facts and the bench's h.
- §6.4: usage gains "cache write by lifetime".
- §6.6: the direct salt's run id becomes the root run's for children and the last run's within 10 minutes for programs.
- §6.6.1: affinity is extended to retries, fresh attempts, children, mentors and program bursts, and gateway hashing of the head.
- §7.4: `Instructions` "opens the agent's first message, after the shared head" — [SP L52750](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md); the meter reads `(cached 0.94M, 78%)`.
- §8.3: the row change above.
- §9.4/§9.6: `cache_write_tokens`.
- §31.6: a pointer bullet "More of it". §31.11: "Warm, then fan out" — [SP L52846–52858](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

### Inferences
- I checked entry 25's arithmetic and it holds:
  - 1 − 0.9h gives 0.19 at h = 0.9, 0.28 at 0.8 and 0.55 at 0.5.
  - The break-even reads after a 1.25× write are 0.25 / 0.9 ≈ 0.28.
  - Longer-lifetime thresholds: (2 − 1.25) / (1.25 − 0.1) ≈ 0.65 and (2.5 − 1.25) / 1.15 ≈ 1.09.
  - Pings: k < (1.25 − 0.1) / 0.1 = 11.5, so up to 11.
  - Fan-out: 60k + 2 × 6k = 72k vs 180k, so 60% less, with no write premium. At a 1.25× write premium it would be 75k + 12k = 87k vs 3 × 75k = 225k.
- Hit-rate definitions differ between the meter and the bench. The meter's h counts all input, including the first call's full write. The bench's h is "from its runs' calls after their first" (L52388). A target, floor or release gate quoted against one is not comparable to the other unless the text says which applies.

### Gaps
- Q-CACHE-4..16 remain the designer's recommendations; per the brief, the owner has answered only Q-CACHE-1..3. "each recommended answer stands as the design until the owner answers" (L52290).
- Phasing tension: Q-CACHE-16 recommends affinity (item 3) "on M12a's TEE path" before the merge. But D-TEE-8 (per-run instance), which item 3 extends, belongs to entry 21, which the owner put "all of it in the second pass" (CO-116). Its TEE-1 test is "second pass, on M12b" (L45759). The first-pass TEE path still draws per call (DC L1717).
- Under §50.10, Claude Code's `defer_loading` and `context_management` stay "accept and ignore". So a harness's own deferred tools and server-side context edits are not mapped, even though §31.6 relies on "deferred tool definitions" for the Harness's own `tools_load`.
- §50.4 rule 2 covers serialization the device controls. But "The tokens a provider's chat template made of it are the provider's, and out of reach" (DC L6841). A template that re-renders earlier turns differently, e.g. by dropping earlier reasoning, would break token-level prefix matching without any byte change on the device. Entry 25 does not address this.
- Memory entries (§31.12), teacher-pack text (§31.10) and the strong harness's "taught paragraphs" (§34.12, §35.8, §36.10) are not explicitly placed in head or body in §50.4. Memory is task-specific, so it would need to go in the body.
- The salt-before-tools issue is addressed only for explicit markers (Q-CACHE-10). For an automatic cache whose serialization puts tools before the system text, the salt in the system text would not protect a tools-only prefix. §50.4 notes "Messages' tools first, a chat template's mostly after the system text", but no rule says what happens to automatic-cache providers with tools-first order on a shared account.

---

## Q4. What has the owner answered, and what does the cost question show?

### Takeaway
Per the brief, the owner has answered Q-CACHE-1..3. None of the answers is recorded in SP yet: no CO-137, and no "95% goal" text in any file. The Q-CACHE-2 answer, "95% goal, 80% floor", raises the drafted target of 80% to a 95% goal with 80% as the floor, so 50.5, D-CACHE-3 and the CACHE tests' wording need changing.

On cost, 5 credits of Qwen3.8 27B buy about 1.07B tokens only in the impossible case of 100% cached input and zero output. Output price dominates: at 1% output, 5 credits buy at most about 333M even with free input, about 255M at 100% cached, and about 180–230M at 80–95% cached.

### Cited Findings
- The owner's answers (from the brief, not yet in any file):
  - Q-CACHE-1: "On the meter line".
  - Q-CACHE-2: "95% goal, 80% floor".
  - Q-CACHE-3: "Head of the first message".
  - A grep of SP, DC, HANDOFF.md and INTEGRATION-SECOND-PASS.md for "95% goal", "80% floor", "On the meter line", "Head of the first message" and "CO-137" found nothing (2026-12-15).
- The options those answers choose among:
  - Q-CACHE-1: (a) count and share `(cached 0.94M, 78%)`, (b) share alone, (c) apps only. Recommended (a) — [SP L52561](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
  - Q-CACHE-2: recommended (a), an 80% target plus the 5-point release gate and the 10-point page — [SP L52563](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
  - Q-CACHE-3: recommended (a), instructions at the head of the first message, after the shared head — [SP L52565](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Prices:
  - Qwen3.8 27B list in entry 23's price list: 0.47 input and 15.00 output per 10M tokens; "Cached input costs a tenth of input" — [SP L48999–49011](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
  - The brief's figures: 0.0468 / 0.00468 / 1.50 credits per million (input / cached / output).
  - 1 credit = $1 of compute — [SP L48745](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
  - Compute Mini includes 5 credits a month; credits are sold in $5 steps — [SP L48743, L48907](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- My arithmetic on the brief's figures (python check). Tokens bought with 5 credits, where tokens = input + output and h is the cached share of input:

| Output share | h | Tokens per 5 credits |
|---|---|---|
| 0% | 100% | 1,068M (the "1.07B") |
| 0% | 95% | 737M |
| 0% | 80% | 382M |
| 0% | 0% | 107M |
| 1% | any (input free) | 333M ceiling: 5 / (0.01 × 1.50) |
| 1% | 100% | 255M |
| 1% | 95% | 230M |
| 1% | 90% | 210M |
| 1% | 80% | 179M |
| 1% | 50% | 124M |

- The design's own input-to-output range (Yuan et al., "54 to 560 times its output", [SP L52294](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)) means output is about 0.18% to 1.8% of tokens. Results:
  - at 560:1 (0.18% output): about 528M at h = 95% and 317M at h = 80%;
  - at 54:1 (1.8% output): about 147M at h = 95% and 125M at h = 80%.
- Rounding note: §9.6 rounds "per-million-token prices to $0.001" upward ([DC L3055](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). Applied literally, that gives 0.047 input and 0.005 cached per million. The 100%-cached ceiling would then be 1.00B, not 1.07B. Entry 23's D-TIER-24 says "rounded up to 0.001" on a list shown per 10M tokens ([SP L49227](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)). Which rounding applies to cached input is ambiguous.

### Inferences
- Output caps the token count. At 1.50 per M, output is 32× input's list price and about 320× cached input's, so even 1% output is about 3× the cost of all the cached input. Raising h from 80% to 95% gains about 29% more tokens at 1% output (179M to 230M) but about 93% more at 0% output (382M to 737M). The cache matters most for input-heavy agent runs, and output volume (verbosity, reasoning tokens, which §9.6 counts as output) is the next lever.
- Whether a 95% goal is reachable depends on new-input share.
  - Yuan et al.'s ratios (new input 1.5–7.3× output, total input 54–560× output) bound the steady-state h at about 1 − 7.3/54 ≈ 86.5% to 1 − 1.5/560 ≈ 99.7%, before counting first-call writes, compactions and pauses.
  - Illustration with my own assumptions: a 10-call run with a cold 20k-token head and 3k new tokens a turn reaches h ≈ 86%. With the head already warm from an earlier run, about 91%.
  - So a 95% goal on 10-call runs needs warm heads across runs (member salt plus instance reuse or program bursts) and long runs. The 80% floor is consistent with the drafted gate.
- "On the meter line" fits Q-CACHE-1 option (a) or (b). Because the meter is appended at the tail, either choice has no effect on cache stability.

### Gaps
- The brief does not say whether "95% goal" is measured on the meter's all-input h or the bench's after-first-call h, or over which run lengths. Nor does it say whether the 80% floor replaces the "Target: 80%" text, triggers the bench's diagnostic note, or becomes a new gate.
- Whether the TEE (E2E) path actually gets the 0.1× cached price is unconfirmed; it is a post-launch ask (Q-TEE-5, CO-116). The cost analysis assumes it.
- Whether 0.0468 / 0.00468 are pre-rounding values and how §9.6's rounding applies (see the rounding note above).

---

## Q5. What remains open or missing on caching?

### Takeaway
The open items fall into five groups:
- unrecorded owner answers and a target change;
- 13 unanswered Q-CACHE questions;
- phasing tension with entry 21;
- placement rules missing for memory and packs;
- unknowns at the provider level: TEE cached pricing, Partner P tenancy, chat-template re-rendering, and automatic caches that put tools first.

### Cited Findings
- Questions open in SP: Q-CACHE-4..16, with recommended answers standing — [SP L52567–52591](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Q-CACHE-16, phasing, is undecided. Until answered, all of entry 25 is second pass — [SP L52316](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Entry 21 (D-TEE-8) is second pass by owner decision CO-116. The current folded TEE path draws per call — [DC L1717](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md); [SP L44492](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- Hedges trade the cache for latency: "the run's second, at the uncached price" — [SP L52411](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). In attended runs `hedge: auto` sends one hedge when the first token exceeds the p95 (K-5) — [SP L45630](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)
- "Any verified seller" and "Cheapest by" batch tiers choose the seller at run start — [SP L44617–44633](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md). The salt is derived per `provider_id` — [DC L1745](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). So switching sellers between runs starts cold. The E formula's h falls back on the "program's last run", which may have been at another seller.
- The working budget for cheap open models is "often 16K to 32K" — [DC §31.8](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md). Small budgets mean frequent compactions and clearings, which are planned breaks.
- The batched-clearing rule's "once the provider's cache has expired" is undefined for per-instance caches with no stated lifetime — [DC L9531](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md); [SP L52439](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)

### Inferences
- **Recording.** Q-CACHE-1..3's answers need a CO entry and edits to 50.5, D-CACHE-1, D-CACHE-3, Q-CACHE-2's answer and CACHE-4/CACHE-6, to reflect the 95% goal and 80% floor.
- **Measurement definition.** Choose one h for the goal and floor: all input, or calls after the first. Say whether the floor is per run, per model and task type, or fleet-wide.
- **Placement unknowns.**
  - Memory and teacher-pack text: head or body.
  - What sits between the salt and the skill (Pi's system message vs "skill first").
  - Strong-harness "taught paragraphs" added by later entries: these are head text, so each new entry's paragraph is a release-level head change.
- **Gateway.** Mapping Claude Code's `defer_loading` and `context_management` for Messages upstreams. Tools-first automatic caches on shared accounts, where the salt sits after the tools.
- **Provider facts the design doesn't have.**
  - Cached-input pricing on Chutes' E2E path.
  - Partner P's cache isolation (K-106).
  - Whether the TEE path's usage trailer reports cache writes.
  - Chat-template re-rendering of earlier turns (DC L6841).
- **Security trade-off.** Per-run instance draws (D-TEE-8's 2/N cap) prevent reusing a member's warm head across runs on Chutes, except in 10-minute program bursts. The design accepts this; a report comparing outside findings should present it as a deliberate trade-off, not an oversight.
- **Hedges.** Nothing weighs a hedge's lost cache against its latency gain beyond showing the cost on the meter.

### Gaps
- Several sections were read only through targeted greps and excerpts, not full reads: §34.9's hedge rules, §35's deadlines and §37's redaction mechanics in SP, and DESIGN-UI.md's T7 and T49. Their exact interaction with the cache beyond what entry 25 quotes was not checked.

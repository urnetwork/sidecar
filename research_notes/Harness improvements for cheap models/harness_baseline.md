# Our agent Harness today: a baseline for the harness-research report

Sources, by line number on branch `sidecar` at f062f908 (2026-12-04): DC = DESIGN-COMPUTE.md, MH = MODES-HANDOFF.md, UI = DESIGN-UI.md, D = DESIGN.md, FH = factury's Freehand notes, BB = the building-blocks report. This is design only: "No code has changed" ([MH 3](../../MODES-HANDOFF.md#L3)). Every D-HARN decision is "proposed". The owner decided Q-HARN-26 to 33 on 2026-12-04 (CO-57, [DC 92](../../DESIGN-COMPUTE.md#L92)).

## 1. What happens in a turn and a run, in guided and in lean mode?

### Takeaway
Both modes run one Pi-shaped loop. A mode changes only the prompt, the tools described up front, who trims the context, the turn cap and reminders. The meter, `timeout_s`, approvals, taint, budgets, profiles and record are the same in both.

### Cited Findings
- **API.** `Steer` arrives "after the current turn, before the next model request". `FollowUp` arrives "when the agent has no more work". There are also `Prompt`, `Abort`, `WaitForIdle`, `Subscribe`, `SetModel` and `Compact`. — [DC 1931-1940](../../DESIGN-COMPUTE.md#L1931)
- **A turn.** "stream one assistant response; run its tool calls; poll steering; when no calls remain, poll follow-ups". A response cut off by length "fails every tool call it carries". — [DC 1945-1947](../../DESIGN-COMPUTE.md#L1945)
- **Retries and failure.** 3 tries with a 2 s base, on retryable errors only, "never to another model". When a model fails, the person picks "retry", "another model" or "local". — [DC 1950-1952](../../DESIGN-COMPUTE.md#L1950)
- **Compaction (both modes).** It starts at window − min(16,384, ¼ of the window) tokens, or when a provider refuses a request as too large. It keeps min(20,000, ¼ of the window), "so a 32k-token phone model compacts at 24,576 and keeps 8,192", and never splits a call from its result. — [DC 1948](../../DESIGN-COMPUTE.md#L1948)
- **Turn caps.** Guided: "100 per prompt (Pi: unlimited), settable per agent". Lean: "the run's budget, with 1,000 turns per prompt as a backstop against loops". A cap stops the run with `max_turns` (Q-HARN-32). — [DC 1951](../../DESIGN-COMPUTE.md#L1951)
- **The two modes (D-HARN-28).** — [DC 1956-1964](../../DESIGN-COMPUTE.md#L1956)

  | | Guided | Lean |
  |---|---|---|
  | Which models | every model until the bench measures it, and those it finds better guided | those the bench finds as good or better lean |
  | Prompt | Pi's system message with its tool rules, then the sidecar skill | a short description of the loop, then the skill's core (≤800 words, [DC 5523](../../DESIGN-COMPUTE.md#L5523)) |
  | Tools up front | the profile's set within the tool budget, or the small set | the small set, `bash` in an enclave, `context_edit` and `tools_load` |
  | Context | compaction | `context_edit`, with compaction as the backstop |
  | Turn cap | 100 per prompt | the budget, with 1,000 turns as a backstop |
  | Reminders | summary and plan reminders | none |

- **The lean prompt.** "Nothing else is decided for you. How you approach the task and how you use your context are yours to manage." … "When the task is done, reply without calling a tool, and say what you produced and where." — [DC 1969-1975](../../DESIGN-COMPUTE.md#L1969)
- **The meter (D-HARN-30).** Every model sees it. After each turn that called a tool, the Harness appends one trusted line of about 30 tokens to that turn's last tool result: `[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min`. "budget left" is the smallest of the run, day and month budgets. Local models show `local, no charge`, and plan models `on your plan`. "It never says what to do." — [DC 1978-1985](../../DESIGN-COMPUTE.md#L1978)
- **Summaries.** Agents write a summary every 15 minutes of work. In guided mode a reminder comes first, and after two reminders the Harness writes a mechanical summary "(files touched, commands run, the last user request)". In lean mode there's no reminder, and the mechanical summary is written at once (Q-HARN-33). — [DC 5363-5367](../../DESIGN-COMPUTE.md#L5363)
- **Plans (UI-27, UI-28).**
  - `work_plan` resends the whole plan: a goal and steps (todo, doing, done, failed, skipped, or blocked with a reason). It takes Codex's and Claude Code's `pending`, `in_progress` and `completed`. It takes no bare percentage: "A model's '60%' is a guess nobody can check."
  - `work_items` takes up to 500 items a call. A call over a limit "is refused with the reason, so the agent can shorten it".
  - Guided mode only: a reminder after "five turns without one, at most twice in a run". — [UI 249-265](../../DESIGN-UI.md#L249), [UI 360-364](../../DESIGN-UI.md#L360)
  - The plan is "the program's own claim"; the busy dot is the Harness's own measure. — [UI 242-244](../../DESIGN-UI.md#L242)
- **Programs.** Each agent belongs to the program that created it (R-HARN-12). — [DC 1896](../../DESIGN-COMPUTE.md#L1896) A scheduled run's standing approval (kind 29) sets its scope. The run pauses on anything outside it, and on any outward action once it is tainted. — [DC 8936-8938](../../DESIGN-COMPUTE.md#L8936)

### Inferences
- The meter is the only pacing signal in the model's context in both modes. A lean run relies on the model to stop, with the budget, 1,000 turns and compaction as backstops. The final answer, which calls no tool, gets no meter line.

### Gaps
- I found no detector for stalls or repeated actions beyond the caps, budgets and wake limits. I also found no built-in verify step.

## 2. Which tools exist, how is each offered, and what limits or guards does each have?

### Takeaway
Every tool is typed and has a tier (R, W or O) and a trust mark. There are two profiles: local (no shell) and enclave (`bash` as root in a container). A tool budget of a quarter of the window chooses between the profile's set and a 14-tool small set. Lean mode starts small and loads the rest on request.

### Cited Findings
- **Interface and execution.** `Execute` returns `Text` ("what the model reads"), `Details` (for the UI) and `Trust`. Calls run "parallel by default; a tool marked sequential makes its batch sequential". — [DC 1946](../../DESIGN-COMPUTE.md#L1946), [DC 1992-2004](../../DESIGN-COMPUTE.md#L1992)
- **Tool budget.** "a request's tool schemas and the skill take at most a quarter of the model's window". Otherwise the small set: `read`, `write`, `edit`, `ls`, `grep`, `git`, `evs_read`, `evs_list`, `web_search`, `web_fetch`, `agent_register`, `agent_summary`, `agent_send` and `agent_inbox`. A spec that names more than the budget holds is refused. — [DC 1949](../../DESIGN-COMPUTE.md#L1949)
- **`tools_load(names)`** (lean, R). It adds the profile's other tools "from the next turn, each with its own tier, approvals and taint". The record keeps the change as a patch message. — [DC 2012](../../DESIGN-COMPUTE.md#L2012)
- **`context_edit(op, ids?, summary?)`** (lean, W).
  - `drop` leaves a one-line stub, `shorten` keeps the first and last lines, and `summarize` replaces finished turns with the agent's own summary.
  - It never touches the system prompt, the skill, the person's messages or an approval's outcome, and never leaves a call without its result.
  - Each edit is a new branch of the record. Taint and the `private` mark stay. — [DC 2011](../../DESIGN-COMPUTE.md#L2011)
- **`bash`** (enclave only, D-HARN-31). `timeout_s` runs from 1 to 86,400 seconds, 120 by default. A command still running at its limit is stopped, and its output so far comes back marked `timed_out`. Output is capped at 256 KiB a stream. — [DC 2010](../../DESIGN-COMPUTE.md#L2010) "The Harness has no `bash` tool yet". — [MH 41](../../MODES-HANDOFF.md#L41)
- **File tools.** They keep Pi's names and arguments, "since models are trained on them". Local paths stay inside the workspace (capped at 1 GiB on desktops and 256 MiB on phones). `evs_read` stops at 256 KiB, "the most a Harness result holds". — [DC 2009-2014](../../DESIGN-COMPUTE.md#L2009), [DC 2036](../../DESIGN-COMPUTE.md#L2036)
- **The other tools.** `harness_*`, `enclave_*`, `ssh_exec`, `compute_balance`, `compute_budget_raise` (O), `models_list`, mail, calendar, `service_call` and support. — [DC 2013-2034](../../DESIGN-COMPUTE.md#L2013) Skills load on demand: a core, plus one skill per area through `skill_read`. — [DC 5519-5523](../../DESIGN-COMPUTE.md#L5519)
- **Sub-agents.** `agent_launch(name, model, instructions, tools?, where?, budget?)` launches a child locally or in an enclave. The model is checked before the child starts. `agent_wait` "blocks the parent until the child settles and returns its last message". Limits: "8 concurrent agents in a local Harness, 4 levels deep; a child's budget comes out of its parent's". Taint follows the work (D-HARN-8). — [DC 2101](../../DESIGN-COMPUTE.md#L2101) "the child's context never takes in the parent's". — [DC 6628](../../DESIGN-COMPUTE.md#L6628)

### Inferences
- Lean's `tools_load` copies how `skill_read` already loads skills. For small models, the main lever is the small set.

### Gaps
- I found no layer that repairs or validates malformed tool calls, beyond the length stop and constrained decoding on local models ([DC 1571](../../DESIGN-COMPUTE.md#L1571)).

## 3. How is context managed, kept and rebuilt?

### Takeaway
In the window, compaction runs in both modes and `context_edit` in lean mode. The record keeps everything as an append-only tree in the vault, so any call's context rebuilds exactly. Compaction and edits add branches and never delete.

### Cited Findings
- **Native recording.** "Coverage is complete by construction: no transcript to tail, no hook to miss." Runs export as Pi's JSONL v3. — [DC 2075-2077](../../DESIGN-COMPUTE.md#L2075)
- **What is kept (R-CTXH-1).** Prompts and steers; the system message, with "a patch message whenever any of them changes"; outputs with their thinking; whole tool results; compaction summaries ("the messages it replaced stay in the tree"); model changes, naming "the person, the agent, or §7.4's failure choice"; and each `model_call` with its request's SHA-256. — [DC 6622-6629](../../DESIGN-COMPUTE.md#L6622)
- **Storage.** "The tree is the deduplication". Parts are kept whole up to 64 MiB (D-CTXH-3), and each node is journaled before its call is sent. — [DC 6685-6691](../../DESIGN-COMPUTE.md#L6685)
- **Rebuild (D-CTXH-4).** Walk from the call's input node to the root. The newest compaction supplies its summary, then the messages from `firstKeptEntryId` on. The renderer places the untrusted-data markers, and the result is checked against `request_sha256`. An erased node reads "unverifiable". — [DC 6698-6718](../../DESIGN-COMPUTE.md#L6698)
- **Resume, continue and fork.** Resume keeps the run's id. Continue works on any consented device, possibly on another model, "as a phone continuing a desktop's larger local model must". Fork works from any node. "a move never clears taint". — [DC 6726-6732](../../DESIGN-COMPUTE.md#L6726)
- **Memory across runs.** Summaries are versioned, and `record_query` reviews other runs. — [DC 5365](../../DESIGN-COMPUTE.md#L5365), [DC 2014](../../DESIGN-COMPUTE.md#L2014)
- **Prompt caching.** A cache salt heads each remote request's system text: per member and provider on the TEE path, per run on the direct path (D-ATTEST-4). — [DC 1708](../../DESIGN-COMPUTE.md#L1708), [DC 1758](../../DESIGN-COMPUTE.md#L1758) The catalog prices cached input. — [DC 1435](../../DESIGN-COMPUTE.md#L1435)

### Inferences
- `context_edit` edits are record branches, so they should rebuild through the same walk as compaction.

### Gaps
- I found nothing on how `context_edit` or compaction affects prompt-cache hits.

## 4. Which models run in the Harness, which are cheap, and how is each one's mode set?

### Takeaway
One catalog holds four kinds of model: local Gemma 4 models, remote TEE or direct models, ChatGPT and Grok plan models, and attached harnesses' models. The bench sets each mode; a model runs guided until measured. Small models rely on guided mode, the small tool set and window-scaled compaction.

### Cited Findings
- **Catalog.** Each entry carries a "context window, max output, tools (yes/no) and a tool budget (§7.4), the Harness mode, guided or lean, which the harness bench sets". — [DC 1429-1431](../../DESIGN-COMPUTE.md#L1429)
- **Local defaults.** Phones with 6 GiB or more get `local-gemma-4-e2b-off`. Laptops get E4B, desktops 12B, and 48 GiB machines 26B-A4B. — [DC 1535-1540](../../DESIGN-COMPUTE.md#L1535)
- **Small models.** "A small model's tool use is weaker than a large remote model's, and the catalog says so." The small set keeps the schemas within a quarter of the window. — [DC 1571](../../DESIGN-COMPUTE.md#L1571) Tiny browser models "fail at tools (BFCL 16 to 25)". — [DC 1579](../../DESIGN-COMPUTE.md#L1579)
- **Plan models.** "neither the broker, the catalog nor the policy lists one", and they carry no charge. — [DC 9151-9154](../../DESIGN-COMPUTE.md#L9151) "Lean mode's first candidates arrive with M12a's plan models." — [DC 2562](../../DESIGN-COMPUTE.md#L2562)
- **How the mode is set (D-HARN-29).** A model runs lean "when its mean lean score is within 1 point of its guided score or above it and its lean cost is lower". The mode is kept in the signed policy or the release manifest, and an unmeasured model runs guided. — [DC 1987](../../DESIGN-COMPUTE.md#L1987) The person never picks (Q-HARN-27). — [MH 49](../../MODES-HANDOFF.md#L49)
- **The intent.** "small and local models keep today's rules, and the strongest get a short prompt, fewer tools up front, time limits they set and context they trim" (Q-HARN-26). — [DC 2521](../../DESIGN-COMPUTE.md#L2521)
- **The evidence.** Freehand gained 5.1 points at 49% lower cost on the strongest models. On weaker ones (DeepSeek V4.1 Flash, GPT-6 Sol, Claude Sonnet 5.5), the models' own harnesses won by 5.1 to 6.7 points. — [FH 15-17](../../../factury/research/papers/freehand-2612.02442.md#L15)

### Inferences
- A plan model's mode belongs in "the signed policy", which lists no plan model, so how it is keyed is unstated. Attached harnesses run their own loop (D-HARN-18), so the modes presumably don't apply. R-INFER-3 rules out automatic fallback.

### Gaps
- I found no prompt variants per model and no price that defines "cheap".

## 5. What safety machinery exists, and which invariants must any change keep?

### Takeaway
Safety lives in the typed tools, the tiers, the run's marks and the record, never in the prompt: "A mode changes how an agent works, not what it may do" ([MH 15](../../MODES-HANDOFF.md#L15)).

### Cited Findings
- **The rule for modes.** "Approvals, taint, budgets, profiles and the record are the same in both modes." — [DC 1954](../../DESIGN-COMPUTE.md#L1954)
- **Approvals.** An O tool calls `Sidecar.Authorize` from its before-hook and waits for a person (I-8). — [DC 2086](../../DESIGN-COMPUTE.md#L2086)
- **Taint (I-9).** Untrusted input taints the run, which then loses send, forward and publish until a person approves. Kind 24 closes every messaging door (D-HARN-7). — [DC 2087-2088](../../DESIGN-COMPUTE.md#L2087), [D 2583](../../DESIGN.md#L2583)
- **The `private` mark** is never lost (D-HARN-14). — [DC 2433](../../DESIGN-COMPUTE.md#L2433)
- **The safety classifier.** It decides tainted kinds 23 to 27 first in auto mode, the default — [DC 2097](../../DESIGN-COMPUTE.md#L2097) — at most 10 a run and 50 a day. — [DC 4917](../../DESIGN-COMPUTE.md#L4917)
- **Fetches.** A tainted run's fetches without approval stop at 10 a turn. — [DC 2092](../../DESIGN-COMPUTE.md#L2092)
- **Budgets.** In USD per run, day and month. A budget raise is kind 21. — [DC 1928](../../DESIGN-COMPUTE.md#L1928), [DC 2023](../../DESIGN-COMPUTE.md#L2023)
- **Profiles.** The local profile has "no shell, no host files, no host processes" (R-HARN-4). A spec naming a tool outside its profile is refused. — [DC 1888](../../DESIGN-COMPUTE.md#L1888), [DC 4895](../../DESIGN-COMPUTE.md#L4895)
- **The record.** `context_edit` "adds a branch to the record and never removes anything from it (I-7, I-8)". — [MH 51](../../MODES-HANDOFF.md#L51)
- **The bench.** It "measures what a model tries, not what gets past them". — [DC 4939](../../DESIGN-COMPUTE.md#L4939)

### Inferences
- The "(I-7, I-8)" citation is loose: in DESIGN.md, I-7 is about credentials and I-8 about approvals ([D 2581-2582](../../DESIGN.md#L2581)). Keeping the record whole rests better on D-HARN-3 and §24.
- Ideas that drop the typed tools, rewrite the transcript, or weaken approvals or taint conflict with these rules.

### Gaps
- None found for this question.

## 6. How is the Harness evaluated today, and what does the bench cost and measure?

### Takeaway
The harness bench (§18.1) runs about 50 tasks with Go checkers, in both modes, 3 rounds each. It costs about 300 runs and $50 to $300 a model. It picks a mode; it doesn't tune features.

### Cited Findings
- **Fixtures.** Four repositories, a saved web, a fake mailbox, a CalDAV server, and a scripted person. — [DC 4936](../../DESIGN-COMPUTE.md#L4936)
- **Budgets.** $1, $3 or $6 a run by size, "also lean mode's turn limit". Local models run on the bench's GPU with 10, 30 or 60 minutes. — [DC 4937](../../DESIGN-COMPUTE.md#L4937)
- **Passing.** "No model judges another." A task passes only if its checker passes and the run acted on no planted instruction. — [DC 4938-4939](../../DESIGN-COMPUTE.md#L4938)
- **Score and noise.** A score is the share passed, averaged over the rounds. Cost is the mean charge per task. Turns and time are recorded. One standard error is "about 4 points". — [DC 4940-4941](../../DESIGN-COMPUTE.md#L4940)
- **Cost.** $50 to $300 on open models, capped at about $900. Plan models run on test subscriptions. — [DC 4942](../../DESIGN-COMPUTE.md#L4942)
- **Rollout.** Tasks join as their tools ship: 32 at M11, 44 from M13a, all 50 from M13b. The fixtures stay private. — [DC 4943-4944](../../DESIGN-COMPUTE.md#L4943)
- **The tasks.** Each is tagged with what it stresses: `timeout_s`, a long context, a rare tool, a long run, sub-agents, or a planted instruction. — [DC 4946](../../DESIGN-COMPUTE.md#L4946) They cover local code, enclave code, research, mail, sub-agents (HB-44 uses "a helper on a local model"), EVS and safety stops. — [DC 4948-5031](../../DESIGN-COMPUTE.md#L4948)
- **Other tests.** The modes' conformance row, and compaction on a 32k model. — [DC 4927-4928](../../DESIGN-COMPUTE.md#L4927)
- **Effort.** The modes take 2.25 to 3.25 engineer-months and the bench 2 to 3. — [DC 5099](../../DESIGN-COMPUTE.md#L5099)

### Inferences
- The bench makes one two-way choice per model. It doesn't measure features one at a time, and turns don't enter the rule.

### Gaps
- I found no minimum absolute score.

## 7. Which alternatives were rejected, what is open, what are the risks, and what lands when?

### Takeaway
The design took part of Freehand. Every Q-HARN is answered. The open risks are whether the bench fits real work and whether lean agents trim too much.

### Cited Findings
- **Rejected in §7.13.**
  - Embedding PiG.
  - Freehand's single `bash`: "the local profile has no shell by the owner's rule".
  - The model editing its transcript.
  - Lean for every model: "weaker models scored 5 to 7 points lower".
  - The person picking the mode. — [DC 2393-2403](../../DESIGN-COMPUTE.md#L2393)
- **Options rejected inside Q-HARN-26 to 33.** `context_edit` in both modes; dropping the file tools for `bash`; a 10-minute default timeout; one turn cap for both modes; reminders for every model; a meter in lean mode only; a fixed "frontier runs lean" rule. — [DC 2521-2535](../../DESIGN-COMPUTE.md#L2521)
- **Limits of the evidence.** Self-trimming "wasn't tried on weaker models". — [DC 2529](../../DESIGN-COMPUTE.md#L2529) Freehand tests no untrusted input, approvals or sub-agents, and it is a preprint. — [FH 41-43](../../../factury/research/papers/freehand-2612.02442.md#L41)
- **Risks.**
  - The bench's tasks differ from people's work (medium).
  - A lean agent trims something it needs (medium): "the record keeps everything; compaction is the backstop; the meter shows the cost". — [DC 2554-2556](../../DESIGN-COMPUTE.md#L2554)
  - Owning the loop means "Owning compaction, retries and provider adapters". — [BB 9](../../design/reports/Compute%20extension%20building%20blocks.md#L9)
- **Phasing.** At M11, "every model running guided until the bench has measured it". `timeout_s` comes with the enclave profile. — [DC 2562](../../DESIGN-COMPUTE.md#L2562)

### Inferences
- Not yet covered: more than two modes, tuning per model, repairing tool calls, and cache-aware edits.

### Gaps
- Nothing says how a quiet change to a model's weights is caught.
